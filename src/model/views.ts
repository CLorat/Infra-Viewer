import { Index } from './check.ts';
import { formatPorts } from './net.ts';
import type { Analysis, Connection, ConnectionType, Element, Finding, Interface, RequiredFlow, Zone } from './types.ts';

// ---------------------------------------------------------------------------
// Server view: every component connection rolled up to the network endpoints
// it runs on (VM, physical host, cluster, appliance …) – i.e. what the firewall
// actually sees – plus the list of firewall flows that are required.
// ---------------------------------------------------------------------------

const HOST_KINDS = new Set(['host', 'vm', 'cluster']);
const GROUP_KINDS = new Set(['system', 'namespace']);

/**
 * The network endpoint an element's traffic comes from / goes to:
 * the nearest element (itself or what it runs on) that has its own IP address,
 * else the nearest host / VM / cluster, else the element itself.
 */
export function endpointOf(ix: Index, id: string): string {
  const chain = ix.elementChain(id);
  return chain.find((x) => ix.el.get(x)!.ips.length > 0) ?? chain.find((x) => HOST_KINDS.has(ix.el.get(x)!.kind)) ?? id;
}

const majority = <T,>(xs: T[]): T => {
  const n = new Map<T, number>();
  xs.forEach((x) => n.set(x, (n.get(x) ?? 0) + 1));
  return [...n.entries()].sort((a, b) => b[1] - a[1])[0][0];
};

export function requiredFlows(a: Analysis): { flows: RequiredFlow[]; map: Record<string, string>; connToFlow: Record<string, string> } {
  const ix = new Index(a.landscape);
  const map: Record<string, string> = {};
  for (const e of a.landscape.elements) map[e.id] = endpointOf(ix, e.id);
  const denied = new Set(a.findings.filter((f) => f.code === 'connection-denied').map((f) => f.refs[0]));
  const flows = new Map<string, RequiredFlow>();
  const connToFlow: Record<string, string> = {};
  for (const c of a.landscape.connections) {
    const s = map[c.from];
    const t = map[c.to];
    if (!s || !t || s === t) continue;
    const key = `${s}|${t}|${c.protocol}|${formatPorts(c.ports)}`;
    let f = flows.get(key);
    if (!f) {
      const se = ix.el.get(s)!;
      const te = ix.el.get(t)!;
      f = {
        id: `flow:${s}->${t}:${c.protocol}/${formatPorts(c.ports)}`,
        from: s,
        to: t,
        fromZone: se.zone,
        toZone: te.zone,
        sources: ix.addressesOf(se),
        destinations: ix.addressesOf(te),
        protocol: c.protocol,
        ports: c.ports,
        apps: [],
        via: [],
        filtered: false,
        status: 'unfiltered',
        rules: [],
      };
      flows.set(key, f);
    }
    f.via.push(c.id);
    connToFlow[c.id] = f.id;
    if (c.app && !f.apps.includes(c.app)) f.apps.push(c.app);
    if (a.connectionFiltered[c.id]) f.filtered = true;
    for (const r of a.connectionRules[c.id] ?? []) if (!f.rules.includes(r)) f.rules.push(r);
  }
  for (const f of flows.values()) {
    const filteredVia = f.via.filter((v) => a.connectionFiltered[v]);
    if (!f.filtered) f.status = 'unfiltered';
    else if (filteredVia.some((v) => denied.has(v))) f.status = 'denied';
    else if (filteredVia.every((v) => (a.connectionRules[v] ?? []).length > 0)) f.status = 'allowed';
    else f.status = 'missing';
  }
  return { flows: [...flows.values()], map, connToFlow };
}

export function serverView(a: Analysis): Analysis {
  const ix = new Index(a.landscape);
  const { flows, map, connToFlow } = requiredFlows(a);
  const connById = new Map(a.landscape.connections.map((c) => [c.id, c]));

  // hosted components
  const hosted: NonNullable<NonNullable<Analysis['view']>['hosted']> = {};
  for (const e of a.landscape.elements) {
    const ep = map[e.id];
    if (ep === e.id || GROUP_KINDS.has(e.kind)) continue;
    (hosted[ep] ??= []).push({ id: e.id, name: e.name, kind: e.kind, systems: e.systems });
  }

  // synthetic listening sockets per endpoint
  const sockets = new Map<string, Interface[]>();
  const socketId = (f: RequiredFlow) => `${f.protocol}-${formatPorts(f.ports).replace(/,/g, '_')}`;
  for (const f of flows) {
    const list = sockets.get(f.to) ?? [];
    sockets.set(f.to, list);
    const id = socketId(f);
    if (list.some((i) => i.id === id)) {
      const i = list.find((x) => x.id === id)!;
      for (const app of f.apps) if (!i.app?.split('/').includes(app)) i.app = i.app ? `${i.app}/${app}` : app;
      continue;
    }
    const orig = f.via
      .map((v) => connById.get(v)!)
      .map((c) => (c.toInterface ? ix.el.get(c.to)?.interfaces.find((i) => i.id === c.toInterface) : undefined))
      .find(Boolean);
    list.push({
      id,
      name: f.apps.join('/') || `${f.protocol}/${formatPorts(f.ports)}`,
      protocol: f.protocol,
      ports: f.ports,
      app: f.apps.join('/') || undefined,
      exposure: orig?.exposure ?? 'internal',
      meta: {},
    });
  }

  const endpoints = new Set(Object.values(map));
  const elements: Element[] = a.landscape.elements
    .filter((e) => endpoints.has(e.id) && (e.ips.length > 0 || flows.some((f) => f.from === e.id || f.to === e.id)))
    .map((e) => ({ ...e, parent: undefined, interfaces: (sockets.get(e.id) ?? []).sort((x, y) => (x.ports[0]?.from ?? 0) - (y.ports[0]?.from ?? 0)) }));

  const connections: Connection[] = flows.map((f) => {
    const via = f.via.map((v) => connById.get(v)!);
    const enc = via.every((c) => c.encrypted === true) ? true : via.some((c) => c.encrypted === false) ? false : undefined;
    const aspects = [...new Set(via.map((c) => c.aspect))];
    return {
      id: f.id,
      from: f.from,
      to: f.to,
      toInterface: socketId(f),
      type: majority(via.map((c) => c.type)) as ConnectionType,
      protocol: f.protocol,
      ports: f.ports,
      app: f.apps.join('/') || undefined,
      encrypted: enc,
      auth: [...new Set(via.map((c) => c.auth).filter(Boolean))].join(', ') || undefined,
      description: via.length === 1 ? via[0].description : `${via.length} component connections`,
      data: [...new Set(via.flatMap((c) => c.data))],
      meta: { via: f.via },
      source: via[0].source,
      aspect: aspects.length === 1 ? aspects[0] : undefined,
    };
  });

  const remap = (id: string) => connToFlow[id] ?? map[id] ?? id;
  const findings: Finding[] = a.findings.map((f) => ({ ...f, refs: [...new Set(f.refs.map(remap))] }));
  const ruleUsage: Record<string, string[]> = {};
  for (const [r, conns] of Object.entries(a.ruleUsage)) ruleUsage[r] = [...new Set(conns.map(remap))];
  const exposed: Analysis['exposed'] = {};
  for (const [id, x] of Object.entries(a.exposed)) {
    const ep = map[id] ?? id;
    const t = (exposed[ep] ??= { viaRules: [], interfaces: [] });
    x.viaRules.forEach((r) => t.viaRules.includes(r) || t.viaRules.push(r));
  }
  const uniq = (ids: string[]) => [...new Set(ids.map((x) => map[x] ?? x))];

  return {
    ...a,
    landscape: {
      ...a.landscape,
      elements,
      connections,
      aspects: a.landscape.aspects.map((x) => ({ ...x, members: uniq(x.members), gaps: uniq(x.gaps), target: x.target ? map[x.target] : undefined })),
      systems: a.landscape.systems.map((s) => ({ ...s, members: uniq(s.members) })),
    },
    findings,
    connectionRules: Object.fromEntries(flows.map((f) => [f.id, f.rules])),
    connectionFiltered: Object.fromEntries(flows.map((f) => [f.id, f.filtered])),
    ruleUsage,
    exposed,
    reachability: a.reachability.map((r) => ({ ...r, element: map[r.element] ?? r.element })),
    view: { kind: 'servers', map, flows, hosted },
  };
}

// ---------------------------------------------------------------------------
// System view: logical. One box per system; components shared by several
// systems go into a box for that combination ("TMS + WMS"), so each element
// is still drawn exactly once. Direct neighbours outside the systems are shown
// in an "outside" box for context.
// With `open` (a system id), that system's box holds *all* its parts, shared
// ones included – opening a system shows everything it consists of together.
// ---------------------------------------------------------------------------

export const OUTSIDE = 'sys~outside';

export function systemView(a: Analysis, open?: string | null): Analysis {
  const { systems, elements, connections } = a.landscape;
  const order = new Map(systems.map((s, i) => [s.id, i]));
  const sysById = new Map(systems.map((s) => [s.id, s]));
  const members = new Set(elements.filter((e) => e.systems.length > 0).map((e) => e.id));
  const neighbours = new Set<string>();
  for (const c of connections) {
    if (c.aspect) continue;
    if (members.has(c.from) && !members.has(c.to)) neighbours.add(c.to);
    if (members.has(c.to) && !members.has(c.from)) neighbours.add(c.from);
  }
  const groupKey = (e: Element) =>
    open && e.systems.includes(open) ? open : e.systems.length ? [...e.systems].sort((x, y) => (order.get(x) ?? 0) - (order.get(y) ?? 0)).join('+') : '';
  const groupId = (e: Element) => (members.has(e.id) ? `sys~${groupKey(e)}` : OUTSIDE);

  const zones: Zone[] = [];
  const seen = new Set<string>();
  const addGroup = (id: string, ids: string[]) => {
    if (seen.has(id)) return;
    seen.add(id);
    const ss = ids.map((x) => sysById.get(x)!).filter(Boolean);
    zones.push({
      id,
      name: id === OUTSIDE ? 'Outside these systems' : ss.map((s) => s.name).join(' + '),
      trust: 'medium',
      icon: ss.length === 1 ? ss[0].icon ?? 'layout-grid' : id === OUTSIDE ? 'circle-dashed' : 'layers',
      cidrs: [],
      microsegmented: false,
      description:
        id === OUTSIDE
          ? 'What these systems talk to directly'
          : ss.length > 1
            ? `Parts used by ${ss.map((s) => s.name).join(' and ')}`
            : ss[0].description,
      display: {
        color: ss[0]?.color ?? '#94a3b8',
        subtitle:
          id === OUTSIDE
            ? 'direct neighbours'
            : ss.length > 1
              ? `shared by ${ss.length} systems`
              : [ss[0].owner, ss[0].criticality && `criticality ${ss[0].criticality}`].filter(Boolean).join(' · ') || 'system',
        systems: ss.map((s) => s.id),
      },
      meta: {},
      source: ss[0]?.source ?? { file: '' },
    });
  };
  if (neighbours.size) addGroup(OUTSIDE, []);
  // single-system groups first (declaration order), then shared combinations
  const keys = [...new Set(elements.filter((e) => members.has(e.id)).map(groupKey))].sort(
    (x, y) => x.split('+').length - y.split('+').length || (order.get(x.split('+')[0]) ?? 0) - (order.get(y.split('+')[0]) ?? 0),
  );
  for (const k of keys) addGroup(`sys~${k}`, k.split('+'));

  const shown = new Set([...members, ...neighbours]);
  const byId = new Map(elements.map((e) => [e.id, e]));
  const viewEls: Element[] = elements
    .filter((e) => shown.has(e.id))
    .map((e) => {
      const p = e.parent ? byId.get(e.parent) : undefined;
      const keepParent = p && shown.has(p.id) && groupId(p) === groupId(e);
      return { ...e, zone: groupId(e), parent: keepParent ? p!.id : undefined };
    });
  const viewConns = connections.filter((c) => shown.has(c.from) && shown.has(c.to) && (members.has(c.from) || members.has(c.to)));

  return {
    ...a,
    landscape: { ...a.landscape, zones, elements: viewEls, connections: viewConns },
    view: { kind: 'systems', map: Object.fromEntries([...shown].map((id) => [id, id])) },
  };
}

/** CSV of the required firewall flows – e.g. for a firewall change request. */
export function flowsCsv(a: Analysis, flows: RequiredFlow[]): string {
  const name = (id: string) => a.landscape.elements.find((e) => e.id === id)?.name ?? id;
  const esc = (s: string) => (/[",\n;]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const rows = [['status', 'source', 'source zone', 'source addresses', 'destination', 'destination zone', 'destination addresses', 'protocol', 'ports', 'application', 'covering rules', 'needed by']];
  for (const f of flows) {
    if (!f.filtered) continue;
    rows.push([
      f.status,
      name(f.from),
      f.fromZone ?? '',
      f.sources.join(' '),
      name(f.to),
      f.toZone ?? '',
      f.destinations.join(' '),
      f.protocol,
      formatPorts(f.ports),
      f.apps.join('/'),
      f.rules.join(' '),
      f.via.join(' '),
    ]);
  }
  return rows.map((r) => r.map(esc).join(',')).join('\n') + '\n';
}
