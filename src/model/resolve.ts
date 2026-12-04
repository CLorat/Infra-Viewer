import { blankCia, computeCia, validCiaSpec } from './cia.ts';
import { isCidrLike, parseCidr, parsePorts } from './net.ts';
import type {
  Connection,
  ConnectionSpec,
  Element,
  Aspect,
  AspectSpec,
  ElementSpec,
  InterfaceSpec,
  SelectorSpec,
  System,
  Finding,
  FirewallRule,
  Interface,
  Landscape,
  LandscapeFile,
  Policy,
  PortRange,
  Process,
  Risk,
  RiskSpec,
  CiaLevel,
  DeviceProfile,
  DeviceProfileSpec,
  IntegrationsSpec,
  DiagramSpec,
  Layout,
  LayoutHints,
  InlineConnectionSpec,
  Role,
  RoleSpec,
  Vpn,
  VpnSpec,
  Zone,
  ZoneSpec,
} from './types.ts';

export interface SourceFile {
  file: string;
  data: LandscapeFile | null | undefined;
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const TRUST = ['untrusted', 'partner', 'low', 'medium', 'high', 'restricted'];
const EXPOSURE = ['public', 'partner', 'internal', 'private'];
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'any'];
const KINDS = [
  'person', 'external', 'system', 'service', 'webapp', 'database', 'queue', 'cache', 'storage',
  'loadbalancer', 'gateway', 'firewall', 'host', 'vm', 'cluster', 'namespace', 'container', 'function', 'saas',
  'fileshare', 'directory', 'security', 'monitoring', 'backup', 'mail', 'proxy', 'router', 'switch', 'vpn',
  'printer', 'scanner', 'device', 'laptop', 'desktop', 'smartphone', 'tablet',
];
const DEVICE_KINDS = ['laptop', 'desktop', 'smartphone', 'tablet', 'scanner', 'device'];
/** Default colours for systems without an explicit colour. */
const SYSTEM_PALETTE = ['#2563eb', '#db2777', '#059669', '#d97706', '#7c3aed', '#0891b2', '#dc2626', '#4f46e5', '#65a30d', '#c2410c'];
const CONN_TYPES = ['sync', 'async', 'data', 'replication', 'management', 'monitoring', 'auth', 'dns', 'backup'];

const asList = (v: unknown): string[] =>
  v === undefined || v === null ? [] : (Array.isArray(v) ? v : [v]).map((x) => String(x));

/**
 * Merge all YAML documents into one flattened, indexed landscape.
 * Structural problems are reported as findings (never thrown) so the viewer can
 * still show whatever is valid.
 */
export function resolve(files: SourceFile[]): { landscape: Landscape; findings: Finding[] } {
  const findings: Finding[] = [];
  const err = (code: string, message: string, refs: string[], file?: string) =>
    findings.push({ severity: 'error', code, message, refs, file });
  const warn = (code: string, message: string, refs: string[], file?: string) =>
    findings.push({ severity: 'warning', code, message, refs, file });

  const zones: Zone[] = [];
  const elements: Element[] = [];
  const connections: Connection[] = [];
  const firewall: FirewallRule[] = [];
  const policies: Policy[] = [];
  const connSpecs: Array<{ spec: ConnectionSpec & { aspect?: string }; file: string }> = [];
  const aspects: Aspect[] = [];
  const aspectSpecs: Array<{ spec: AspectSpec; file: string }> = [];
  const systems: System[] = [];
  const processes: Process[] = [];
  const riskSpecs: Array<{ spec: RiskSpec; file: string }> = [];
  const roleSpecs: Array<{ spec: RoleSpec; file: string }> = [];
  const profileSpecs: Array<{ spec: DeviceProfileSpec; file: string }> = [];
  const vpnSpecs: Array<{ spec: VpnSpec; file: string }> = [];
  const baselines: Partial<Record<CiaLevel, string[]>> = {};
  const integrations: IntegrationsSpec = {};
  const diagram: DiagramSpec = {};
  const layoutOf = (h: LayoutHints | undefined, ref: string, file: string): Layout | undefined => {
    if (!h) return undefined;
    if (typeof h !== 'object') {
      err('invalid-value', `${ref}: layout must be an object (after, before, column, collapsed, hidden)`, [], file);
      return undefined;
    }
    if (h.column !== undefined && h.column !== 'first' && h.column !== 'last') warn('invalid-value', `${ref}: layout.column must be first or last`, [], file);
    layoutRefs.push({ ref, ids: [...asList(h.after), ...asList(h.before)], file });
    return { after: asList(h.after), before: asList(h.before), column: h.column === 'first' || h.column === 'last' ? h.column : undefined, collapsed: h.collapsed, hidden: h.hidden };
  };
  const layoutRefs: Array<{ ref: string; ids: string[]; file: string }> = [];
  const ciaOk = (v: unknown, ctx: string, file: string): boolean => {
    if (v === undefined || validCiaSpec(v)) return true;
    err('invalid-value', `${ctx}: cia must look like { c: normal|high|very-high, i: …, a: … }`, [], file);
    return false;
  };
  let title = 'Landscape';

  const ids = new Map<string, string>(); // id → "zone"/"element" + file
  const claim = (id: unknown, what: string, file: string): id is string => {
    if (typeof id !== 'string' || !ID_RE.test(id)) {
      err('invalid-id', `${what} has invalid or missing id ${JSON.stringify(id)}`, [], file);
      return false;
    }
    const prev = ids.get(id);
    if (prev) {
      err('duplicate-id', `id "${id}" (${what}) already used by ${prev}`, [id], file);
      return false;
    }
    ids.set(id, `${what} in ${file}`);
    return true;
  };

  const addZone = (z: ZoneSpec, file: string, parent?: string) => {
    if (!claim(z?.id, 'zone', file)) return;
    if (z.trust && !TRUST.includes(z.trust)) err('invalid-value', `zone ${z.id}: unknown trust "${z.trust}"`, [z.id], file);
    const cidrs = asList(z.cidrs);
    if (z.vlan !== undefined && !(Number.isInteger(z.vlan) && z.vlan >= 1 && z.vlan <= 4094))
      err('invalid-value', `zone ${z.id}: vlan must be 1-4094`, [z.id], file);
    for (const c of cidrs) {
      try {
        parseCidr(c);
      } catch (e) {
        err('invalid-cidr', `zone ${z.id}: ${(e as Error).message}`, [z.id], file);
      }
    }
    zones.push({
      id: z.id,
      name: z.name ?? z.id,
      trust: (z.trust as Zone['trust']) ?? 'medium',
      icon: z.icon,
      cidrs,
      vlan: z.vlan,
      parent: z.parent ?? parent,
      microsegmented: !!z.microsegmented,
      layout: layoutOf(z.layout, `zone ${z.id}`, file),
      description: z.description,
      meta: z.meta ?? {},
      source: { file },
    });
    for (const child of z.zones ?? []) addZone(child, file, z.id);
  };

  const parseInterface = (i: InterfaceSpec, owner: string, file: string): Interface | undefined => {
    if (typeof i?.id !== 'string' || !ID_RE.test(i.id)) {
      err('invalid-id', `element ${owner}: interface with invalid id ${JSON.stringify(i?.id)}`, [owner], file);
      return undefined;
    }
    if (i.exposure && !EXPOSURE.includes(i.exposure)) err('invalid-value', `${owner}:${i.id}: unknown exposure "${i.exposure}"`, [owner], file);
    if (i.protocol && !PROTOCOLS.includes(i.protocol)) err('invalid-value', `${owner}:${i.id}: unknown protocol "${i.protocol}"`, [owner], file);
    let ports: Interface['ports'] = [];
    try {
      ports = parsePorts(i.port);
    } catch (x) {
      err('invalid-port', `${owner}:${i.id}: ${(x as Error).message}`, [owner], file);
    }
    return {
      id: i.id,
      name: i.name ?? i.id,
      protocol: i.protocol ?? 'tcp',
      ports,
      app: i.app,
      exposure: i.exposure ?? 'internal',
      endpoint: i.endpoint,
      description: i.description,
      meta: i.meta ?? {},
    };
  };

  const addElement = (e: ElementSpec, file: string, parent?: string) => {
    if (!claim(e?.id, 'element', file)) return;
    if (e.kind && !KINDS.includes(e.kind)) warn('unknown-kind', `element ${e.id}: unknown kind "${e.kind}"`, [e.id], file);
    const interfaces: Interface[] = [];
    const ifIds = new Set<string>();
    for (const i of e.interfaces ?? []) {
      const parsed = parseInterface(i, e.id, file);
      if (!parsed) continue;
      if (ifIds.has(parsed.id)) {
        err('duplicate-id', `element ${e.id}: duplicate interface "${parsed.id}"`, [e.id], file);
        continue;
      }
      ifIds.add(parsed.id);
      interfaces.push(parsed);
    }
    const ips = asList(e.ip);
    for (const ip of ips) {
      try {
        parseCidr(ip);
      } catch (x) {
        err('invalid-ip', `element ${e.id}: ${(x as Error).message}`, [e.id], file);
      }
    }
    elements.push({
      id: e.id,
      name: e.name ?? e.id,
      kind: (e.kind as Element['kind']) ?? 'service',
      icon: e.icon,
      aspectRefs: asList(e.aspects),
      systems: asList(e.systems),
      zone: e.zone,
      parent: e.parent ?? parent,
      tech: e.tech,
      owner: e.owner,
      description: e.description,
      ips,
      tags: asList(e.tags),
      interfaces,
      links: e.links ?? {},
      meta: e.meta ?? {},
      source: { file },
      redundancy: e.redundancy,
      ciaOverride: ciaOk(e.cia, `element ${e.id}`, file) ? e.cia : undefined,
      ciaReason: e.ciaReason,
      layout: layoutOf(e.layout, `element ${e.id}`, file),
      hostname: e.hostname,
      inventory: e.inventory === false ? false : e.inventory === undefined ? undefined : asList(e.inventory),
      monitor: e.monitor === false ? false : e.monitor === undefined ? undefined : asList(e.monitor),
    });
    if (e.redundancy && !['none', 'active-passive', 'active-active', 'cluster'].includes(e.redundancy))
      warn('invalid-value', `element ${e.id}: redundancy must be none, active-passive, active-active or cluster`, [e.id], file);
    for (const c of e.connections ?? []) connSpecs.push({ spec: { ...c, from: c.from ?? e.id } as ConnectionSpec, file });
    for (const child of e.children ?? []) addElement(child, file, e.id);
  };

  // Pass 1: zones & elements (need full id table before resolving references)
  for (const { file, data } of files) {
    if (!data) continue;
    if (typeof data !== 'object') {
      err('invalid-file', `top level must be a mapping`, [], file);
      continue;
    }
    if (data.title) title = data.title;
    if (data.diagram) {
      const d = data.diagram;
      if (d.direction && d.direction !== 'right' && d.direction !== 'down') warn('invalid-value', 'diagram.direction must be right or down', [], file);
      else if (d.direction) diagram.direction = d.direction;
      if (d.spacing && !['compact', 'normal', 'wide'].includes(d.spacing)) warn('invalid-value', 'diagram.spacing must be compact, normal or wide', [], file);
      else if (d.spacing) diagram.spacing = d.spacing;
      if (d.detail && d.detail !== 'simple' && d.detail !== 'detailed') warn('invalid-value', 'diagram.detail must be simple or detailed', [], file);
      else if (d.detail) diagram.detail = d.detail;
    }
    for (const z of data.zones ?? []) addZone(z, file);
    for (const e of data.elements ?? []) addElement(e, file);
    for (const c of data.connections ?? []) connSpecs.push({ spec: c, file });
    for (const a of data.aspects ?? []) aspectSpecs.push({ spec: a, file });
    for (const s of data.systems ?? []) {
      // systems have their own id namespace (a system "erp" and a server "erp" may coexist)
      if (typeof s?.id !== 'string' || !ID_RE.test(s.id) || systems.some((x) => x.id === s.id)) {
        err(systems.some((x) => x.id === s?.id) ? 'duplicate-id' : 'invalid-id', `system with invalid or duplicate id ${JSON.stringify(s?.id)}`, [], file);
        continue;
      }
      systems.push({
        id: s.id,
        name: s.name ?? s.id,
        description: s.description,
        owner: s.owner,
        icon: s.icon,
        color: s.color ?? SYSTEM_PALETTE[systems.length % SYSTEM_PALETTE.length],
        criticality: s.criticality,
        links: s.links ?? {},
        meta: s.meta ?? {},
        members: [],
        source: { file },
        ciaOverride: ciaOk(s.cia, `system ${s.id}`, file) ? s.cia : undefined,
        ciaReason: s.ciaReason,
        cia: blankCia(),
        processes: [],
        hidden: !!s.layout?.hidden,
      });
    }
    for (const p of data.processes ?? []) {
      if (typeof p?.id !== 'string' || !ID_RE.test(p.id) || processes.some((x) => x.id === p.id)) {
        err('invalid-id', `process with invalid or duplicate id ${JSON.stringify(p?.id)}`, [], file);
        continue;
      }
      const cia = blankCia();
      if (ciaOk(p.cia, `process ${p.id}`, file)) Object.assign(cia, p.cia ?? {});
      if (!p.cia) warn('cia-missing', `process ${p.id} has no protection needs (cia) – assuming normal`, [], file);
      processes.push({
        id: p.id,
        name: p.name ?? p.id,
        description: p.description,
        owner: p.owner,
        hours: p.hours,
        cia,
        rto: p.rto,
        rpo: p.rpo,
        systems: asList(p.systems),
        links: p.links ?? {},
        meta: p.meta ?? {},
        source: { file },
      });
    }
    for (const r of data.risks ?? []) riskSpecs.push({ spec: r, file });
    for (const r of data.roles ?? []) roleSpecs.push({ spec: r, file });
    for (const p of data.profiles ?? []) profileSpecs.push({ spec: p, file });
    for (const v of data.vpns ?? []) vpnSpecs.push({ spec: v, file });
    for (const [k, v] of Object.entries(data.integrations ?? {})) {
      if (!['glpi', 'prometheus', 'alertmanager', 'grafana'].includes(k)) warn('invalid-value', `integrations: unknown key "${k}"`, [], file);
      else if (!v || typeof (v as { url?: unknown }).url !== 'string') err('invalid-value', `integrations.${k} needs a url`, [], file);
      else (integrations as Record<string, unknown>)[k] = v;
    }
    for (const [k, v] of Object.entries(data.baselines ?? {})) {
      if (!['normal', 'high', 'very-high'].includes(k)) err('invalid-value', `baselines: unknown level "${k}" (normal, high, very-high)`, [], file);
      else baselines[k as CiaLevel] = asList(v);
    }
  }

  // Device profiles → client elements; point-to-site VPNs → pool zones + one element per profile and pool
  const profiles: DeviceProfile[] = [];
  for (const { spec: p, file } of profileSpecs) {
    const before = elements.length;
    if (p?.kind && !DEVICE_KINDS.includes(p.kind)) err('invalid-value', `profile ${p.id}: kind must be ${DEVICE_KINDS.join(', ')}`, [], file);
    const name = p?.name ?? p?.id;
    addElement(
      {
        id: p?.id,
        name: p?.count && !/×/.test(String(name)) ? `${name} (×${p.count})` : name,
        kind: p?.kind ?? 'laptop',
        zone: p?.zone,
        ip: p?.ip,
        owner: p?.owner,
        description: p?.description,
        links: p?.links,
        meta: { ...(p?.meta ?? {}), ...(p?.count ? { count: p.count } : {}), ...(p?.managedBy ? { managedBy: p.managedBy } : {}) },
      } as ElementSpec,
      file,
    );
    if (elements.length === before) continue; // invalid / duplicate id
    elements[before].profile = p.id;
    profiles.push({
      id: p.id,
      name: p.name ?? p.id,
      kind: p.kind ?? 'laptop',
      description: p.description,
      shared: !!p.shared,
      roles: asList(p.roles),
      count: p.count,
      managedBy: p.managedBy,
      controls: asList(p.controls),
      elements: [p.id],
      required: [],
      missing: [],
      software: [],
      inventory: p.inventory,
      source: { file },
    });
  }
  const vpns: Vpn[] = [];
  for (const { spec: v, file } of vpnSpecs) {
    if (typeof v?.id !== 'string' || !ID_RE.test(v.id) || vpns.some((x) => x.id === v.id)) {
      err('invalid-id', `vpn with invalid or duplicate id ${JSON.stringify(v?.id)}`, [], file);
      continue;
    }
    if (v.type !== 'site-to-site' && v.type !== 'point-to-site') {
      err('invalid-value', `vpn ${v.id}: type must be site-to-site or point-to-site`, [], file);
      continue;
    }
    const vpn: Vpn = {
      id: v.id,
      name: v.name ?? v.id,
      type: v.type,
      ike: v.ike,
      proposal: v.proposal,
      gateway: v.gateway,
      auth: asList(v.auth),
      pools: [],
      sites: v.sites ?? [],
      description: v.description,
      meta: v.meta ?? {},
      source: { file },
    };
    if (v.type === 'point-to-site') {
      const pools = (v.pools ?? []).filter((pl) => {
        if (profiles.some((x) => x.id === pl?.profile)) return true;
        err('unknown-ref', `vpn ${v.id}: unknown device profile "${pl?.profile}"`, [], file);
        return false;
      });
      addZone(
        {
          id: v.id,
          name: vpn.name,
          icon: 'lock',
          trust: v.trust ?? 'low',
          zones: pools.map((pl) => ({ id: pl.zone ?? `${v.id}-${pl.profile}`, name: `${profiles.find((x) => x.id === pl.profile)!.name} pool`, trust: v.trust ?? 'low', cidrs: [pl.cidr] })),
        },
        file,
      );
      for (const pl of pools) {
        const prof = profiles.find((x) => x.id === pl.profile)!;
        const base = elements.find((e) => e.id === prof.id)!;
        const id = `${prof.id}--${v.id}`;
        const before = elements.length;
        addElement({ id, name: `${base.name} via ${vpn.name}`, kind: base.kind, zone: pl.zone ?? `${v.id}-${pl.profile}`, meta: { ...base.meta } } as ElementSpec, file);
        if (elements.length === before) continue;
        elements[before].profile = prof.id;
        elements[before].vpn = v.id;
        prof.elements.push(id);
        vpn.pools.push({ profile: prof.id, cidr: pl.cidr, zone: pl.zone ?? `${v.id}-${pl.profile}`, element: id });
      }
    } else if ((v.sites ?? []).length !== 2) {
      err('invalid-value', `vpn ${v.id}: a site-to-site VPN needs exactly two sites`, [], file);
    }
    vpns.push(vpn);
  }

  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const elById = new Map(elements.map((e) => [e.id, e]));
  for (const v of vpns) {
    if (v.gateway && !elById.has(v.gateway)) err('unknown-ref', `vpn ${v.id}: unknown gateway "${v.gateway}"`, [], v.source.file);
    for (const site of v.sites) {
      if (!elById.has(site.gateway)) err('unknown-ref', `vpn ${v.id}: unknown gateway "${site.gateway}"`, [], v.source.file);
      for (const z of asList(site.zones)) if (!zoneById.has(z)) err('unknown-ref', `vpn ${v.id}: unknown zone "${z}"`, [], v.source.file);
      for (const n of asList(site.networks)) {
        try {
          parseCidr(n);
        } catch (x) {
          err('invalid-cidr', `vpn ${v.id}: ${(x as Error).message}`, [], v.source.file);
        }
      }
    }
  }

  for (const z of zones) {
    if (z.parent && !zoneById.has(z.parent)) err('unknown-ref', `zone ${z.id}: unknown parent zone "${z.parent}"`, [z.id], z.source.file);
  }

  // Parents and zone inheritance
  for (const e of elements) {
    if (e.parent && !elById.has(e.parent)) {
      err('unknown-ref', `element ${e.id}: unknown parent "${e.parent}"`, [e.id], e.source.file);
      e.parent = undefined;
    }
  }
  // cycle detection
  for (const e of elements) {
    const seen = new Set<string>([e.id]);
    let p = e.parent;
    while (p) {
      if (seen.has(p)) {
        err('cycle', `element ${e.id}: parent chain contains a cycle`, [e.id], e.source.file);
        e.parent = undefined;
        break;
      }
      seen.add(p);
      p = elById.get(p)?.parent;
    }
  }
  const zoneOf = (e: Element, depth = 0): string | undefined =>
    e.zone ?? (e.parent && depth < 64 ? zoneOf(elById.get(e.parent)!, depth + 1) : undefined);
  for (const e of elements) {
    if (e.zone && !zoneById.has(e.zone)) {
      err('unknown-ref', `element ${e.id}: unknown zone "${e.zone}"`, [e.id], e.source.file);
      e.zone = undefined;
    }
  }
  for (const e of elements) {
    const z = zoneOf(e);
    if (!z && e.kind !== 'system')
      warn('no-zone', `element ${e.id} has no zone (neither directly nor via parent) – firewall checks are skipped for it`, [e.id], e.source.file);
    e.zone = z;
  }

  // Systems: validate, inherit from parents, collect members
  const systemById = new Map(systems.map((s) => [s.id, s]));
  for (const e of elements) {
    for (const s of e.systems) if (!systemById.has(s)) err('unknown-ref', `element ${e.id}: unknown system "${s}"`, [e.id], e.source.file);
    e.systems = e.systems.filter((s) => systemById.has(s));
  }
  const inherited = (e: Element, depth = 0): string[] =>
    e.systems.length || !e.parent || depth > 64 ? e.systems : inherited(elById.get(e.parent)!, depth + 1);
  // only inherit from parents that are themselves in a system (hosts/hypervisors usually are not)
  const ownSystems = new Map(elements.map((e) => [e.id, [...e.systems]]));
  for (const e of elements) {
    if (!e.systems.length && e.parent) e.systems = inherited({ ...e, systems: ownSystems.get(e.id)! }, 0);
  }
  for (const e of elements) for (const s of e.systems) systemById.get(s)!.members.push(e.id);
  for (const s of systems) if (!s.members.length) warn('empty-system', `system ${s.id} has no members`, [], s.source.file);
  for (const p of processes) {
    for (const sid of p.systems) if (!systemById.has(sid)) err('unknown-ref', `process ${p.id}: unknown system "${sid}"`, [], p.source.file);
    p.systems = p.systems.filter((sid) => systemById.has(sid));
    if (!p.systems.length) warn('process-without-systems', `process ${p.id} uses no systems`, [], p.source.file);
  }
  if (processes.length) {
    const used = new Set(processes.flatMap((p) => p.systems));
    for (const s of systems)
      if (!used.has(s.id))
        findings.push({ severity: 'info', code: 'system-without-process', message: `system ${s.id} supports no business process – its protection needs default to normal`, refs: [], file: s.source.file });
  }

  // Cross-cutting aspects → members, gaps and generated connections
  const aspectIds = new Set<string>();
  const ancestorsOf = (id: string) => {
    const out: string[] = [];
    let p = elById.get(id)?.parent;
    while (p && out.length < 64) {
      out.push(p);
      p = elById.get(p)?.parent;
    }
    return out;
  };
  const zoneChainOf = (z: string | undefined) => {
    const out: string[] = [];
    while (z && out.length < 64) {
      out.push(z);
      z = zoneById.get(z)?.parent;
    }
    return out;
  };
  const select = (sel: SelectorSpec | undefined, ctx: string, file: string): Set<string> => {
    const out = new Set<string>();
    if (!sel) return out;
    for (const ref of [...asList(sel.ids), ...asList(sel.runsOn), ...asList(sel.exclude)]) {
      if (!elById.has(ref)) err('unknown-ref', `${ctx}: unknown element "${ref}"`, [], file);
    }
    for (const z of asList(sel.zones)) if (!zoneById.has(z)) err('unknown-ref', `${ctx}: unknown zone "${z}"`, [], file);
    const kinds = asList(sel.kinds);
    const zonesSel = asList(sel.zones);
    const tags = asList(sel.tags);
    const runsOn = asList(sel.runsOn);
    const sysSel = asList(sel.systems);
    for (const s of sysSel) if (!systemById.has(s)) err('unknown-ref', `${ctx}: unknown system "${s}"`, [], file);
    const hasCriteria = kinds.length + zonesSel.length + tags.length + runsOn.length + sysSel.length > 0;
    for (const e of elements) {
      const byId = asList(sel.ids).includes(e.id);
      const byCriteria =
        hasCriteria &&
        (!kinds.length || kinds.includes(e.kind)) &&
        (!zonesSel.length || zoneChainOf(e.zone).some((z) => zonesSel.includes(z))) &&
        (!tags.length || e.tags.some((t) => tags.includes(t))) &&
        (!runsOn.length || ancestorsOf(e.id).some((a) => runsOn.includes(a))) &&
        (!sysSel.length || e.systems.some((s) => sysSel.includes(s)));
      if ((byId || byCriteria) && !asList(sel.exclude).includes(e.id)) out.add(e.id);
    }
    return out;
  };
  for (const { spec: a, file } of aspectSpecs) {
    const id = String(a?.id ?? '');
    if (!ID_RE.test(id) || aspectIds.has(id)) {
      err(aspectIds.has(id) ? 'duplicate-id' : 'invalid-id', `aspect with invalid or duplicate id ${JSON.stringify(a?.id)}`, [], file);
      continue;
    }
    aspectIds.add(id);
    const ctx = `aspect ${id}`;
    const direction = a.direction ?? 'push';
    const [targetEl, targetIf] = a.target ? String(a.target).split(':') : [];
    if (targetEl && !elById.has(targetEl)) {
      err('unknown-ref', `${ctx}: unknown target "${targetEl}"`, [], file);
      continue;
    }
    const members = select(a.members, ctx, file);
    for (const e of elements) {
      if (e.aspectRefs.includes(id)) members.add(e.id);
      if (e.aspectRefs.includes('!' + id)) members.delete(e.id);
    }
    const expected = select(a.expect, ctx, file);
    // the target itself (and whatever it runs on / runs on it) does not talk to itself
    if (targetEl) {
      for (const set of [members, expected]) {
        set.delete(targetEl);
        ancestorsOf(targetEl).forEach((x) => set.delete(x));
        for (const m of [...set]) if (ancestorsOf(m).includes(targetEl)) set.delete(m);
      }
    }
    const gaps = [...expected].filter((x) => !members.has(x));
    const aspect: Aspect = {
      id,
      name: a.name ?? id,
      description: a.description,
      icon: a.icon,
      color: a.color ?? '#475569',
      target: targetEl,
      targetInterface: targetIf,
      direction,
      type: a.type ?? (direction === 'pull' ? 'monitoring' : 'monitoring'),
      members: [...members],
      expected: [...expected],
      gaps,
      severity: a.severity ?? 'warning',
      source: { file },
    };
    aspects.push(aspect);
    for (const g of gaps) {
      findings.push({
        severity: aspect.severity,
        code: 'aspect-gap',
        message: `${g} is not covered by "${aspect.name}"`,
        refs: [g, 'aspect:' + id],
        file: elById.get(g)?.source.file ?? file,
      });
    }
    if (!targetEl) continue;
    let pulledIf: Interface | undefined;
    if (direction === 'pull') {
      if (!a.interface) {
        err('invalid-aspect', `${ctx}: pull aspects need an "interface" that is added to every member`, [], file);
        continue;
      }
      pulledIf = parseInterface(a.interface, `aspect ${id}`, file);
      if (!pulledIf) continue;
    } else if (targetIf && !elById.get(targetEl)!.interfaces.some((i) => i.id === targetIf)) {
      err('unknown-ref', `${ctx}: ${targetEl} has no interface "${targetIf}"`, [], file);
      continue;
    }
    for (const m of members) {
      const el = elById.get(m)!;
      if (pulledIf) {
        if (!el.interfaces.some((i) => i.id === pulledIf!.id)) el.interfaces.push({ ...pulledIf, aspect: id });
        connSpecs.push({
          spec: { id: `${id}:${m}`, from: targetEl, to: `${m}:${pulledIf.id}`, type: aspect.type, encrypted: a.encrypted, auth: a.auth, aspect: id },
          file,
        });
      } else {
        connSpecs.push({
          spec: { id: `${id}:${m}`, from: m, to: a.target!, type: aspect.type, encrypted: a.encrypted, auth: a.auth, aspect: id },
          file,
        });
      }
    }
  }

  for (const e of elements) {
    for (const ref of e.aspectRefs) {
      if (!aspectIds.has(ref.replace(/^!/, '')))
        warn('unknown-ref', `element ${e.id}: unknown aspect "${ref.replace(/^!/, '')}"`, [e.id], e.source.file);
    }
  }

  // Roles → connections from every device (and VPN pool) the role works from
  const roles: Role[] = [];
  for (const { spec: r, file } of roleSpecs) {
    if (typeof r?.id !== 'string' || !ID_RE.test(r.id) || roles.some((x) => x.id === r.id)) {
      err('invalid-id', `role with invalid or duplicate id ${JSON.stringify(r?.id)}`, [], file);
      continue;
    }
    const own = asList(r.profiles).filter((pid) => profiles.some((p) => p.id === pid) || (err('unknown-ref', `role ${r.id}: unknown device profile "${pid}"`, [], file), false));
    const viaShared = profiles.filter((p) => p.roles.includes(r.id)).map((p) => p.id);
    const access = (r.access ?? []).map((x) => (typeof x === 'string' ? ({ to: x } as InlineConnectionSpec) : x));
    roles.push({
      id: r.id,
      name: r.name ?? r.id,
      description: r.description,
      group: r.group,
      privileged: !!r.privileged,
      profiles: [...new Set([...own, ...viaShared])],
      access: access.map((x) => String(x.to)),
      software: asList(r.software),
      connections: [],
      meta: r.meta ?? {},
      source: { file },
    });
    const role = roles[roles.length - 1];
    if (!role.profiles.length) warn('role-without-device', `role ${r.id} works from no device profile – its access is not checked`, [], file);
    for (const pid of role.profiles) {
      const prof = profiles.find((p) => p.id === pid)!;
      if (!prof.roles.includes(role.id)) prof.roles.push(role.id);
      for (const elId of prof.elements) {
        for (const x of access) {
          const id = `role:${role.id}:${elId}->${x.to}`;
          role.connections.push(id);
          connSpecs.push({ spec: { type: 'sync', ...x, id, from: elId, description: x.description ?? `${role.name}`, meta: { ...(x.meta ?? {}), role: role.id } } as ConnectionSpec, file });
        }
      }
    }
  }
  for (const p of profiles) {
    for (const rid of p.roles) if (!roles.some((r) => r.id === rid)) err('unknown-ref', `profile ${p.id}: unknown role "${rid}"`, [p.id], p.source.file);
    p.roles = p.roles.filter((rid) => roles.some((r) => r.id === rid));
    if (p.shared && !p.roles.length) warn('shared-device-without-role', `shared device profile ${p.id} has no roles – set "roles" on the profile`, [p.id], p.source.file);
    p.software = [...new Set(roles.filter((r) => p.roles.includes(r.id)).flatMap((r) => r.software))];
  }

  // Connections
  let autoId = 0;
  for (const { spec: c, file } of connSpecs) {
    const from = String(c?.from ?? '');
    const toRaw = String(c?.to ?? '');
    const [to, ifId] = toRaw.split(':');
    const id = c.id ?? `${from}->${toRaw}#${++autoId}`;
    if (!elById.has(from)) {
      err('unknown-ref', `connection ${id}: unknown source "${from}"`, [id], file);
      continue;
    }
    const target = elById.get(to);
    if (!target) {
      err('unknown-ref', `connection ${id}: unknown target "${to}"`, [from], file);
      continue;
    }
    if (c.type && !CONN_TYPES.includes(c.type)) warn('invalid-value', `connection ${id}: unknown type "${c.type}"`, [from, to], file);
    let iface: Interface | undefined;
    if (ifId) {
      iface = target.interfaces.find((i) => i.id === ifId);
      if (!iface) {
        err('unknown-ref', `connection ${id}: element ${to} has no interface "${ifId}"`, [from, to], file);
        continue;
      }
    } else if (target.interfaces.filter((i) => !i.aspect).length === 1 && c.port === undefined) {
      iface = target.interfaces.find((i) => !i.aspect);
    } else if (target.interfaces.filter((i) => !i.aspect).length > 1 && c.port === undefined) {
      err('ambiguous-interface', `connection ${id}: ${to} has several interfaces – use "${to}:<interface>"`, [from, to], file);
      continue;
    }
    let ports = iface?.ports ?? [];
    if (c.port !== undefined) {
      try {
        ports = parsePorts(c.port);
      } catch (x) {
        err('invalid-port', `connection ${id}: ${(x as Error).message}`, [from, to], file);
      }
    }
    connections.push({
      id,
      from,
      to,
      toInterface: iface?.id,
      type: c.type ?? 'sync',
      protocol: c.protocol ?? iface?.protocol ?? 'tcp',
      ports,
      app: c.app ?? iface?.app,
      encrypted: c.encrypted,
      auth: c.auth,
      access: c.access,
      description: c.description,
      data: asList(c.data),
      meta: c.meta ?? {},
      source: { file },
      aspect: c.aspect,
    });
  }
  const connIds = new Set<string>();
  for (const c of connections) {
    if (connIds.has(c.id)) err('duplicate-id', `duplicate connection id "${c.id}"`, [c.from, c.to], c.source.file);
    connIds.add(c.id);
  }

  // Endpoint validation used by firewall rules and policies
  const checkEndpoint = (ep: string, ctx: string, file: string, refs: string[]) => {
    if (ep === 'any' || zoneById.has(ep) || elById.has(ep)) return;
    if (isCidrLike(ep)) {
      try {
        parseCidr(ep);
        return;
      } catch (x) {
        err('invalid-cidr', `${ctx}: ${(x as Error).message}`, refs, file);
        return;
      }
    }
    err('unknown-ref', `${ctx}: "${ep}" is neither zone, element, CIDR nor "any"`, refs, file);
  };

  const ruleIds = new Set<string>();
  const policyIds = new Set<string>();
  for (const { file, data } of files) {
    if (!data || typeof data !== 'object') continue;
    for (const r of data.firewall ?? []) {
      const id = String(r?.id ?? '');
      if (!ID_RE.test(id) || ruleIds.has(id)) {
        err(ruleIds.has(id) ? 'duplicate-id' : 'invalid-id', `firewall rule with invalid or duplicate id ${JSON.stringify(r?.id)}`, [id], file);
        continue;
      }
      ruleIds.add(id);
      const from = asList(r.from);
      const to = asList(r.to);
      if (!from.length || !to.length) err('invalid-rule', `firewall rule ${id}: "from" and "to" are required`, [id], file);
      from.forEach((ep) => checkEndpoint(ep, `firewall rule ${id}`, file, [id]));
      to.forEach((ep) => checkEndpoint(ep, `firewall rule ${id}`, file, [id]));
      let ports: FirewallRule['ports'] = [];
      try {
        ports = parsePorts(r.ports);
      } catch (x) {
        err('invalid-port', `firewall rule ${id}: ${(x as Error).message}`, [id], file);
      }
      firewall.push({
        id,
        device: r.device,
        from,
        to,
        protocol: r.protocol ?? 'tcp',
        ports,
        action: r.action ?? 'allow',
        comment: r.comment,
        ticket: r.ticket,
        meta: r.meta ?? {},
        source: { file },
      });
    }
    for (const p of data.policies ?? []) {
      const id = String(p?.id ?? '');
      if (!ID_RE.test(id) || policyIds.has(id)) {
        err('invalid-id', `policy with invalid or duplicate id ${JSON.stringify(p?.id)}`, [], file);
        continue;
      }
      policyIds.add(id);
      const pol: Policy = { id, description: p.description, severity: p.severity ?? 'error', source: { file } };
      if (p.deny) {
        let ports: PortRange[] = [];
        try {
          ports = parsePorts(p.deny.ports);
        } catch (x) {
          err('invalid-port', `policy ${id}: ${(x as Error).message}`, [id], file);
        }
        pol.deny = { from: asList(p.deny.from), to: asList(p.deny.to), ports };
        [...pol.deny.from, ...pol.deny.to].forEach((ep) => checkEndpoint(ep, `policy ${id}`, file, []));
      }
      if (p.requireEncryption) {
        pol.requireEncryption = {
          from: asList(p.requireEncryption.from ?? 'any'),
          to: asList(p.requireEncryption.to ?? 'any'),
        };
        [...pol.requireEncryption.from, ...pol.requireEncryption.to].forEach((ep) => checkEndpoint(ep, `policy ${id}`, file, []));
      }
      policies.push(pol);
    }
  }

  // Risk register (matched against findings by analyze())
  const risks: Risk[] = [];
  const RISK_STATUS = ['open', 'mitigating', 'accepted', 'closed'];
  const LEVELS = ['low', 'medium', 'high', 'critical'];
  for (const { spec: r, file } of riskSpecs) {
    if (typeof r?.id !== 'string' || !ID_RE.test(r.id) || risks.some((x) => x.id === r.id)) {
      err('invalid-id', `risk with invalid or duplicate id ${JSON.stringify(r?.id)}`, [], file);
      continue;
    }
    if (r.status && !RISK_STATUS.includes(r.status)) err('invalid-value', `risk ${r.id}: status must be ${RISK_STATUS.join(', ')}`, [], file);
    if (r.level && !LEVELS.includes(r.level)) err('invalid-value', `risk ${r.id}: level must be ${LEVELS.join(', ')}`, [], file);
    for (const d of [r.until, r.acceptedOn])
      if (d !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(String(d))) err('invalid-value', `risk ${r.id}: dates must be YYYY-MM-DD`, [], file);
    const sysIds = asList(r.systems).filter((x) => systemById.has(x) || (err('unknown-ref', `risk ${r.id}: unknown system "${x}"`, [], file), false));
    const elIds = asList(r.elements).filter((x) => elById.has(x) || (err('unknown-ref', `risk ${r.id}: unknown element "${x}"`, [], file), false));
    risks.push({
      id: r.id,
      title: r.title ?? r.id,
      description: r.description,
      owner: r.owner,
      status: RISK_STATUS.includes(r.status ?? '') ? r.status! : 'open',
      covers: r.covers ? (Array.isArray(r.covers) ? r.covers : [r.covers]) : [],
      systems: sysIds,
      elements: elIds,
      level: LEVELS.includes(r.level ?? '') ? r.level! : 'medium',
      acceptedBy: r.acceptedBy,
      acceptedOn: r.acceptedOn === undefined ? undefined : String(r.acceptedOn),
      until: r.until === undefined ? undefined : String(r.until),
      reason: r.reason,
      treatment: r.treatment,
      change: r.change,
      meta: { ...(r.meta ?? {}), ...(r.level ? { manualLevel: true } : {}) },
      source: { file },
      accepted: false,
      expired: false,
      findings: [],
    });
  }

  for (const { ref, ids: refIds, file } of layoutRefs)
    for (const id of refIds) if (!ids.has(id)) warn('unknown-ref', `${ref}: layout refers to unknown element or zone "${id}"`, [], file);

  // Grafana dashboard links from the URL templates (explicit links win)
  const g = integrations.grafana;
  if (g?.dashboards) {
    for (const e of elements) {
      const tpl = g.dashboards[e.kind] ?? (e.profile ? undefined : g.dashboards.default);
      if (!tpl || e.links.grafana || e.monitor === false) continue;
      const host = e.hostname ?? e.id;
      const ip = e.ips.find((x) => !x.includes('/')) ?? '';
      const val: Record<string, string> = { id: e.id, name: e.name, host, ip, instance: e.monitor?.[0] ?? host };
      const path = tpl.replace(/\{(\w+)\}/g, (m, k: string) => (k in val ? encodeURIComponent(val[k]) : m));
      e.links = { ...e.links, grafana: /^https?:/.test(path) ? path : g.url.replace(/\/$/, '') + path };
    }
  }

  const landscape: Landscape = { title, zones, elements, connections, firewall, policies, aspects, systems, processes, risks, roles, profiles, vpns, baselines, integrations, diagram };
  computeCia(landscape, findings);
  return { landscape, findings };
}
