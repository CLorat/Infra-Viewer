import { isCidrLike, parseCidr, parsePorts } from './net.ts';
import type {
  Connection,
  ConnectionSpec,
  Element,
  ElementSpec,
  Finding,
  FirewallRule,
  Interface,
  Landscape,
  LandscapeFile,
  Policy,
  PortRange,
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
];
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
  const connSpecs: Array<{ spec: ConnectionSpec; file: string }> = [];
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
      cidrs,
      vlan: z.vlan,
      parent: z.parent ?? parent,
      microsegmented: !!z.microsegmented,
      description: z.description,
      meta: z.meta ?? {},
      source: { file },
    });
    for (const child of z.zones ?? []) addZone(child, file, z.id);
  };

  const addElement = (e: ElementSpec, file: string, parent?: string) => {
    if (!claim(e?.id, 'element', file)) return;
    if (e.kind && !KINDS.includes(e.kind)) warn('unknown-kind', `element ${e.id}: unknown kind "${e.kind}"`, [e.id], file);
    const interfaces: Interface[] = [];
    const ifIds = new Set<string>();
    for (const i of e.interfaces ?? []) {
      if (typeof i?.id !== 'string' || !ID_RE.test(i.id)) {
        err('invalid-id', `element ${e.id}: interface with invalid id ${JSON.stringify(i?.id)}`, [e.id], file);
        continue;
      }
      if (ifIds.has(i.id)) {
        err('duplicate-id', `element ${e.id}: duplicate interface "${i.id}"`, [e.id], file);
        continue;
      }
      ifIds.add(i.id);
      if (i.exposure && !EXPOSURE.includes(i.exposure))
        err('invalid-value', `${e.id}:${i.id}: unknown exposure "${i.exposure}"`, [e.id], file);
      if (i.protocol && !PROTOCOLS.includes(i.protocol))
        err('invalid-value', `${e.id}:${i.id}: unknown protocol "${i.protocol}"`, [e.id], file);
      let ports: Interface['ports'] = [];
      try {
        ports = parsePorts(i.port);
      } catch (x) {
        err('invalid-port', `${e.id}:${i.id}: ${(x as Error).message}`, [e.id], file);
      }
      interfaces.push({
        id: i.id,
        name: i.name ?? i.id,
        protocol: i.protocol ?? 'tcp',
        ports,
        app: i.app,
        exposure: i.exposure ?? 'internal',
        endpoint: i.endpoint,
        description: i.description,
        meta: i.meta ?? {},
      });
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
    });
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
    for (const z of data.zones ?? []) addZone(z, file);
    for (const e of data.elements ?? []) addElement(e, file);
    for (const c of data.connections ?? []) connSpecs.push({ spec: c, file });
  }

  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const elById = new Map(elements.map((e) => [e.id, e]));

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
    } else if (target.interfaces.length === 1 && c.port === undefined) {
      iface = target.interfaces[0];
    } else if (target.interfaces.length > 1 && c.port === undefined) {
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
      description: c.description,
      data: asList(c.data),
      meta: c.meta ?? {},
      source: { file },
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

  return { landscape: { title, zones, elements, connections, firewall, policies }, findings };
}
