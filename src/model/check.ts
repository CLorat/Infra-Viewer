import { cidrContains, formatPorts, isCidrLike, portCount, portsCover, portsOverlap } from './net.ts';
import { resolve, type SourceFile } from './resolve.ts';
import { accessChecks } from './access.ts';
import { applyRisks, ciaChecks, isoDate, rate } from './risk.ts';
import { statusChecks } from './status.ts';
import type {
  Analysis,
  Connection,
  Element,
  Exposure,
  Finding,
  FirewallRule,
  Interface,
  Landscape,
  PortRange,
  Protocol,
  Reachability,
  Severity,
  Status,
  Trust,
} from './types.ts';

const TRUST_RANK: Record<Trust, number> = { untrusted: 0, partner: 1, low: 2, medium: 3, high: 4, restricted: 5 };

/** Lowest source trust an interface of the given exposure may be reached from. */
const EXPOSURE_MIN_TRUST: Record<Exposure, number> = { public: 0, partner: 1, internal: 2, private: 99 };

export interface AnalyzeOptions {
  /** Reference date for risk acceptance expiry (default: today). */
  now?: Date;
  /** Live status from `npm run sync` (GLPI, Prometheus). */
  status?: Status;
}

export function analyzeFiles(files: SourceFile[], opts: AnalyzeOptions = {}): Analysis {
  const { landscape, findings } = resolve(files);
  return analyze(landscape, findings, opts);
}

/** Helper index over a resolved landscape – shared by the checker and the viewer. */
export class Index {
  readonly zone = new Map<string, Landscape['zones'][number]>();
  readonly el = new Map<string, Element>();
  readonly children = new Map<string, Element[]>();

  constructor(readonly l: Landscape) {
    l.zones.forEach((z) => this.zone.set(z.id, z));
    l.elements.forEach((e) => this.el.set(e.id, e));
    for (const e of l.elements) {
      const k = e.parent ?? '';
      if (!this.children.has(k)) this.children.set(k, []);
      this.children.get(k)!.push(e);
    }
  }

  zoneChain(id: string | undefined): string[] {
    const out: string[] = [];
    let z = id ? this.zone.get(id) : undefined;
    while (z && out.length < 64) {
      out.push(z.id);
      z = z.parent ? this.zone.get(z.parent) : undefined;
    }
    return out;
  }

  elementChain(id: string): string[] {
    const out: string[] = [];
    let e = this.el.get(id);
    while (e && out.length < 64) {
      out.push(e.id);
      e = e.parent ? this.el.get(e.parent) : undefined;
    }
    return out;
  }

  trustOf(el: Element): Trust | undefined {
    return el.zone ? this.zone.get(el.zone)?.trust : undefined;
  }

  /** CIDRs an element is known to live in (own IPs, else the innermost zone with ranges). */
  addressesOf(el: Element): string[] {
    if (el.ips.length) return el.ips;
    for (const z of this.zoneChain(el.zone)) {
      const cidrs = this.zone.get(z)!.cidrs;
      if (cidrs.length) return cidrs;
    }
    return [];
  }

  /** Does a rule/policy endpoint (zone | element | CIDR | any) cover the element? */
  matches(ep: string, el: Element): boolean {
    if (ep === 'any') return true;
    if (this.zone.has(ep)) return this.zoneChain(el.zone).includes(ep);
    if (this.el.has(ep)) return this.elementChain(el.id).includes(ep);
    if (isCidrLike(ep)) {
      const addrs = this.addressesOf(el);
      try {
        return addrs.length > 0 && addrs.every((a) => cidrContains(ep, a));
      } catch {
        return false;
      }
    }
    return false;
  }

  matchesAny(eps: string[], el: Element): boolean {
    return eps.some((ep) => this.matches(ep, el));
  }

  elementsMatching(eps: string[]): Element[] {
    return this.l.elements.filter((e) => this.matchesAny(eps, e));
  }

  /** Is a rule endpoint an untrusted (internet-ish) source? */
  endpointTrust(ep: string): number {
    if (ep === 'any') return 0;
    const z = this.zone.get(ep);
    if (z) return TRUST_RANK[z.trust];
    const e = this.el.get(ep);
    if (e) return TRUST_RANK[this.trustOf(e) ?? 'medium'];
    if (isCidrLike(ep)) {
      // A CIDR is as trusted as the least-trusted zone that it is contained in;
      // if it is not inside any known zone range it is treated as untrusted.
      let best = -1;
      for (const zone of this.l.zones) {
        try {
          if (zone.cidrs.some((c) => cidrContains(c, ep))) best = Math.max(best, TRUST_RANK[zone.trust]);
        } catch {
          /* ignore */
        }
      }
      return best < 0 ? 0 : best;
    }
    return TRUST_RANK.medium;
  }
}

const protoMatch = (rule: Protocol, conn: Protocol) => rule === 'any' || rule === conn;

export function analyze(landscape: Landscape, initial: Finding[] = [], opts: AnalyzeOptions = {}): Analysis {
  const findings: Finding[] = [...initial];
  const add = (severity: Severity, code: string, message: string, refs: string[], file?: string) =>
    findings.push({ severity, code, message, refs, file });

  const ix = new Index(landscape);
  const { connections, firewall, policies } = landscape;

  const connectionRules: Record<string, string[]> = {};
  const connectionFiltered: Record<string, boolean> = {};
  const ruleUsage: Record<string, string[]> = Object.fromEntries(firewall.map((r) => [r.id, []]));

  const decisiveUse = new Set<string>();
  const filtered = (src: Element, dst: Element): boolean => {
    if (!src.zone || !dst.zone) return false;
    if (src.zone !== dst.zone) return true;
    return ix.zoneChain(src.zone).some((z) => ix.zone.get(z)!.microsegmented);
  };

  const ruleMatchesConn = (r: FirewallRule, src: Element, dst: Element, c: Connection) =>
    protoMatch(r.protocol, c.protocol) && portsCover(r.ports, c.ports) && ix.matchesAny(r.from, src) && ix.matchesAny(r.to, dst);

  const ifaceOf = (c: Connection): Interface | undefined =>
    c.toInterface ? ix.el.get(c.to)?.interfaces.find((i) => i.id === c.toInterface) : undefined;

  // ---------------------------------------------------------------------
  // 1. Every boundary-crossing connection must be allowed by the firewall.
  // ---------------------------------------------------------------------
  for (const c of connections) {
    const src = ix.el.get(c.from)!;
    const dst = ix.el.get(c.to)!;
    const f = filtered(src, dst);
    connectionFiltered[c.id] = f;
    const matching = firewall.filter((r) => ruleMatchesConn(r, src, dst, c));
    const allowing = matching.filter((r) => r.action === 'allow');
    connectionRules[c.id] = allowing.map((r) => r.id);
    allowing.forEach((r) => ruleUsage[r.id].push(c.id));
    if (!f) continue;
    const decisive = matching[0];
    if (decisive) decisiveUse.add(decisive.id);
    const label = `${c.from} → ${c.to}${c.toInterface ? ':' + c.toInterface : ''} (${c.protocol}/${formatPorts(c.ports)})`;
    if (!decisive) {
      add('error', 'connection-not-allowed', `${label} crosses ${src.zone} → ${dst.zone} but no firewall rule allows it`, [c.id, c.from, c.to], c.source.file);
    } else if (decisive.action === 'deny') {
      add('error', 'connection-denied', `${label} is blocked by deny rule ${decisive.id}`, [c.id, c.from, c.to, decisive.id], c.source.file);
    }
    if (c.ports.length === 0 && c.protocol !== 'icmp')
      add('warning', 'connection-any-port', `${label} has no port – declare an interface or port`, [c.id, c.from, c.to], c.source.file);

    const srcTrust = TRUST_RANK[ix.trustOf(src) ?? 'medium'];
    const dstTrust = TRUST_RANK[ix.trustOf(dst) ?? 'medium'];
    if (c.encrypted === false) {
      add('warning', 'unencrypted-crossing', `${label} crosses a zone boundary unencrypted`, [c.id, c.from, c.to], c.source.file);
    } else if (c.encrypted === undefined && Math.min(srcTrust, dstTrust) <= TRUST_RANK.partner) {
      add('warning', 'encryption-unknown', `${label} touches an untrusted/partner zone but does not declare encrypted: true`, [c.id, c.from, c.to], c.source.file);
    }
    if (srcTrust <= TRUST_RANK.partner && !c.auth) {
      const iface = ifaceOf(c);
      if (iface?.exposure !== 'public')
        add('info', 'no-auth', `${label} comes from ${src.zone} without declared authentication`, [c.id, c.from, c.to], c.source.file);
    }
  }

  // ---------------------------------------------------------------------
  // 2. Declared intent vs. interface exposure.
  // ---------------------------------------------------------------------
  for (const c of connections) {
    const iface = ifaceOf(c);
    if (!iface) continue;
    const src = ix.el.get(c.from)!;
    const dst = ix.el.get(c.to)!;
    if (!connectionFiltered[c.id]) continue;
    const srcTrust = TRUST_RANK[ix.trustOf(src) ?? 'medium'];
    const violates = iface.exposure === 'private' ? src.zone !== dst.zone : srcTrust < EXPOSURE_MIN_TRUST[iface.exposure];
    if (violates) {
      add(
        'error',
        'exposure-violation',
        `${c.from} (${src.zone}) uses ${dst.id}:${iface.id} which is declared "${iface.exposure}" – raise the exposure or remove the connection`,
        [c.id, c.from, c.to],
        c.source.file,
      );
    }
  }

  // ---------------------------------------------------------------------
  // 3. Firewall rules: unused, too broad, exposing more than declared.
  // ---------------------------------------------------------------------
  const reachability: Reachability[] = [];
  const exposed: Analysis['exposed'] = {};

  for (const r of firewall) {
    if (r.action !== 'allow') continue;
    const used = ruleUsage[r.id].filter((cid) => connectionFiltered[cid]);
    const srcTrust = Math.min(...r.from.map((ep) => ix.endpointTrust(ep)));
    const srcEls = ix.elementsMatching(r.from);
    const dstEls = ix.elementsMatching(r.to);

    if (used.length === 0) {
      add('warning', 'unused-rule', `firewall rule ${r.id} (${r.from.join(',')} → ${r.to.join(',')} ${r.protocol}/${formatPorts(r.ports)}) is not needed by any declared connection`, [r.id], r.source.file);
    }
    if (used.length > 0 && !decisiveUse.has(r.id)) {
      add('warning', 'shadowed-rule', `firewall rule ${r.id} only matches traffic already handled by earlier rules – it is redundant and can be removed`, [r.id], r.source.file);
    }
    if (r.ports.length === 0 && r.protocol !== 'icmp') {
      add(srcTrust === 0 ? 'error' : 'warning', 'any-port-rule', `firewall rule ${r.id} allows any port`, [r.id], r.source.file);
    }
    if (r.from.includes('any') && r.to.includes('any')) {
      add('error', 'any-any-rule', `firewall rule ${r.id} allows any → any`, [r.id], r.source.file);
    }

    // Interfaces this rule opens up
    const opened: Array<{ el: Element; iface: Interface }> = [];
    for (const el of dstEls) {
      // traffic from sources in the same (unfiltered) zone never passes this firewall rule
      if (srcEls.length > 0 && !r.from.some((ep) => ep === 'any' || isCidrLike(ep)) && !srcEls.some((s) => filtered(s, el))) continue;
      for (const iface of el.interfaces) {
        if (!protoMatch(r.protocol, iface.protocol) && iface.protocol !== 'any') continue;
        if (!portsOverlap(r.ports, iface.ports)) continue;
        // ignore if every possible source is in the same unfiltered zone
        opened.push({ el, iface });
      }
    }
    for (const { el, iface } of opened) {
      reachability.push({
        interfaceId: `${el.id}:${iface.id}`,
        element: el.id,
        ruleId: r.id,
        sources: r.from,
        fromUntrusted: srcTrust === 0,
      });
      if (srcTrust === 0) {
        const x = (exposed[el.id] ??= { viaRules: [], interfaces: [] });
        if (!x.viaRules.includes(r.id)) x.viaRules.push(r.id);
        if (!x.interfaces.includes(iface.id)) x.interfaces.push(iface.id);
      }
      const violates =
        iface.exposure === 'private'
          ? !r.from.every((ep) => ep === el.zone || (ix.el.has(ep) && ix.el.get(ep)!.zone === el.zone))
          : srcTrust < EXPOSURE_MIN_TRUST[iface.exposure];
      if (violates) {
        add(
          'error',
          'over-exposed',
          `firewall rule ${r.id} makes ${el.id}:${iface.id} (declared "${iface.exposure}") reachable from ${r.from.join(',')}`,
          [r.id, el.id],
          r.source.file,
        );
      }
    }

    if (used.length > 0) {
      // Destinations / ports opened but never used
      // A firewall only sees host + protocol + port: interfaces sharing those (e.g. several
      // SMB shares on one file server) are indistinguishable, so using one "uses" all of them.
      const socket = (elId: string, i: Interface) => `${elId}|${i.protocol}|${formatPorts(i.ports)}`;
      const usedSockets = new Set(
        used.flatMap((cid) => {
          const c = connections.find((x) => x.id === cid)!;
          const i = ifaceOf(c);
          return i ? [socket(c.to, i)] : [];
        }),
      );
      const extra = opened.filter(({ el, iface }) => !usedSockets.has(socket(el.id, iface))).map(({ el, iface }) => `${el.id}:${iface.id}`);
      if (extra.length) {
        add('warning', 'overbroad-rule', `firewall rule ${r.id} also opens ${extra.join(', ')} which no declared connection needs`, [r.id, ...extra.map((x) => x.split(':')[0])], r.source.file);
      }
      const usedPorts: PortRange[] = used.flatMap((cid) => connections.find((x) => x.id === cid)!.ports);
      const uniq = new Set(usedPorts.flatMap((p) => (p.to - p.from < 4096 ? Array.from({ length: p.to - p.from + 1 }, (_, i) => p.from + i) : [])));
      if (r.ports.length > 0 && uniq.size > 0 && portCount(r.ports) > uniq.size) {
        add('warning', 'overbroad-ports', `firewall rule ${r.id} allows ports ${formatPorts(r.ports)} but only ${[...uniq].sort((a, b) => a - b).join(',')} are used`, [r.id], r.source.file);
      }
      // Source broader than needed (only for trusted, enumerable sources)
      if (srcTrust > 0 && r.from.some((ep) => !ix.el.has(ep))) {
        const usedSrc = new Set(used.map((cid) => connections.find((x) => x.id === cid)!.from));
        const usedSrcChains = new Set([...usedSrc].flatMap((id) => ix.elementChain(id)));
        const unnecessary = srcEls.filter((e) => e.kind !== 'person' && !usedSrcChains.has(e.id) && !(ix.children.get(e.id)?.length));
        if (unnecessary.length > 0 && usedSrc.size <= 3) {
          add('info', 'broad-source', `firewall rule ${r.id} allows ${srcEls.length} source elements; only ${[...usedSrc].join(', ')} need it`, [r.id, ...usedSrc], r.source.file);
        }
      }
    }

    // Rule targets an element directly on a port it does not declare
    for (const ep of r.to) {
      const el = ix.el.get(ep);
      if (!el || ix.children.get(el.id)?.length) continue;
      const declared = el.interfaces.filter((i) => portsOverlap(r.ports, i.ports));
      if (declared.length === 0) {
        add('warning', 'undeclared-port', `firewall rule ${r.id} opens ${r.protocol}/${formatPorts(r.ports)} on ${el.id}, which declares no interface on that port`, [r.id, el.id], r.source.file);
      }
    }
  }

  // public interfaces nobody can reach
  for (const el of landscape.elements) {
    for (const iface of el.interfaces) {
      if (iface.exposure !== 'public') continue;
      const reachable =
        reachability.some((x) => x.interfaceId === `${el.id}:${iface.id}` && x.fromUntrusted) ||
        ix.trustOf(el) === 'untrusted';
      if (!reachable) {
        add('info', 'public-not-reachable', `${el.id}:${iface.id} is declared public but no firewall rule opens it to an untrusted zone`, [el.id], el.source.file);
      }
      const t = ix.trustOf(el);
      if (t && TRUST_RANK[t] >= TRUST_RANK.high) {
        add('warning', 'public-in-trusted-zone', `${el.id}:${iface.id} is public but runs in ${t}-trust zone ${el.zone}`, [el.id], el.source.file);
      }
    }
  }

  // ---------------------------------------------------------------------
  // 4. Policies
  // ---------------------------------------------------------------------
  for (const p of policies) {
    if (p.deny) {
      const d = p.deny;
      for (const c of connections) {
        const src = ix.el.get(c.from)!;
        const dst = ix.el.get(c.to)!;
        if (ix.matchesAny(d.from, src) && ix.matchesAny(d.to, dst) && portsOverlap(d.ports, c.ports)) {
          add(p.severity, 'policy-violation', `connection ${c.from} → ${c.to} violates policy ${p.id}${p.description ? ` (${p.description})` : ''}`, [c.id, c.from, c.to, p.id], c.source.file);
        }
      }
      const polSrc = new Set(ix.elementsMatching(d.from).map((e) => e.id));
      const polDst = new Set(ix.elementsMatching(d.to).map((e) => e.id));
      for (const r of firewall) {
        if (r.action !== 'allow' || !portsOverlap(d.ports, r.ports)) continue;
        const srcHit = r.from.some((ep) => d.from.includes(ep) || d.from.includes('any')) || ix.elementsMatching(r.from).some((e) => polSrc.has(e.id));
        const dstHit = r.to.some((ep) => d.to.includes(ep) || d.to.includes('any')) || ix.elementsMatching(r.to).some((e) => polDst.has(e.id));
        if (srcHit && dstHit) {
          add(p.severity, 'policy-violation', `firewall rule ${r.id} violates policy ${p.id}${p.description ? ` (${p.description})` : ''}`, [r.id, p.id], r.source.file);
        }
      }
    }
    if (p.requireEncryption) {
      const q = p.requireEncryption;
      for (const c of connections) {
        if (c.encrypted === true) continue;
        if (ix.matchesAny(q.from, ix.el.get(c.from)!) && ix.matchesAny(q.to, ix.el.get(c.to)!)) {
          add(p.severity, 'policy-violation', `connection ${c.from} → ${c.to} must be encrypted (policy ${p.id})`, [c.id, c.from, c.to, p.id], c.source.file);
        }
      }
    }
  }

  // ---------------------------------------------------------------------
  // 5. Protection needs (CIA), risk rating and the risk register
  // ---------------------------------------------------------------------
  accessChecks(landscape, ix, filtered, add);
  ciaChecks(landscape, ix, connectionFiltered, add);
  const now = opts.now ?? new Date();
  const ops = opts.status ? statusChecks(landscape, ix, opts.status, now, add) : undefined;
  const keyOf = (f: Finding) => `${f.code}:${f.refs.join(',')}`;
  for (const f of findings) {
    f.key = keyOf(f);
    f.rating = rate(f, landscape, ix, exposed);
  }
  applyRisks(landscape, findings, ix, now, add);
  for (const f of findings) f.key ??= keyOf(f);

  const order: Record<Severity, number> = { error: 0, warning: 1, info: 2 };
  const lvl = (f: Finding) => ['low', 'medium', 'high', 'critical'].indexOf(f.rating?.level ?? 'low');
  findings.sort((a, b) => Number(!!a.accepted) - Number(!!b.accepted) || order[a.severity] - order[b.severity] || lvl(b) - lvl(a) || a.code.localeCompare(b.code));
  return { landscape, findings, connectionRules, connectionFiltered, ruleUsage, exposed, reachability, asOf: isoDate(now), ops };
}
