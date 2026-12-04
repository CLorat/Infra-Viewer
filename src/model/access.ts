import { ciaLabel, ciaRank } from './cia.ts';
import type { Index } from './check.ts';
import { cidrContains, formatPorts, portsOverlap } from './net.ts';
import type { CiaLevel, Element, Interface, Landscape, Severity } from './types.ts';

// ---------------------------------------------------------------------------
// Roles, device profiles and VPNs
//   * device baseline: the strictest C/I of anything the roles on a device can reach
//   * over-reach: the firewall sees networks, not roles – roles sharing a network
//     can reach everything any of them needs
//   * privileged access only from dedicated devices
//   * VPN traffic selectors, address pools, crypto
// ---------------------------------------------------------------------------

type Add = (severity: Severity, code: string, message: string, refs: string[], file?: string) => void;

const WEAK_CRYPTO = /\b(3?des|md5|sha1|dh(1|2|5)|modp(768|1024)|ikev1|aggressive)\b/i;
const MAX_LIST = 6;
const list = (xs: string[]) => (xs.length > MAX_LIST ? `${xs.slice(0, MAX_LIST).join(', ')} … (+${xs.length - MAX_LIST})` : xs.join(', '));

export interface Reach {
  /** socket key "element|proto|ports" → interface labels and the rules that open it. */
  sockets: Map<string, { labels: string[]; element: string; rules: string[] }>;
}

const socketOf = (elId: string, i: Interface) => `${elId}|${i.protocol}|${formatPorts(i.ports)}`;

/** What the firewall lets an element reach in other zones (allow rules only, first match ignored). */
export function reachFrom(l: Landscape, ix: Index, src: Element, filtered: (a: Element, b: Element) => boolean): Reach {
  const sockets: Reach['sockets'] = new Map();
  for (const r of l.firewall) {
    if (r.action !== 'allow' || !ix.matchesAny(r.from, src)) continue;
    for (const d of ix.elementsMatching(r.to)) {
      if (d.id === src.id || !filtered(src, d)) continue;
      for (const i of d.interfaces) {
        if (r.protocol !== 'any' && i.protocol !== 'any' && r.protocol !== i.protocol) continue;
        if (!portsOverlap(r.ports, i.ports)) continue;
        const k = socketOf(d.id, i);
        const x = sockets.get(k) ?? sockets.set(k, { labels: [], element: d.id, rules: [] }).get(k)!;
        if (!x.labels.includes(`${d.id}:${i.id}`)) x.labels.push(`${d.id}:${i.id}`);
        if (!x.rules.includes(r.id)) x.rules.push(r.id);
      }
    }
  }
  return { sockets };
}

/** Sockets a list of "element:interface" targets stands for. */
function targetSockets(ix: Index, targets: string[]): Set<string> {
  const out = new Set<string>();
  for (const t of targets) {
    const [elId, ifId] = t.split(':');
    const el = ix.el.get(elId);
    if (!el) continue;
    for (const i of el.interfaces) if (!ifId || i.id === ifId) out.add(socketOf(elId, i));
  }
  return out;
}

export function accessChecks(l: Landscape, ix: Index, filtered: (a: Element, b: Element) => boolean, add: Add) {
  const roleById = new Map(l.roles.map((r) => [r.id, r]));
  const levelOrder: CiaLevel[] = ['normal', 'high', 'very-high'];

  // 1. Device baselines from what the roles on a device can reach
  const profileLevel = new Map<string, CiaLevel>();
  for (const p of l.profiles) {
    let level: CiaLevel | undefined;
    let why = '';
    for (const rid of p.roles) {
      const role = roleById.get(rid)!;
      if (role.privileged && ciaRank(level) < ciaRank('very-high')) {
        // admin access reaches everything behind the jump host – always the strictest baseline
        level = 'very-high';
        why = `${role.name} is a privileged role`;
      }
      for (const t of role.access) {
        const el = ix.el.get(t.split(':')[0]);
        const cia = el?.cia;
        if (!cia) continue;
        for (const d of ['c', 'i'] as const) {
          if (ciaRank(cia[d]) > ciaRank(level)) {
            level = cia[d];
            why = `${role.name} → ${el!.name} (${d === 'c' ? 'confidentiality' : 'integrity'} ${ciaLabel(cia[d])})`;
          }
        }
      }
    }
    p.level = level ?? (p.roles.length ? 'normal' : undefined);
    p.levelWhy = why || undefined;
    if (p.level) profileLevel.set(p.id, p.level);
    // baselines are cumulative: a higher level includes the lower ones
    const upTo = p.level ? levelOrder.slice(0, levelOrder.indexOf(p.level) + 1) : [];
    p.required = [...new Set(upTo.flatMap((lv) => l.baselines[lv] ?? []))];
    p.missing = p.required.filter((c) => !p.controls.includes(c));
    const refs = [...p.elements];
    if (!p.managedBy && p.level && ciaRank(p.level) >= ciaRank('high')) {
      add('warning', 'unmanaged-device', `${p.name} is not managed (no "managedBy") but can reach ${why}`, refs, p.source.file);
    }
    if (p.missing.length) {
      add(
        'warning',
        'device-baseline',
        `${p.name} needs baseline "${ciaLabel(p.level!)}"${why ? ` because ${why}` : ''} – not enforced yet: ${p.missing.join(', ')}`,
        refs,
        p.source.file,
      );
    }
  }

  // 2. What each device network can reach vs. what its roles need
  const reachCache = new Map<string, Reach>();
  const reachOf = (el: Element) => reachCache.get(el.id) ?? reachCache.set(el.id, reachFrom(l, ix, el, filtered)).get(el.id)!;
  for (const p of l.profiles) {
    for (const rid of p.roles) {
      const role = roleById.get(rid)!;
      const need = targetSockets(ix, role.access);
      // one finding per role and device profile, over all its networks (on site, VPN pools)
      const extra = new Map<string, { labels: string[]; element: string; rules: string[] }>();
      const nets: string[] = [];
      for (const elId of p.elements) {
        const el = ix.el.get(elId);
        if (!el?.zone) continue;
        let hit = false;
        for (const [k, x] of reachOf(el).sockets) {
          if (need.has(k)) continue;
          hit = true;
          const cur = extra.get(k) ?? extra.set(k, { labels: x.labels, element: x.element, rules: [] }).get(k)!;
          x.rules.forEach((r) => !cur.rules.includes(r) && cur.rules.push(r));
        }
        if (hit) nets.push(el.vpn ? `via ${l.vpns.find((v) => v.id === el.vpn)?.name ?? el.vpn}` : `in ${ix.zone.get(el.zone)?.name ?? el.zone}`);
      }
      if (!extra.size) continue;
      const entries = [...extra.entries()];
      const neededBy = (k: string) => l.roles.filter((r) => r.id !== rid && targetSockets(ix, r.access).has(k)).map((r) => r.name);
      const byOthers = entries.filter(([k]) => neededBy(k).length);
      const byNobody = entries.filter(([k]) => !neededBy(k).length);
      const sensitive = entries.some(([, x]) => {
        const c = ix.el.get(x.element)?.cia;
        return c && (ciaRank(c.c) >= 1 || ciaRank(c.i) >= 1);
      });
      const parts: string[] = [];
      if (byOthers.length) parts.push(`${list(byOthers.map(([k, x]) => `${x.labels.join('/')} (for ${neededBy(k).join(', ')})`))} because the roles share the network`);
      if (byNobody.length) parts.push(`${list(byNobody.map(([, x]) => `${x.labels.join('/')} (via ${x.rules.join(',')})`))} which no role needs`);
      add(
        sensitive ? 'warning' : 'info',
        'role-overreach',
        `${role.name} on ${p.name} (${nets.join(', ')}) can also reach ${parts.join('; and ')} – separate the roles into their own VLAN / VPN pool or narrow the rules`,
        [...p.elements, ...new Set(entries.map(([, x]) => x.element))],
        p.source.file,
      );
    }
  }

  // 3. Privileged access
  for (const role of l.roles.filter((r) => r.privileged)) {
    for (const pid of role.profiles) {
      const p = l.profiles.find((x) => x.id === pid)!;
      const others = p.roles.filter((r) => !roleById.get(r)!.privileged);
      if (others.length)
        add('warning', 'privileged-shared-device', `${p.name} is used by privileged role ${role.name} and by ${others.join(', ')} – admins need dedicated devices`, p.elements, p.source.file);
    }
    const need = targetSockets(ix, role.access);
    const privilegedEls = new Set(l.profiles.filter((p) => p.roles.length && p.roles.every((r) => roleById.get(r)!.privileged)).flatMap((p) => p.elements));
    for (const p of l.profiles) {
      for (const elId of p.elements) {
        if (privilegedEls.has(elId)) continue;
        const el = ix.el.get(elId);
        if (!el?.zone) continue;
        const hits = [...reachOf(el).sockets.entries()].filter(([k]) => need.has(k));
        if (hits.length)
          add(
            'warning',
            'privileged-target-reachable',
            `${list(hits.map(([, x]) => `${x.labels[0]} (via ${x.rules.join(',')})`))} – needed by privileged role ${role.name} – is reachable from ${el.name}`,
            [elId, ...hits.map(([, x]) => x.element)],
            p.source.file,
          );
      }
    }
  }

  // 4. VPNs
  for (const v of l.vpns) {
    const crypto = [v.ike, v.proposal].filter(Boolean).join(' ');
    if (crypto && WEAK_CRYPTO.test(crypto)) add('warning', 'vpn-weak-crypto', `vpn ${v.name} uses weak crypto (${crypto})`, [], v.source.file);
    if (!crypto) add('info', 'vpn-crypto-unknown', `vpn ${v.name} declares no ike / proposal`, [], v.source.file);

    if (v.type === 'point-to-site') {
      const top = v.pools.map((pl) => profileLevel.get(pl.profile)).sort((a, b) => ciaRank(b) - ciaRank(a))[0];
      if (top && ciaRank(top) >= ciaRank('high') && !v.auth.some((a) => /mfa/i.test(a)))
        add('warning', 'vpn-no-mfa', `vpn ${v.name} gives access to systems with ${ciaLabel(top)} protection needs but requires no MFA (auth: ${v.auth.join(', ') || 'none'})`, [], v.source.file);
      for (const pl of v.pools) {
        const own = new Set(ix.zoneChain(pl.zone));
        for (const z of l.zones) {
          if (own.has(z.id) || ix.zoneChain(z.id).includes(pl.zone)) continue;
          const clash = z.cidrs.filter((c) => c !== '0.0.0.0/0' && (safe(() => cidrContains(c, pl.cidr)) || safe(() => cidrContains(pl.cidr, c))));
          if (clash.length) add('error', 'vpn-pool-overlap', `vpn ${v.name}: pool ${pl.cidr} (${pl.profile}) overlaps zone ${z.id} (${clash.join(', ')})`, [pl.element], v.source.file);
        }
      }
      // with one pool for several roles the firewall cannot keep them apart – covered by role-overreach
    } else if (v.sites.length === 2) {
      const sideOf = (e: Element) => v.sites.findIndex((s) => ix.zoneChain(e.zone).some((z) => s.zones.includes(z)));
      const usedNets = new Set<string>();
      const usedZones = new Set<string>();
      for (const c of l.connections) {
        const src = ix.el.get(c.from);
        const dst = ix.el.get(c.to);
        if (!src || !dst) continue;
        const a = sideOf(src);
        const b = sideOf(dst);
        if (a < 0 || b < 0 || a === b) continue;
        let ok = true;
        for (const [e, side] of [[src, a], [dst, b]] as const) {
          ix.zoneChain(e.zone).forEach((z) => usedZones.add(z));
          for (const addr of ix.addressesOf(e)) {
            const net = v.sites[side].networks.find((n) => safe(() => cidrContains(n, addr)));
            if (net) usedNets.add(`${side}|${net}`);
            else ok = false;
          }
        }
        if (!ok)
          add(
            'error',
            'vpn-not-covered',
            `${c.from} → ${c.to} goes through ${v.name} but ${ix.addressesOf(src).join(' ')} → ${ix.addressesOf(dst).join(' ')} is not inside the tunnel networks – it will not pass`,
            [c.id, c.from, c.to],
            v.source.file,
          );
      }
      v.sites.forEach((s, side) => {
        for (const n of s.networks) {
          if (!usedNets.has(`${side}|${n}`)) {
            add('warning', 'vpn-selector-unused', `vpn ${v.name}: network ${n} behind ${s.gateway} is not used by any connection between the sites`, [], v.source.file);
            continue;
          }
          const idle = l.zones.filter((z) => z.cidrs.length && z.cidrs.every((c) => safe(() => cidrContains(n, c))) && !usedZones.has(z.id)).map((z) => z.id);
          if (idle.length) add('info', 'vpn-selector-broad', `vpn ${v.name}: network ${n} also covers ${idle.join(', ')}, which no connection between the sites needs`, [], v.source.file);
        }
      });
    }
  }
}

function safe(f: () => boolean): boolean {
  try {
    return f();
  } catch {
    return false;
  }
}
