import { CIA_DIM_LABEL, ciaLabel, ciaRank, ownCia } from './cia.ts';
import type { Index } from './check.ts';
import type { Analysis, CiaDim, CiaLevel, Element, Finding, Landscape, RiskLevel, RiskMatchSpec, Severity } from './types.ts';

type Add = (severity: Severity, code: string, message: string, refs: string[], file?: string) => void;

const RISK_LEVELS: RiskLevel[] = ['low', 'medium', 'high', 'critical'];
const riskRank = (l: RiskLevel) => RISK_LEVELS.indexOf(l);

/** Kinds that are deployed software or data stores – where redundancy matters. */
const COMPONENT_KINDS = new Set(['service', 'webapp', 'function', 'database', 'queue', 'cache', 'storage', 'fileshare', 'loadbalancer', 'gateway', 'proxy', 'directory', 'mail']);

const strongest = (e: Element | undefined, dims: CiaDim[]): { level: CiaLevel; dim?: CiaDim } => {
  const own = e ? ownCia(e) : undefined;
  let best: { level: CiaLevel; dim?: CiaDim } = { level: 'normal' };
  if (own) for (const d of dims) if (ciaRank(own[d]) > ciaRank(best.level)) best = { level: own[d], dim: d };
  return best;
};

/** Where a value comes from, readable: "process outbound-shipping → system wms-new". */
export function ciaOrigin(why: string[]): string {
  return why.map((w) => w.replace(':', ' ')).join(' → ');
}

// ---------------------------------------------------------------------------
// Checks driven by protection needs
// ---------------------------------------------------------------------------
export function ciaChecks(l: Landscape, ix: Index, filtered: Record<string, boolean>, add: Add) {
  for (const c of l.connections) {
    if (c.type === 'monitoring' || c.type === 'dns') continue;
    const src = ix.el.get(c.from);
    const dst = ix.el.get(c.to);
    const ci = [strongest(src, ['c', 'i']), strongest(dst, ['c', 'i'])].sort((a, b) => ciaRank(b.level) - ciaRank(a.level))[0];
    if (ciaRank(ci.level) < ciaRank('high') || !ci.dim) continue;
    const label = `${c.from} → ${c.to}${c.toInterface ? ':' + c.toInterface : ''}`;
    const need = `${CIA_DIM_LABEL[ci.dim].toLowerCase()} ${ciaLabel(ci.level)}`;
    if (filtered[c.id] && c.encrypted === undefined) {
      add('warning', 'cia-encryption-unknown', `${label} crosses a zone boundary without declaring encryption, but needs ${need}`, [c.id, c.from, c.to], c.source.file);
    } else if (!filtered[c.id] && c.encrypted === false && ci.level === 'very-high') {
      add('warning', 'cia-plaintext', `${label} is unencrypted inside ${src?.zone} but needs ${need}`, [c.id, c.from, c.to], c.source.file);
    }
    // integrity: who calls must be known
    const iface = c.toInterface ? dst?.interfaces.find((i) => i.id === c.toInterface) : undefined;
    const di = strongest(dst, ['i']);
    if (filtered[c.id] && !c.auth && ciaRank(di.level) >= ciaRank('high') && iface?.exposure !== 'public' && c.type !== 'backup' && c.type !== 'replication' && !c.aspect) {
      add('info', 'cia-no-auth', `${label} declares no authentication, but ${c.to} needs integrity ${ciaLabel(di.level)}`, [c.id, c.from, c.to], c.source.file);
    }
  }

  const unknownRedundancy = new Map<string, string[]>();
  for (const e of l.elements) {
    const own = ownCia(e);
    if (!own) continue;
    const trust = ix.trustOf(e);
    if (ciaRank(own.c) >= ciaRank('high') && (trust === 'low' || trust === 'untrusted' || trust === 'partner')) {
      add('warning', 'cia-zone', `${e.id} needs confidentiality ${ciaLabel(own.c)} (${ciaOrigin(own.why.c)}) but runs in ${trust}-trust zone ${e.zone}`, [e.id], e.source.file);
    }
    if (own.a === 'very-high' && COMPONENT_KINDS.has(e.kind)) {
      if (e.redundancy === 'none') {
        add('warning', 'cia-spof', `${e.id} needs availability very high (${ciaOrigin(own.why.a)}) but has no redundancy – single point of failure`, [e.id], e.source.file);
      } else if (!e.redundancy) {
        const sys = own.why.a.find((w) => w.startsWith('system:'))?.slice(7) ?? '';
        unknownRedundancy.set(sys, [...(unknownRedundancy.get(sys) ?? []), e.id]);
      }
    }
  }
  for (const [sys, ids] of unknownRedundancy) {
    add('info', 'redundancy-unknown', `system ${sys} needs availability very high – declare "redundancy" for ${ids.join(', ')}`, ids, ix.el.get(ids[0])?.source.file);
  }
}

// ---------------------------------------------------------------------------
// Rating: likelihood (severity, internet exposure) × impact (protection needs)
// ---------------------------------------------------------------------------

/** Model-integrity and bookkeeping findings are not risks. */
const NOT_RATED = new Set([
  'unknown-ref', 'duplicate-id', 'invalid-id', 'invalid-value', 'invalid-port', 'invalid-cidr', 'invalid-ip', 'invalid-file', 'invalid-rule',
  'ambiguous-interface', 'cycle', 'no-zone', 'unknown-kind', 'missing-icon', 'empty-system', 'cia-lowered', 'cia-missing',
  'system-without-process', 'process-without-systems', 'redundancy-unknown', 'role-without-device', 'shared-device-without-role', 'vpn-crypto-unknown',
  'inventory-missing', 'inventory-ip-mismatch', 'inventory-inactive', 'inventory-stale', 'inventory-unmodelled', 'profile-count',
  'monitoring-unmodelled', 'status-stale',
]);
const AVAILABILITY = new Set(['connection-not-allowed', 'connection-denied', 'cia-spof', 'shadowed-rule', 'vpn-not-covered', 'target-down', 'alert-firing', 'monitoring-missing']);
const CONF_INTEGRITY = new Set([
  'unencrypted-crossing', 'encryption-unknown', 'cia-encryption-unknown', 'cia-plaintext', 'cia-zone', 'cia-no-auth', 'no-auth',
  'over-exposed', 'exposure-violation', 'any-any-rule', 'any-port-rule', 'overbroad-rule', 'overbroad-ports', 'broad-source',
  'undeclared-port', 'unused-rule', 'public-in-trusted-zone', 'policy-violation',
  'role-overreach', 'privileged-target-reachable', 'privileged-shared-device', 'device-baseline', 'unmanaged-device',
  'vpn-weak-crypto', 'vpn-no-mfa', 'vpn-pool-overlap', 'vpn-selector-broad', 'vpn-selector-unused',
]);

const SCORE_LEVEL = (score: number): RiskLevel => (score >= 9 ? 'critical' : score >= 6 ? 'high' : score >= 3 ? 'medium' : 'low');

export function rate(f: Finding, l: Landscape, ix: Index, exposed: Analysis['exposed']): Finding['rating'] {
  if (NOT_RATED.has(f.code) || f.code.startsWith('risk-')) return undefined;
  const dims: CiaDim[] = AVAILABILITY.has(f.code) ? ['a'] : CONF_INTEGRITY.has(f.code) ? ['c', 'i'] : ['c', 'i', 'a'];
  // elements the finding is about (connections → both ends, rules → what they open)
  const els = new Set<string>();
  for (const r of f.refs) {
    if (ix.el.has(r)) els.add(r);
    const c = l.connections.find((x) => x.id === r);
    if (c) [c.from, c.to].forEach((x) => els.add(x));
    const rule = l.firewall.find((x) => x.id === r);
    if (rule) ix.elementsMatching(rule.to).forEach((e) => els.add(e.id));
  }
  let impact: CiaLevel = 'normal';
  for (const id of els) {
    const el = ix.el.get(id);
    // a device is as sensitive as the most sensitive thing its users can reach
    const lvl = el?.profile ? l.profiles.find((p) => p.id === el.profile)?.level : undefined;
    const cia = el?.cia ?? (lvl ? { c: lvl, i: lvl, a: 'normal' as CiaLevel } : undefined);
    if (cia) for (const d of dims) if (ciaRank(cia[d]) > ciaRank(impact)) impact = cia[d];
  }
  // findings about a whole system (e.g. an alert labelled system=wms-new)
  for (const r of f.refs) {
    const s = ix.el.has(r) ? undefined : l.systems.find((x) => x.id === r);
    if (s) for (const d of dims) if (ciaRank(s.cia[d]) > ciaRank(impact)) impact = s.cia[d];
  }
  let likelihood = f.severity === 'error' ? 3 : f.severity === 'warning' ? 2 : 1;
  if ([...els].some((id) => exposed[id])) likelihood = Math.min(3, likelihood + 1);
  return { level: SCORE_LEVEL(likelihood * (ciaRank(impact) + 1)), impact, dims };
}

// ---------------------------------------------------------------------------
// Risk register: match findings, acceptance and expiry
// ---------------------------------------------------------------------------

const matches = (m: RiskMatchSpec, f: Finding) => {
  const codes = m.code === undefined ? [] : Array.isArray(m.code) ? m.code : [m.code];
  if (codes.length && !codes.includes(f.code)) return false;
  const refs = [...(m.refs ?? []), ...(m.from ? [m.from] : []), ...(m.to ? [m.to] : [])];
  if (!refs.every((r) => f.refs.includes(r))) return false;
  if (m.message && !f.message.includes(m.message)) return false;
  return codes.length > 0 || refs.length > 0 || !!m.message;
};

const DAY = 86_400_000;
export const isoDate = (d: Date) => d.toISOString().slice(0, 10);

export function applyRisks(l: Landscape, findings: Finding[], ix: Index, now: Date, add: Add) {
  const today = Date.parse(isoDate(now));
  for (const r of l.risks) {
    r.findings = [];
    r.accepted = false;
    r.expired = false;
    r.daysLeft = r.until ? Math.round((Date.parse(r.until) - today) / DAY) : undefined;
    const ref = `risk:${r.id}`;
    if (r.status === 'accepted') {
      const missing = (['owner', 'until', 'reason'] as const).filter((k) => !r[k]);
      if (missing.length) {
        add('error', 'risk-incomplete', `risk ${r.id} is accepted without ${missing.join(', ')} – the acceptance is not valid`, [ref], r.source.file);
      } else if (r.daysLeft! < 0) {
        r.expired = true;
        add('error', 'risk-expired', `acceptance of risk ${r.id} "${r.title}" expired on ${r.until} – decide again or fix it`, [ref, ...r.elements], r.source.file);
      } else {
        r.accepted = true;
        if (r.daysLeft! <= 30) add('warning', 'risk-expiring', `acceptance of risk ${r.id} "${r.title}" expires in ${r.daysLeft} day(s) (${r.until})`, [ref, ...r.elements], r.source.file);
      }
    }
  }

  for (const f of findings) {
    if (f.code.startsWith('risk-')) continue;
    // prefer a valid acceptance if several risks cover the same finding
    const covering = l.risks.filter((r) => r.status !== 'closed' && r.covers.some((m) => matches(m, f)));
    const r = covering.find((x) => x.accepted) ?? covering[0];
    if (!r) continue;
    f.risk = r.id;
    f.accepted = r.accepted;
    r.findings.push(f.key!);
  }

  for (const r of l.risks) {
    const ref = `risk:${r.id}`;
    const covered = findings.filter((f) => f.risk === r.id);
    if (!r.meta.manualLevel) {
      if (covered.length) {
        r.level = covered.map((f) => f.rating?.level ?? 'low').sort((a, b) => riskRank(b) - riskRank(a))[0];
      } else if (!r.covers.length) {
        // manual risk without a level: derive from what it affects
        const cias = [...r.elements.map((id) => ix.el.get(id)?.cia), ...r.systems.map((id) => l.systems.find((x) => x.id === id)?.cia)];
        const top = Math.max(-1, ...cias.flatMap((c) => (c ? [ciaRank(c.c), ciaRank(c.i), ciaRank(c.a)] : [])));
        r.level = top >= 0 ? (['low', 'medium', 'high'] as RiskLevel[])[top] : 'medium';
      }
    }
    if (r.covers.length && !covered.length && r.status !== 'closed') {
      add('warning', 'risk-stale', `risk ${r.id} "${r.title}" covers no current finding – close it if it is fixed, or correct "covers"`, [ref], r.source.file);
    }
    if (r.status === 'closed' && r.covers.length && findings.some((f) => r.covers.some((m) => matches(m, f)) && !f.code.startsWith('risk-'))) {
      add('warning', 'risk-reopened', `risk ${r.id} "${r.title}" is closed but its finding still exists`, [ref], r.source.file);
    }
    if (!r.covers.length && (r.status === 'open' || r.status === 'mitigating')) {
      add(r.level === 'critical' ? 'error' : 'warning', 'risk-open', `risk ${r.id} "${r.title}" is ${r.status} (${r.level}) and not accepted`, [ref, ...r.elements], r.source.file);
      const f = findings[findings.length - 1];
      f.rating = { level: r.level, impact: 'normal', dims: ['c', 'i', 'a'] };
      f.risk = r.id;
    }
  }
}

/** Findings that count as problems: everything not covered by a valid acceptance. */
export const isProblem = (f: Finding) => !f.accepted;

