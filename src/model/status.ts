import { cidrContains, isCidrLike } from './net.ts';
import type { Index } from './check.ts';
import type { Element, ElementOps, InventoryAsset, InventoryMatchSpec, Landscape, MonitorAlert, MonitorTarget, OpsInfo, Severity, Status } from './types.ts';

// ---------------------------------------------------------------------------
// Live status (GLPI inventory + tickets, Prometheus targets + alerts) matched to
// the model, and the checks that compare intent (YAML) with reality.
// ---------------------------------------------------------------------------

type Add = (severity: Severity, code: string, message: string, refs: string[], file?: string) => void;

/** Kinds that are always an asset of their own (a box with a serial number or a VM). */
const BOX_KINDS = new Set(['host', 'vm', 'firewall', 'router', 'switch', 'printer', 'scanner', 'device', 'storage', 'cluster', 'backup']);
/** Kinds that run *on* an asset and are never inventoried themselves. */
const SOFT_KINDS = new Set(['database', 'queue', 'cache', 'namespace', 'container', 'function', 'saas', 'external', 'person', 'system', 'webapp']);

const DEFAULT_INACTIVE = 'retired|decommission|scrap|stock|broken|ausgemustert|lager|defekt';

const asList = <T>(v: T | T[] | undefined): T[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || (s.includes(':') && /^[0-9a-f:]+$/i.test(s));
/** "PG-01.corp.local" → "pg-01"; IPs unchanged. */
export const shortName = (s: string) => {
  const n = s.trim().toLowerCase();
  return isIp(n) ? n : n.split('.')[0];
};
/** "https://wms-api.corp.local:8443/metrics" → { host: "wms-api", port: 8443 } */
export function hostOf(instance: string): { host: string; port?: number } {
  let s = instance.trim().replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
  let port: number | undefined;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (v6) return { host: v6[1].toLowerCase(), port: v6[2] ? Number(v6[2]) : undefined };
  const m = /^(.*):(\d+)$/.exec(s);
  if (m && !m[1].includes(':')) {
    s = m[1];
    port = Number(m[2]);
  }
  return { host: shortName(s), port };
}

/** Full lower-case host name of a URL / host:port (no short-name cut). */
const endpointHost = (s: string) => s.trim().split(/\s/)[0].toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '');

/** Elements that should exist in GLPI. */
export function expectsInventory(e: Element, ix: Index): boolean {
  if (e.inventory === false || e.profile) return false;
  if (e.inventory) return true;
  if (BOX_KINDS.has(e.kind)) return true;
  if (SOFT_KINDS.has(e.kind)) return false;
  const trust = ix.trustOf(e);
  if (trust === 'untrusted' || trust === 'partner') return false;
  const parent = e.parent ? ix.el.get(e.parent) : undefined;
  return e.ips.some((ip) => !ip.includes('/')) && (!parent || ['host', 'vm', 'system'].includes(parent.kind));
}

const profileMatches = (m: InventoryMatchSpec, a: InventoryAsset) => {
  const eq = (want: string | string[] | undefined, have: string | undefined) =>
    want === undefined || asList(want).some((w) => w.toLowerCase() === (have ?? '').toLowerCase());
  if (!eq(m.itemtype ?? 'Computer', a.itemtype)) return false;
  if (!eq(m.type, a.type) || !eq(m.group, a.group)) return false;
  if (m.name) {
    try {
      if (!new RegExp(m.name, 'i').test(a.name)) return false;
    } catch {
      return false;
    }
  }
  return m.type !== undefined || m.group !== undefined || m.name !== undefined;
};

class Matcher {
  private byName = new Map<string, Element[]>();
  private byInstance = new Map<string, Element[]>();
  private byIp = new Map<string, Element[]>();
  private byEndpoint = new Map<string, Element[]>();
  private ranges: Array<{ cidr: string; el: Element }> = [];

  constructor(
    l: Landscape,
    private ix: Index,
  ) {
    const push = (m: Map<string, Element[]>, k: string, e: Element) => (m.get(k) ?? m.set(k, []).get(k)!).push(e);
    for (const e of l.elements) {
      if (e.profile) continue;
      for (const n of e.inventory || [e.hostname ?? e.id]) push(this.byName, shortName(n), e);
      for (const i of e.monitor || []) push(this.byInstance, i.trim().toLowerCase(), e);
      // public endpoints ("shop.example.com", "https://…") – for blackbox probes
      for (const i of e.interfaces) if (i.endpoint) push(this.byEndpoint, endpointHost(i.endpoint), e);
      for (const ip of e.ips) {
        if (!isCidrLike(ip)) continue;
        if (ip.includes('/') && !ip.endsWith('/32')) this.ranges.push({ cidr: ip, el: e });
        else push(this.byIp, ip.replace(/\/32$/, ''), e);
      }
    }
  }

  /** Several elements share a name / IP (service VIP on a host …): pick the most likely one. */
  private pick(cands: Element[], score: (e: Element) => number): Element | undefined {
    return [...cands].sort((a, b) => score(b) - score(a))[0];
  }

  asset(a: InventoryAsset): Element | undefined {
    const score = (e: Element) => (e.inventory ? 4 : 0) + (expectsInventory(e, this.ix) ? 2 : 0) + (BOX_KINDS.has(e.kind) ? 1 : 0);
    const named = (this.byName.get(shortName(a.name)) ?? []).filter((e) => e.inventory !== false);
    if (named.length) return this.pick(named, score);
    const byIp = a.ips.flatMap((ip) => this.byIp.get(ip) ?? []).filter((e) => e.inventory === undefined && !SOFT_KINDS.has(e.kind));
    if (byIp.length) return this.pick(byIp, score);
    return this.inRange(a.ips);
  }

  target(t: { instance: string }): Element | undefined {
    const exact = this.byInstance.get(t.instance.trim().toLowerCase());
    if (exact?.length) return exact[0];
    const ep = this.byEndpoint.get(endpointHost(t.instance));
    if (ep?.length) return ep[0];
    const { host, port } = hostOf(t.instance);
    const hostOnly = this.byInstance.get(host);
    if (hostOnly?.length) return hostOnly[0];
    const score = (e: Element) =>
      (port !== undefined && e.interfaces.some((i) => i.ports.some((r) => port >= r.from && port <= r.to)) ? 4 : 0) + (BOX_KINDS.has(e.kind) ? 2 : 0) + (expectsInventory(e, this.ix) ? 1 : 0);
    const cands = (isIp(host) ? this.byIp.get(host) : this.byName.get(host))?.filter((e) => e.monitor !== false) ?? [];
    if (cands.length) return this.pick(cands, score);
    return isIp(host) ? this.inRange([host]) : undefined;
  }

  private inRange(ips: string[]): Element | undefined {
    for (const ip of ips) {
      if (!isCidrLike(ip)) continue;
      const hit = this.ranges.filter((r) => cidrContains(r.cidr, ip)).sort((x, y) => Number(y.cidr.split('/')[1]) - Number(x.cidr.split('/')[1]))[0];
      if (hit && hit.el.inventory !== false) return hit.el;
    }
    return undefined;
  }
}

/** Match the live status to the model. Pure – runs in the CLI and in the browser. */
export function matchStatus(l: Landscape, ix: Index, status: Status, now: Date): OpsInfo {
  const m = new Matcher(l, ix);
  const ops: OpsInfo = { ...status, byElement: {}, bySystem: {}, byProfile: {}, unmatched: { assets: [], targets: [], alerts: [], tickets: [] }, age: {} };
  const of = (id: string): ElementOps => (ops.byElement[id] ??= { assets: [], targets: [], alerts: [], tickets: [] });

  const assetEl = new Map<string, string>(); // "Computer:12" → element / "profile:x"
  const assets = status.glpi?.assets ?? [];
  assets.forEach((a, i) => {
    const el = m.asset(a);
    if (el) {
      of(el.id).assets.push(i);
      assetEl.set(`${a.itemtype}:${a.id}`, el.id);
      return;
    }
    const p = l.profiles.find((p) => p.inventory && profileMatches(p.inventory, a));
    if (p) {
      (ops.byProfile[p.id] ??= []).push(i);
      assetEl.set(`${a.itemtype}:${a.id}`, p.id);
      return;
    }
    ops.unmatched.assets.push(i);
  });
  (status.glpi?.tickets ?? []).forEach((t, i) => {
    const els = [...new Set(t.items.map((it) => assetEl.get(`${it.itemtype}:${it.id}`)).filter((x): x is string => !!x))];
    for (const id of els) of(id).tickets.push(i);
    if (!els.length && t.open) ops.unmatched.tickets.push(i);
  });

  (status.monitoring?.targets ?? []).forEach((t, i) => {
    const el = m.target(t);
    if (el) of(el.id).targets.push(i);
    else ops.unmatched.targets.push(i);
  });
  const targets = status.monitoring?.targets ?? [];
  for (const o of Object.values(ops.byElement)) {
    if (!o.targets.length) continue;
    const h = o.targets.map((i) => targets[i].health);
    o.health = h.every((x) => x === 'up') ? 'up' : h.every((x) => x === 'down') ? 'down' : h.includes('down') ? 'partial' : 'up';
  }
  (status.monitoring?.alerts ?? []).forEach((a, i) => {
    const el = a.labels.element && ix.el.has(a.labels.element) ? ix.el.get(a.labels.element) : a.labels.instance ? m.target({ instance: a.labels.instance }) : undefined;
    if (el) return void of(el.id).alerts.push(i);
    const sys = a.labels.system;
    if (sys && l.systems.some((s) => s.id === sys)) return void (ops.bySystem[sys] ??= []).push(i);
    ops.unmatched.alerts.push(i);
  });

  const minutes = (iso: string | undefined) => (iso && !Number.isNaN(Date.parse(iso)) ? Math.round((now.getTime() - Date.parse(iso)) / 60_000) : undefined);
  if (status.glpi) ops.age.glpi = minutes(status.glpi.fetchedAt);
  if (status.monitoring) ops.age.monitoring = minutes(status.monitoring.fetchedAt);
  return ops;
}

const list = (xs: string[], n = 8) => (xs.length > n ? `${xs.slice(0, n).join(', ')} … (+${xs.length - n})` : xs.join(', '));
const ago = (min: number) => (min >= 2880 ? `${Math.round(min / 1440)} days` : min >= 120 ? `${Math.round(min / 60)} hours` : `${min} minutes`);

/** Compare intent with reality. Adds findings; returns the matched status. */
export function statusChecks(l: Landscape, ix: Index, status: Status, now: Date, add: Add): OpsInfo {
  const ops = matchStatus(l, ix, status, now);
  const cfg = l.integrations;
  const glpi = status.glpi;
  const mon = status.monitoring;
  const STATUS_FILE = 'status';

  if (glpi) {
    const inactive = new RegExp(cfg.glpi?.inactiveStates ?? DEFAULT_INACTIVE, 'i');
    const staleDays = cfg.glpi?.staleDays ?? 30;
    for (const e of l.elements) {
      const o = ops.byElement[e.id];
      const assets = (o?.assets ?? []).map((i) => glpi.assets[i]);
      if (!assets.length) {
        if (expectsInventory(e, ix))
          add('warning', 'inventory-missing', `${e.id} is in the model but not in GLPI${e.inventory ? ` (looked for ${e.inventory.join(', ')})` : ''} – add the asset or set "inventory:" to its GLPI name`, [e.id], e.source.file);
        continue;
      }
      const single = assets.length === 1 ? assets[0] : undefined;
      const exact = e.ips.filter((ip) => !ip.includes('/') || ip.endsWith('/32')).map((ip) => ip.replace(/\/32$/, ''));
      if (single && exact.length && single.ips.length && !exact.some((ip) => single.ips.includes(ip)))
        add('warning', 'inventory-ip-mismatch', `${e.id}: model says ${exact.join(', ')}, GLPI asset ${single.name} has ${single.ips.join(', ')} – firewall rules may target the wrong address`, [e.id], e.source.file);
      for (const a of assets) {
        if (a.state && inactive.test(a.state))
          add('warning', 'inventory-inactive', `${e.id} is in use in the model, but GLPI asset ${a.name} has state "${a.state}"`, [e.id], e.source.file);
        const age = a.lastInventory ? (now.getTime() - Date.parse(a.lastInventory)) / 86_400_000 : NaN;
        if (age > staleDays)
          add('info', 'inventory-stale', `GLPI asset ${a.name} (${e.id}) was last inventoried ${Math.round(age)} days ago – agent not reporting?`, [e.id], e.source.file);
      }
    }
    // assets nobody modelled, per type
    const byType = new Map<string, string[]>();
    for (const i of ops.unmatched.assets) {
      const a = glpi.assets[i];
      if (a.state && inactive.test(a.state)) continue;
      const k = a.type ? `${a.itemtype} (${a.type})` : a.itemtype;
      byType.set(k, [...(byType.get(k) ?? []), a.name]);
    }
    for (const [k, names] of byType)
      add('info', 'inventory-unmodelled', `${names.length} active ${k} asset(s) in GLPI are in no element or device profile: ${list(names)}`, [], STATUS_FILE);
    for (const p of l.profiles) {
      if (!p.inventory) continue;
      const n = ops.byProfile[p.id]?.length ?? 0;
      if (p.count !== undefined && Math.abs(n - p.count) > Math.max(1, p.count * 0.1))
        add('info', 'profile-count', `device profile ${p.id}: GLPI has ${n} device(s), the profile says ${p.count}`, [p.id], p.source.file);
    }
    // problems on modelled things
    glpi.tickets.forEach((t, i) => {
      if (t.kind !== 'problem' || !t.open) return;
      const els = Object.entries(ops.byElement).filter(([, o]) => o.tickets.includes(i)).map(([id]) => id);
      if (els.length) add('warning', 'problem-open', `GLPI problem ${t.ref} "${t.title}" (${t.status}) affects ${els.join(', ')}`, els, STATUS_FILE);
    });
    // risks whose change is done
    for (const r of l.risks) {
      const num = r.change ? /(\d+)/.exec(r.change)?.[1] : undefined;
      if (!num || r.status === 'closed' || r.status === 'accepted') continue;
      const t = glpi.tickets.find((x) => x.kind === 'change' && String(x.id) === num);
      if (t && !t.open)
        add('info', 'risk-change-done', `change ${t.ref} of risk ${r.id} is ${t.status} – verify the fix and close the risk`, [`risk:${r.id}`, ...r.elements], r.source.file);
    }
    const max = (cfg.glpi?.maxAgeHours ?? 24) * 60;
    if (!glpi.demo && ops.age.glpi !== undefined && ops.age.glpi > max)
      add('warning', 'status-stale', `GLPI status is ${ago(ops.age.glpi)} old – is the sync job running?`, [], STATUS_FILE);
  }

  if (mon) {
    for (const [id, o] of Object.entries(ops.byElement)) {
      const e = ix.el.get(id)!;
      const down = o.targets.map((i) => mon.targets[i]).filter((t) => t.health === 'down');
      if (down.length)
        add('error', 'target-down', `${id} is down for Prometheus: ${down.map((t) => `${t.job} ${t.instance}${t.lastError ? ` (${t.lastError})` : ''}`).join('; ')}`, [id], e.source.file);
      for (const i of o.alerts) alertFinding(mon.alerts[i], [id], add, STATUS_FILE);
    }
    for (const [sys, idx] of Object.entries(ops.bySystem)) for (const i of idx) alertFinding(mon.alerts[i], [sys], add, STATUS_FILE);
    for (const i of ops.unmatched.alerts) alertFinding(mon.alerts[i], [], add, STATUS_FILE);

    // monitoring the model expects but Prometheus does not do
    const expected = new Map<string, string>();
    for (const a of l.aspects) if (a.direction === 'pull' && a.type === 'monitoring' && a.target) for (const id of a.members) expected.set(id, a.name);
    for (const e of l.elements) if (e.monitor) expected.set(e.id, `monitor: ${e.monitor.join(', ')}`);
    for (const [id, why] of expected) {
      const e = ix.el.get(id);
      if (!e || e.monitor === false || ops.byElement[id]?.targets.length) continue;
      add('warning', 'monitoring-missing', `${id} should be monitored (${why}) but Prometheus has no target for it`, [id], e.source.file);
    }
    const byJob = new Map<string, string[]>();
    for (const i of ops.unmatched.targets) {
      const t: MonitorTarget = mon.targets[i];
      byJob.set(t.job, [...(byJob.get(t.job) ?? []), t.instance]);
    }
    for (const [job, inst] of byJob) add('info', 'monitoring-unmodelled', `Prometheus job ${job} scrapes ${inst.length} target(s) not in the model: ${list(inst)}`, [], STATUS_FILE);
    const max = cfg.prometheus?.maxAgeMinutes ?? 30;
    if (!mon.demo && ops.age.monitoring !== undefined && ops.age.monitoring > max)
      add('warning', 'status-stale', `Prometheus status is ${ago(ops.age.monitoring)} old – is the sync job running?`, [], STATUS_FILE);
  }
  return ops;
}

function alertFinding(a: MonitorAlert, refs: string[], add: Add, file: string) {
  if (a.state === 'suppressed') return;
  const sev = (a.severity ?? '').toLowerCase();
  const severity: Severity = a.state === 'pending' ? 'info' : sev === 'critical' || sev === 'page' ? 'error' : sev === 'info' || sev === 'none' ? 'info' : 'warning';
  add(severity, 'alert-firing', `${a.state === 'pending' ? 'pending' : 'firing'}: ${a.name}${a.summary ? ` – ${a.summary}` : ''}${refs.length ? '' : ` (${a.labels.instance ?? a.labels.job ?? 'no instance label'}, not in the model)`}`, refs, file);
}
