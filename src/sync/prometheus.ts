import type { MonitorAlert, MonitorTarget, MonitoringStatus } from '../model/types.ts';

/**
 * Reads scrape targets from Prometheus and active alerts from Alertmanager
 * (or from Prometheus itself when there is no Alertmanager).
 */
export interface MonitoringOptions {
  prometheus?: string;
  alertmanager?: string;
  /** Bearer token, if Prometheus / Alertmanager sit behind an auth proxy. */
  token?: string;
  /** Label that names the host (default "instance"). */
  instanceLabel?: string;
  fetch?: typeof fetch;
  now?: Date;
}

/** Labels worth keeping (the rest is noise in the viewer). */
const KEEP = /^(job|instance|severity|system|element|team|env|service|namespace|pod|alertname|__name__)$/;
const pick = (labels: Record<string, string>) => Object.fromEntries(Object.entries(labels ?? {}).filter(([k]) => KEEP.test(k)));

export async function fetchMonitoring(o: MonitoringOptions): Promise<MonitoringStatus> {
  const f = o.fetch ?? fetch;
  const headers: Record<string, string> = o.token ? { Authorization: `Bearer ${o.token}` } : {};
  const get = async <T>(url: string): Promise<T> => {
    const r = await f(url, { headers });
    if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
    return (await r.json()) as T;
  };
  const strip = (u: string) => u.replace(/\/+$/, '');
  const label = o.instanceLabel ?? 'instance';

  const targets: MonitorTarget[] = [];
  if (o.prometheus) {
    type T = { labels: Record<string, string>; scrapePool: string; scrapeUrl: string; lastError: string; lastScrape: string; health: string };
    const res = await get<{ data: { activeTargets: T[] } }>(`${strip(o.prometheus)}/api/v1/targets?state=active`);
    for (const t of res.data.activeTargets) {
      targets.push({
        job: t.labels.job ?? t.scrapePool,
        instance: t.labels[label] ?? t.labels.instance ?? t.scrapeUrl,
        health: t.health === 'up' ? 'up' : t.health === 'down' ? 'down' : 'unknown',
        lastError: t.lastError || undefined,
        lastScrape: t.lastScrape,
        scrapeUrl: t.scrapeUrl,
        labels: pick(t.labels),
      });
    }
  }

  const alerts: MonitorAlert[] = [];
  const withInstance = (l: Record<string, string>) => (l[label] ? { ...l, instance: l[label] } : l);
  if (o.alertmanager) {
    type A = { labels: Record<string, string>; annotations: Record<string, string>; startsAt: string; generatorURL?: string; status: { state: string } };
    for (const a of await get<A[]>(`${strip(o.alertmanager)}/api/v2/alerts?active=true&silenced=true&inhibited=true`)) {
      alerts.push({
        name: a.labels.alertname,
        severity: a.labels.severity,
        state: a.status.state === 'suppressed' ? 'suppressed' : 'firing',
        summary: a.annotations.summary ?? a.annotations.description,
        startsAt: a.startsAt,
        labels: pick(withInstance(a.labels)),
        url: a.generatorURL,
      });
    }
  } else if (o.prometheus) {
    type A = { labels: Record<string, string>; annotations: Record<string, string>; state: string; activeAt: string };
    const res = await get<{ data: { alerts: A[] } }>(`${strip(o.prometheus)}/api/v1/alerts`);
    for (const a of res.data.alerts) {
      alerts.push({
        name: a.labels.alertname,
        severity: a.labels.severity,
        state: a.state === 'pending' ? 'pending' : 'firing',
        summary: a.annotations.summary ?? a.annotations.description,
        startsAt: a.activeAt,
        labels: pick(withInstance(a.labels)),
      });
    }
  }
  return {
    fetchedAt: (o.now ?? new Date()).toISOString(),
    prometheus: o.prometheus ? strip(o.prometheus) : undefined,
    alertmanager: o.alertmanager ? strip(o.alertmanager) : undefined,
    targets,
    alerts,
  };
}
