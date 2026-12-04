import { describe, expect, it } from 'vitest';
import { analyzeFiles } from '../src/model/check';
import { loadLandscape, loadStatus } from '../src/model/load';
import { hostOf } from '../src/model/status';
import { fetchGlpi } from '../src/sync/glpi';
import { fetchMonitoring } from '../src/sync/prometheus';
import type { GlpiStatus, InventoryAsset, LandscapeFile, MonitoringStatus, Status } from '../src/model/types';

const NOW = new Date('2026-12-04T10:00:00Z');

const model: LandscapeFile = {
  integrations: { grafana: { url: 'https://grafana.test/', dashboards: { host: '/d/node?var-instance={host}:9100' } } },
  zones: [
    { id: 'app', trust: 'medium', cidrs: ['10.0.2.0/24'] },
    { id: 'wh', trust: 'medium', cidrs: ['10.4.0.0/16'] },
  ],
  systems: [{ id: 'wms' }],
  aspects: [
    { id: 'node', target: 'prom', direction: 'pull', type: 'monitoring', interface: { id: 'node', port: 9100 }, members: { kinds: ['host'] } },
  ],
  elements: [
    { id: 'prom', kind: 'monitoring', zone: 'app', ip: '10.0.2.5', inventory: false, monitor: false },
    { id: 'web-01', kind: 'host', zone: 'app', ip: '10.0.2.10', children: [{ id: 'shop', kind: 'webapp', interfaces: [{ id: 'https', port: 443, endpoint: 'https://shop.test' }] }] },
    { id: 'db-01', kind: 'host', zone: 'app', ip: '10.0.2.20', systems: ['wms'] },
    { id: 'mq', kind: 'queue', zone: 'app', ip: '10.0.2.30', inventory: ['mq-1', 'mq-2'], monitor: ['mq-1:15692', 'mq-2:15692'] },
    { id: 'printers', kind: 'printer', zone: 'wh', ip: '10.4.1.0/28' },
    { id: 'lonely', kind: 'host', zone: 'app', ip: '10.0.2.99' },
  ],
  profiles: [{ id: 'laptops', zone: 'app', count: 10, inventory: { type: 'Laptop' } }],
  risks: [{ id: 'R-1', title: 'old', status: 'mitigating', change: 'CHG-7', systems: ['wms'] }],
};

const asset = (id: number, name: string, o: Partial<InventoryAsset> = {}): InventoryAsset => ({ itemtype: 'Computer', id, name, ips: [], state: 'In use', ...o });
const glpi: GlpiStatus = {
  fetchedAt: '2026-12-04T09:00:00Z',
  assets: [
    asset(1, 'WEB-01.corp.local', { ips: ['10.0.2.10'] }),
    asset(2, 'srv-db', { ips: ['10.0.2.21'] }), // other name, other IP → not matched
    asset(3, 'mq-1', { ips: ['10.0.2.31'] }),
    asset(4, 'mq-2', { ips: ['10.0.2.32'], state: 'Retired' }),
    asset(5, 'PRN-1', { itemtype: 'Printer', ips: ['10.4.1.3'], lastInventory: '2026-08-01 00:00:00' }),
    asset(6, 'db-01', { ips: ['10.0.2.22'] }),
    ...Array.from({ length: 4 }, (_, i) => asset(10 + i, `NB-${i}`, { type: 'Laptop' })),
  ],
  tickets: [
    { kind: 'problem', id: 3, ref: 'PRB-3', title: 'queue full', status: 'assigned', open: true, items: [{ itemtype: 'Computer', id: 3 }] },
    { kind: 'change', id: 7, ref: 'CHG-7', title: 'fix it', status: 'closed', open: false, items: [{ itemtype: 'Computer', id: 6 }] },
  ],
};
const mon: MonitoringStatus = {
  fetchedAt: '2026-12-04T09:58:00Z',
  targets: [
    { job: 'node', instance: '10.0.2.10:9100', health: 'up', labels: {} },
    { job: 'node', instance: 'db-01:9100', health: 'down', lastError: 'timeout', labels: {} },
    { job: 'rabbit', instance: 'mq-1:15692', health: 'up', labels: {} },
    { job: 'snmp', instance: '10.4.1.3', health: 'up', labels: {} },
    { job: 'blackbox', instance: 'https://shop.test', health: 'up', labels: {} },
    { job: 'node', instance: 'ghost:9100', health: 'up', labels: {} },
  ],
  alerts: [
    { name: 'DiskFull', severity: 'critical', state: 'firing', labels: { instance: 'mq-1:15692' } },
    { name: 'Backlog', severity: 'warning', state: 'firing', labels: { system: 'wms' } },
    { name: 'Quiet', severity: 'critical', state: 'suppressed', labels: { instance: 'db-01:9100' } },
  ],
};
const run = (status?: Status, now = NOW) => analyzeFiles([{ file: 'm.yaml', data: model }], { status, now });
const find = (a: ReturnType<typeof run>, code: string) => a.findings.filter((f) => f.code === code);

describe('live status', () => {
  it('without status nothing changes', () => {
    const a = run();
    expect(a.ops).toBeUndefined();
    expect(a.findings.some((f) => /^(inventory|target|alert|monitoring|problem)-/.test(f.code))).toBe(false);
  });

  it('matches GLPI assets by name, IP, explicit inventory names, ranges and profiles', () => {
    const a = run({ glpi });
    const byEl = a.ops!.byElement;
    expect(byEl['web-01'].assets).toEqual([0]); // FQDN, upper case
    expect(byEl.mq.assets).toEqual([2, 3]); // inventory: [mq-1, mq-2]
    expect(byEl.printers.assets).toEqual([4]); // IP inside the element's range
    expect(byEl['db-01'].assets).toEqual([5]);
    expect(a.ops!.byProfile.laptops).toHaveLength(4);
    expect(a.ops!.unmatched.assets).toEqual([1]);
    expect(byEl.mq.tickets).toEqual([0]);
  });

  it('compares the inventory with the model', () => {
    const a = run({ glpi });
    expect(find(a, 'inventory-missing').map((f) => f.refs[0])).toEqual(['lonely']); // prom has inventory: false
    expect(find(a, 'inventory-ip-mismatch').map((f) => f.refs[0])).toEqual(['db-01']);
    expect(find(a, 'inventory-inactive')[0].message).toContain('mq-2');
    expect(find(a, 'inventory-stale')[0].refs).toEqual(['printers']);
    expect(find(a, 'inventory-unmodelled')[0].message).toContain('srv-db');
    expect(find(a, 'profile-count')[0].message).toContain('GLPI has 4');
    expect(find(a, 'problem-open')[0].refs).toEqual(['mq']);
    expect(find(a, 'risk-change-done')[0].refs).toContain('risk:R-1');
  });

  it('matches Prometheus targets and alerts', () => {
    const a = run({ monitoring: mon });
    const byEl = a.ops!.byElement;
    expect(byEl['web-01'].targets).toEqual([0]); // by IP
    expect(byEl['db-01'].health).toBe('down');
    expect(byEl.mq.targets).toEqual([2]); // monitor: [...]
    expect(byEl.printers.targets).toEqual([3]); // inside the range
    expect(byEl.shop.targets).toEqual([4]); // public endpoint
    expect(a.ops!.bySystem.wms).toEqual([1]);
    const down = find(a, 'target-down');
    expect(down).toHaveLength(1);
    expect(down[0]).toMatchObject({ severity: 'error', refs: ['db-01'] });
    const alerts = find(a, 'alert-firing');
    expect(alerts.map((f) => [f.severity, f.refs[0]])).toEqual([
      ['error', 'mq'],
      ['warning', 'wms'],
    ]); // suppressed alert is no finding
    expect(find(a, 'monitoring-missing').map((f) => f.refs[0])).toEqual(['lonely']);
    expect(find(a, 'monitoring-unmodelled')[0].message).toContain('ghost:9100');
  });

  it('rates live findings by availability needs', () => {
    const withProcess: LandscapeFile = { ...model, processes: [{ id: 'p', cia: { a: 'very-high' }, systems: ['wms'] }] };
    const a = analyzeFiles([{ file: 'm.yaml', data: withProcess }], { status: { monitoring: mon }, now: NOW });
    expect(find(a, 'target-down')[0].rating?.level).toBe('critical');
    expect(find(a, 'alert-firing').find((f) => f.refs[0] === 'wms')!.rating?.impact).toBe('very-high');
  });

  it('reports stale status, but never for demo data', () => {
    const later = new Date('2026-12-06T10:00:00Z');
    expect(find(run({ glpi, monitoring: mon }, later), 'status-stale')).toHaveLength(2);
    expect(find(run({ glpi: { ...glpi, demo: true }, monitoring: { ...mon, demo: true } }, later), 'status-stale')).toHaveLength(0);
  });

  it('builds Grafana links from templates', () => {
    const a = run();
    expect(a.landscape.elements.find((e) => e.id === 'web-01')!.links.grafana).toBe('https://grafana.test/d/node?var-instance=web-01:9100');
    expect(a.landscape.elements.find((e) => e.id === 'mq')!.links.grafana).toBeUndefined();
  });

  it('parses instance labels', () => {
    expect(hostOf('pg-01.corp.local:9187')).toEqual({ host: 'pg-01', port: 9187 });
    expect(hostOf('10.0.0.1:9100')).toEqual({ host: '10.0.0.1', port: 9100 });
    expect(hostOf('[fd00::1]:9100')).toEqual({ host: 'fd00::1', port: 9100 });
    expect(hostOf('https://wms.corp.local:8443/metrics')).toEqual({ host: 'wms', port: 8443 });
  });

  it('example landscape with the demo status', () => {
    const a = loadLandscape('landscape', { now: NOW, status: loadStatus('status') });
    expect(a.ops?.glpi?.demo).toBe(true);
    expect(a.ops!.byElement['k8s-prod'].assets).toHaveLength(3);
    expect(a.ops!.byElement['reverse-proxy'].targets.length).toBeGreaterThan(1); // node exporter + blackbox probe
    expect(find(a, 'target-down').map((f) => f.refs[0]).sort()).toEqual(['fs-01', 'fw-site-hh']);
    expect(find(a, 'inventory-missing').map((f) => f.refs[0])).toEqual(['sftp-gw']);
    // the model itself stays clean: no unaccepted errors besides live ones
    expect(a.findings.filter((f) => f.severity === 'error' && !f.accepted && !['target-down', 'alert-firing'].includes(f.code))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Sync clients against fake APIs
// ---------------------------------------------------------------------------

type Route = (url: URL, init?: RequestInit) => { status?: number; body: unknown; headers?: Record<string, string> };
const fakeFetch = (route: Route, log: string[] = []) =>
  (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    log.push(`${url.pathname}${url.search}`);
    const r = route(url, init);
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { 'Content-Type': 'application/json', ...(r.headers ?? {}) } });
  }) as typeof fetch;

describe('GLPI sync', () => {
  const data: Record<string, unknown[]> = {
    Computer: [
      { id: 1, name: 'web-01', serial: 'S1', computertypes_id: 'Server', computermodels_id: 'R650', manufacturers_id: 'Dell', states_id: 'In use', locations_id: 'FRA', users_id: 0, groups_id: 'IT', last_inventory_update: '2026-12-01 10:00:00', is_deleted: 0, is_template: 0 },
      { id: 2, name: 'tpl', is_template: 1 },
      { id: 3, name: 'gone', is_deleted: 1 },
    ],
    NetworkEquipment: [{ id: 9, name: 'fw-1', networkequipmenttypes_id: 'Firewall', is_deleted: 0 }],
    IPAddress: [
      { name: '10.0.2.10', mainitemtype: 'Computer', mainitems_id: 1, is_deleted: 0 },
      { name: '127.0.0.1', mainitemtype: 'Computer', mainitems_id: 1, is_deleted: 0 },
      { name: '10.0.0.1', mainitemtype: 'NetworkEquipment', mainitems_id: 9, is_deleted: 0 },
    ],
    Item_OperatingSystem: [{ itemtype: 'Computer', items_id: 1, operatingsystems_id: 'Ubuntu', operatingsystemversions_id: '24.04' }],
    Change: [
      { id: 5, name: 'Patch', status: 7, priority: 3, date: '2026-11-30 08:00:00', time_to_resolve: '2026-12-10 18:00:00', is_deleted: 0 },
      { id: 4, name: 'Old', status: 6, closedate: '2025-01-01 00:00:00', is_deleted: 0 },
    ],
    Change_Item: [{ changes_id: 5, itemtype: 'Computer', items_id: 1 }],
    Problem: [{ id: 8, name: 'Slow', status: 2, is_deleted: 0 }],
    Item_Problem: [{ problems_id: 8, itemtype: 'NetworkEquipment', items_id: 9 }],
  };

  it('reads assets, IPs, OS, changes and problems with paging and session handling', async () => {
    const log: string[] = [];
    const f = fakeFetch((url, init) => {
      const h = new Headers(init?.headers);
      const path = url.pathname.replace('/glpi/apirest.php/', '').replace(/\/$/, '');
      if (path === 'initSession') {
        expect(h.get('Authorization')).toBe('user_token U');
        expect(h.get('App-Token')).toBe('A');
        return { body: { session_token: 'S' } };
      }
      expect(h.get('Session-Token')).toBe('S');
      if (path === 'killSession') return { body: true };
      const rows = data[path] ?? [];
      const [from, to] = (url.searchParams.get('range') ?? '0-499').split('-').map(Number);
      if (from >= rows.length && from > 0) return { status: 400, body: ['ERROR_RANGE_EXCEED_TOTAL'] };
      return { status: 200, body: rows.slice(from, to + 1), headers: { 'Content-Range': `${from}-${Math.min(to, rows.length - 1)}/${rows.length}` } };
    }, log);
    const s = await fetchGlpi({ url: 'https://h/glpi/', appToken: 'A', userToken: 'U', itemtypes: ['Computer', 'NetworkEquipment'], fetch: f, now: NOW });
    expect(s.assets.map((a) => a.name)).toEqual(['web-01', 'fw-1']);
    expect(s.assets[0]).toMatchObject({ type: 'Server', model: 'R650', manufacturer: 'Dell', state: 'In use', group: 'IT', os: 'Ubuntu 24.04', ips: ['10.0.2.10'], url: 'https://h/glpi/front/computer.form.php?id=1' });
    expect(s.assets[0].user).toBeUndefined();
    expect(s.tickets.map((t) => [t.ref, t.status, t.open])).toEqual([
      ['CHG-5', 'accepted', true],
      ['PRB-8', 'assigned', true],
    ]); // closed long ago → dropped
    expect(s.tickets[0].items).toEqual([{ itemtype: 'Computer', id: 1 }]);
    expect(log.at(-1)).toContain('killSession');
  });

  it('fails clearly on a bad token', async () => {
    const f = fakeFetch(() => ({ status: 401, body: ['ERROR_GLPI_LOGIN_USER_TOKEN'] }));
    await expect(fetchGlpi({ url: 'https://h', userToken: 'x', fetch: f })).rejects.toThrow(/initSession failed: HTTP 401/);
  });
});

describe('Prometheus / Alertmanager sync', () => {
  const f = fakeFetch((url) => {
    if (url.pathname === '/api/v1/targets')
      return {
        body: {
          data: {
            activeTargets: [
              { labels: { job: 'node', instance: 'web-01:9100', env: 'prod', le: 'x' }, scrapePool: 'node', scrapeUrl: 'http://web-01:9100/metrics', lastError: '', lastScrape: 't', health: 'up' },
              { labels: { job: 'node', instance: 'db:9100' }, scrapePool: 'node', scrapeUrl: 'http://db:9100/metrics', lastError: 'timeout', lastScrape: 't', health: 'down' },
            ],
          },
        },
      };
    if (url.pathname === '/api/v2/alerts')
      return {
        body: [
          { labels: { alertname: 'DiskFull', severity: 'critical', instance: 'db:9100' }, annotations: { summary: 'disk' }, startsAt: 't', status: { state: 'active' } },
          { labels: { alertname: 'Cpu', severity: 'warning', instance: 'web-01:9100' }, annotations: {}, startsAt: 't', status: { state: 'suppressed' } },
        ],
      };
    if (url.pathname === '/api/v1/alerts') return { body: { data: { alerts: [{ labels: { alertname: 'Pend' }, annotations: {}, state: 'pending', activeAt: 't' }] } } };
    return { status: 404, body: {} };
  });

  it('reads targets and Alertmanager alerts', async () => {
    const s = await fetchMonitoring({ prometheus: 'http://p:9090/', alertmanager: 'http://am:9093', fetch: f, now: NOW });
    expect(s.targets.map((t) => [t.instance, t.health, t.lastError])).toEqual([
      ['web-01:9100', 'up', undefined],
      ['db:9100', 'down', 'timeout'],
    ]);
    expect(s.targets[0].labels).toEqual({ job: 'node', instance: 'web-01:9100', env: 'prod' });
    expect(s.alerts.map((a) => [a.name, a.state, a.summary])).toEqual([
      ['DiskFull', 'firing', 'disk'],
      ['Cpu', 'suppressed', undefined],
    ]);
  });

  it('falls back to Prometheus alerts without Alertmanager', async () => {
    const s = await fetchMonitoring({ prometheus: 'http://p:9090', fetch: f, now: NOW });
    expect(s.alerts).toEqual([expect.objectContaining({ name: 'Pend', state: 'pending' })]);
  });
});
