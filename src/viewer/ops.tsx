import type { Analysis, ElementOps, MonitorAlert, OpsInfo, Ticket } from '../model/types';
import { HtmlIcon } from './icons';
import { SEVERITY_COLOR } from './theme';

// ---------------------------------------------------------------------------
// Live status in the viewer: GLPI (inventory, changes, problems) and Prometheus
// (targets, alerts) – read-only, matched to the model by the analysis.
// ---------------------------------------------------------------------------

export interface LiveMark {
  color: string;
  text: string;
  title: string;
}

const HEALTH_COLOR = { up: '#16a34a', partial: '#d97706', down: '#dc2626', none: '#94a3b8' };

export const alertColor = (a: MonitorAlert) =>
  a.state === 'suppressed' ? '#94a3b8' : a.state === 'pending' ? SEVERITY_COLOR.info : /critical|page/i.test(a.severity ?? '') ? SEVERITY_COLOR.error : SEVERITY_COLOR.warning;

export const age = (min?: number) => (min === undefined ? '' : min < 2 ? 'just now' : min < 120 ? `${min} min ago` : min < 2880 ? `${Math.round(min / 60)} h ago` : `${Math.round(min / 1440)} days ago`);

/** Original element ids behind a node of the current view (systems / servers views rename nodes). */
export const originalIds = (a: Analysis, nodeId: string): string[] => {
  const m = a.view?.map;
  if (!m) return [nodeId];
  const ids = Object.entries(m).filter(([, n]) => n === nodeId).map(([o]) => o);
  return ids.length ? ids : [nodeId];
};

const merge = (os: Array<ElementOps | undefined>): ElementOps => {
  const out: ElementOps = { assets: [], targets: [], alerts: [], tickets: [] };
  for (const o of os) {
    if (!o) continue;
    out.assets.push(...o.assets);
    out.targets.push(...o.targets);
    out.alerts.push(...o.alerts);
    out.tickets.push(...o.tickets);
  }
  out.assets = [...new Set(out.assets)];
  out.targets = [...new Set(out.targets)];
  out.alerts = [...new Set(out.alerts)];
  out.tickets = [...new Set(out.tickets)];
  return out;
};

/** Status dot + counts per node of the current view. */
export function liveMarks(view: Analysis, base: Analysis): Map<string, LiveMark> {
  const marks = new Map<string, LiveMark>();
  const ops = base.ops;
  if (!ops) return marks;
  const byNode = new Map<string, Array<ElementOps | undefined>>();
  for (const id of Object.keys(ops.byElement)) {
    const node = view.view?.map?.[id] ?? id;
    byNode.set(node, [...(byNode.get(node) ?? []), ops.byElement[id]]);
  }
  for (const [node, list] of byNode) {
    const o = merge(list);
    const targets = o.targets.map((i) => ops.monitoring!.targets[i]);
    const alerts = o.alerts.map((i) => ops.monitoring!.alerts[i]).filter((a) => a.state !== 'suppressed');
    const tickets = o.tickets.map((i) => ops.glpi!.tickets[i]).filter((t) => t.open);
    const problems = tickets.filter((t) => t.kind !== 'change');
    const changes = tickets.filter((t) => t.kind === 'change');
    if (!targets.length && !alerts.length && !tickets.length) continue;
    const down = targets.filter((t) => t.health === 'down').length;
    const health = !targets.length ? 'none' : down === targets.length ? 'down' : down ? 'partial' : 'up';
    const critical = alerts.some((a) => alertColor(a) === SEVERITY_COLOR.error);
    const color = health === 'down' || critical ? HEALTH_COLOR.down : health === 'partial' || alerts.length || problems.length ? HEALTH_COLOR.partial : HEALTH_COLOR[health];
    const text = [alerts.length ? `🔔${alerts.length}` : '', problems.length ? `⚠${problems.length}` : '', changes.length ? `🛠${changes.length}` : ''].filter(Boolean).join(' ');
    const title = [
      targets.length ? `Prometheus: ${targets.length - down}/${targets.length} targets up` : 'not scraped by Prometheus',
      ...alerts.map((a) => `🔔 ${a.name}${a.summary ? ` – ${a.summary}` : ''}`),
      ...tickets.map((t) => `${t.kind === 'change' ? '🛠' : '⚠'} ${t.ref} ${t.title} (${t.status})`),
    ].join('\n');
    marks.set(node, { color, text, title });
  }
  return marks;
}

const elementsOfTicket = (ops: OpsInfo, i: number) => Object.entries(ops.byElement).filter(([, o]) => o.tickets.includes(i)).map(([id]) => id);
const elementsOfAlert = (ops: OpsInfo, i: number) => [
  ...Object.entries(ops.byElement).filter(([, o]) => o.alerts.includes(i)).map(([id]) => id),
  ...Object.entries(ops.bySystem).filter(([, xs]) => xs.includes(i)).map(([id]) => `system:${id}`),
];

function Where({ ids, a }: { ids: string[]; a: Analysis }) {
  if (!ids.length) return <span className="muted">not in the model</span>;
  return (
    <>
      {ids.map((id, n) => {
        const sys = id.startsWith('system:') ? a.landscape.systems.find((s) => s.id === id.slice(7)) : undefined;
        return (
          <span key={id}>
            {n > 0 && ', '}
            {sys ? `${sys.name} (system)` : (a.landscape.elements.find((e) => e.id === id)?.name ?? id)}
          </span>
        );
      })}
    </>
  );
}

function TicketRow({ t, ids, a, onPick }: { t: Ticket; ids: string[]; a: Analysis; onPick(ids: string[]): void }) {
  return (
    <tr className={`clickable${t.open ? '' : ' accepted'}`} onClick={() => onPick(ids)}>
      <td style={{ whiteSpace: 'nowrap' }}>
        {t.url ? (
          <a href={t.url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
            {t.ref} ↗
          </a>
        ) : (
          t.ref
        )}
      </td>
      <td>{t.title}</td>
      <td className={t.open ? (t.kind === 'change' ? '' : 'warn-text') : 'muted'}>{t.status}</td>
      <td className="muted">{t.due ? `due ${t.due.slice(0, 10)}` : t.solved ? `solved ${t.solved.slice(0, 10)}` : t.date ? `since ${t.date.slice(0, 10)}` : ''}</td>
      <td>
        <Where ids={ids} a={a} />
      </td>
    </tr>
  );
}

/** Bottom panel: what is wrong right now, and what is being changed. */
export function OpsPanel({ analysis, onPick, onClose }: { analysis: Analysis; onPick(ids: string[]): void; onClose(): void }) {
  const ops = analysis.ops;
  if (!ops) {
    return (
      <div className="panel findings-panel flows-panel">
        <div className="panel-head">
          <h4>Operations</h4>
          <button className="close" onClick={onClose}>
            ✕
          </button>
        </div>
        <p className="small muted">
          No live status loaded. Run <code>npm run sync</code> (GLPI, Prometheus, Alertmanager – see README) to fill <code>status/</code>.
        </p>
      </div>
    );
  }
  const mon = ops.monitoring;
  const glpi = ops.glpi;
  const alerts = (mon?.alerts ?? []).map((x, i) => ({ x, i })).sort((p, q) => Number(p.x.state === 'suppressed') - Number(q.x.state === 'suppressed'));
  const down = (mon?.targets ?? []).map((x, i) => ({ x, i })).filter((t) => t.x.health !== 'up');
  const tickets = (glpi?.tickets ?? []).map((x, i) => ({ x, i }));
  const problems = tickets.filter((t) => t.x.kind !== 'change' && t.x.open);
  const changes = tickets.filter((t) => t.x.kind === 'change').sort((p, q) => Number(q.x.open) - Number(p.x.open));
  const targetEl = (i: number) => Object.entries(ops.byElement).filter(([, o]) => o.targets.includes(i)).map(([id]) => id);
  return (
    <div className="panel findings-panel flows-panel ops-panel">
      <div className="panel-head">
        <h4>Operations</h4>
        <span className="small muted">
          {glpi && (
            <>
              GLPI {age(ops.age.glpi)}
              {glpi.demo ? ' (demo data)' : ''}
            </>
          )}
          {glpi && mon && ' · '}
          {mon && (
            <>
              Prometheus {age(ops.age.monitoring)}
              {mon.demo ? ' (demo data)' : ''}
            </>
          )}
        </span>
        <button className="close" onClick={onClose}>
          ✕
        </button>
      </div>

      {mon && (
        <>
          <h4>
            Alerts ({alerts.filter((a) => a.x.state === 'firing').length} firing)
          </h4>
          {alerts.length === 0 ? (
            <p className="small ok-text">no active alerts</p>
          ) : (
            <table className="tbl small flows">
              <tbody>
                {alerts.map(({ x, i }) => {
                  const ids = elementsOfAlert(ops, i);
                  return (
                    <tr key={i} className={`clickable${x.state === 'suppressed' ? ' accepted' : ''}`} onClick={() => onPick(ids)}>
                      <td>
                        <span className="pill risk-pill" style={{ background: alertColor(x), borderColor: alertColor(x) }}>
                          {x.state === 'firing' ? (x.severity ?? 'alert') : x.state}
                        </span>
                      </td>
                      <td>
                        <b>{x.name}</b>
                        {x.summary && <div className="muted">{x.summary}</div>}
                      </td>
                      <td className="muted">{x.startsAt ? `since ${x.startsAt.slice(0, 16).replace('T', ' ')}` : ''}</td>
                      <td>
                        <Where ids={ids} a={analysis} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          <h4>
            Targets ({(mon.targets.length - down.length)}/{mon.targets.length} up)
          </h4>
          {down.length === 0 ? (
            <p className="small ok-text">all targets up</p>
          ) : (
            <table className="tbl small flows">
              <tbody>
                {down.map(({ x, i }) => (
                  <tr key={i} className="clickable" onClick={() => onPick(targetEl(i))}>
                    <td className="danger-text">{x.health}</td>
                    <td>
                      {x.job} <code>{x.instance}</code>
                      {x.lastError && <div className="muted">{x.lastError}</div>}
                    </td>
                    <td>
                      <Where ids={targetEl(i)} a={analysis} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}

      {glpi && (
        <>
          <h4>Problems ({problems.length} open)</h4>
          {problems.length > 0 && (
            <table className="tbl small flows">
              <tbody>
                {problems.map(({ x, i }) => (
                  <TicketRow key={i} t={x} ids={elementsOfTicket(ops, i)} a={analysis} onPick={onPick} />
                ))}
              </tbody>
            </table>
          )}
          <h4>Changes ({changes.filter((c) => c.x.open).length} open)</h4>
          {changes.length > 0 && (
            <table className="tbl small flows">
              <tbody>
                {changes.map(({ x, i }) => (
                  <TicketRow key={i} t={x} ids={elementsOfTicket(ops, i)} a={analysis} onPick={onPick} />
                ))}
              </tbody>
            </table>
          )}
          <p className="small muted">
            GLPI: {glpi.assets.length} assets · {glpi.assets.length - ops.unmatched.assets.length} matched to the model or a device profile ·{' '}
            {ops.unmatched.assets.length} not modelled (see Checks: inventory-unmodelled)
          </p>
        </>
      )}
    </div>
  );
}

const fmtDate = (s?: string) => (s ? s.slice(0, 10) : '');

/** Sidebar section for an element: GLPI asset(s), Prometheus targets, alerts, tickets. */
export function ElementOpsInfo({ analysis, base, nodeId }: { analysis: Analysis; base: Analysis; nodeId: string }) {
  const ops = base.ops;
  if (!ops) return null;
  const o = merge(originalIds(analysis, nodeId).map((id) => ops.byElement[id]));
  const assets = o.assets.map((i) => ops.glpi!.assets[i]);
  const targets = o.targets.map((i) => ops.monitoring!.targets[i]);
  const alerts = o.alerts.map((i) => ops.monitoring!.alerts[i]);
  const tickets = o.tickets.map((i) => ops.glpi!.tickets[i]);
  if (!assets.length && !targets.length && !alerts.length && !tickets.length) {
    return (
      <>
        <h3>Operations</h3>
        <p className="small muted">{ops.glpi ? 'not found in GLPI' : ''}{ops.glpi && ops.monitoring ? ' · ' : ''}{ops.monitoring ? 'no Prometheus target' : ''}</p>
      </>
    );
  }
  return (
    <>
      <h3>Operations</h3>
      {alerts.map((a, i) => (
        <div key={i} className="aspect-line small">
          <span className="dot" style={{ background: alertColor(a) }} /> <b>{a.name}</b> <span className="muted">{a.state === 'firing' ? a.severity : a.state}</span>
          {a.summary && <div className="muted">{a.summary}</div>}
        </div>
      ))}
      {targets.length > 0 && (
        <div className="small" style={{ margin: '4px 0' }}>
          {targets.map((t, i) => (
            <div key={i} title={t.lastError}>
              <span className="dot" style={{ background: t.health === 'up' ? HEALTH_COLOR.up : t.health === 'down' ? HEALTH_COLOR.down : HEALTH_COLOR.none }} /> {t.job} <code>{t.instance}</code>{' '}
              <span className={t.health === 'down' ? 'danger-text' : 'muted'}>{t.health}</span>
              {t.lastError && <div className="muted">{t.lastError}</div>}
            </div>
          ))}
        </div>
      )}
      {tickets.length > 0 && (
        <table className="tbl small">
          <tbody>
            {tickets.map((t) => (
              <tr key={t.ref} className={t.open ? '' : 'accepted'}>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {t.kind === 'change' ? '🛠' : '⚠'}{' '}
                  {t.url ? (
                    <a href={t.url} target="_blank" rel="noreferrer">
                      {t.ref}
                    </a>
                  ) : (
                    t.ref
                  )}
                </td>
                <td>
                  {t.title}
                  <div className="muted">
                    {t.status}
                    {t.due ? ` · due ${fmtDate(t.due)}` : ''}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {assets.length > 0 && (
        <>
          <h3>Inventory (GLPI)</h3>
          {assets.length > 6 ? (
            <p className="small">
              {assets.length} assets: {assets.slice(0, 6).map((a) => a.name).join(', ')} …
              <br />
              <span className="muted">{[...new Set(assets.map((a) => [a.manufacturer, a.model].filter(Boolean).join(' ')))].join(', ')}</span>
            </p>
          ) : (
            <table className="tbl small">
              <tbody>
                {assets.map((a) => (
                  <tr key={`${a.itemtype}:${a.id}`}>
                    <td>
                      {a.url ? (
                        <a href={a.url} target="_blank" rel="noreferrer">
                          {a.name} ↗
                        </a>
                      ) : (
                        a.name
                      )}
                      <div className="muted">{[a.itemtype, a.type].filter(Boolean).join(' · ')}</div>
                    </td>
                    <td>
                      {[a.manufacturer, a.model].filter(Boolean).join(' ')}
                      {a.os && <div>{a.os}</div>}
                      <div className="muted">
                        {a.serial ? `S/N ${a.serial} · ` : ''}
                        {a.ips.join(', ')}
                      </div>
                    </td>
                    <td>
                      <span className={a.state && /retire|decommission|stock|broken/i.test(a.state) ? 'danger-text' : ''}>{a.state}</span>
                      {a.lastInventory && <div className="muted">seen {fmtDate(a.lastInventory)}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </>
  );
}

/** Concrete devices of a device profile, as GLPI knows them. */
export function ProfileDevices({ base, profile }: { base: Analysis; profile: string }) {
  const ops = base.ops;
  const p = base.landscape.profiles.find((x) => x.id === profile);
  if (!ops?.glpi || !p?.inventory) return null;
  const devices = (ops.byProfile[profile] ?? []).map((i) => ops.glpi!.assets[i]);
  const by = (k: 'os' | 'model') => {
    const m = new Map<string, number>();
    for (const d of devices) m.set(d[k] ?? 'unknown', (m.get(d[k] ?? 'unknown') ?? 0) + 1);
    return [...m].sort((x, y) => y[1] - x[1]).map(([v, n]) => `${v} (${n})`).join(', ');
  };
  return (
    <>
      <h3>
        Devices in GLPI: {devices.length}
        {p.count !== undefined && <span className="muted"> / {p.count} planned</span>}
      </h3>
      {devices.length > 0 && (
        <p className="small">
          <HtmlIcon name="monitor" size={11} /> {by('model')}
          <br />
          <span className="muted">{by('os')}</span>
          <br />
          <span className="muted">
            {devices.slice(0, 8).map((d) => d.name).join(', ')}
            {devices.length > 8 ? ' …' : ''}
          </span>
        </p>
      )}
    </>
  );
}
