import type { Index } from '../model/check';
import { formatPorts } from '../model/net';
import type { Analysis, Connection, Finding, FirewallRule, Meta, Risk } from '../model/types';
import { CiaTable, FindingRisk, RiskPill, riskState } from './governance';
import { ElementOpsInfo, ProfileDevices } from './ops';
import type { Selection } from './Canvas';
import type { EdgeInfo } from './graph';
import { HtmlIcon, KIND_ICON, TRUST_ICON } from './icons';
import { CONNECTION_COLORS, CONNECTION_LABEL, EXPOSURE_STYLE, KIND_COLOR, SEVERITY_COLOR, SEVERITY_ICON, TRUST_STYLE } from './theme';

interface Props {
  analysis: Analysis;
  ix: Index;
  selection: Selection;
  edges: Map<string, EdgeInfo>;
  findingsByRef: Map<string, Finding[]>;
  onFocus(id: string): void;
  onFocusAspect(id: string): void;
  onFocusSystem(id: string): void;
  /** The model as written (the current view may be derived from it). */
  base: Analysis;
  risks?: Map<string, Risk>;
  onClose(): void;
}

export function Sidebar({ analysis, ix, selection, edges, findingsByRef, onFocus, onFocusAspect, onFocusSystem, base, risks, onClose }: Props) {
  if (!selection) return null;
  const baseEl = new Map(base.landscape.elements.map((e) => [e.id, e]));
  const baseConn = new Map(base.landscape.connections.map((c) => [c.id, c]));
  const systems = new Map(base.landscape.systems.map((s) => [s.id, s]));
  const SystemChips = ({ ids }: { ids: string[] }) => (
    <>
      {ids.map((sid) => {
        const s = systems.get(sid);
        if (!s) return null;
        return (
          <button key={sid} className="pill system-pill" style={{ borderColor: s.color, color: s.color }} onClick={() => onFocusSystem(sid)} title="Highlight this system">
            <HtmlIcon name={s.icon} fallback="layout-grid" size={11} color={s.color} /> {s.name}
          </button>
        );
      })}
    </>
  );
  const Via = ({ c }: { c: Connection }) => {
    const via = (c.meta?.via as string[] | undefined) ?? [];
    if (!via.length) return null;
    return (
      <div className="via small">
        <div className="muted">needed by {via.length} component connection{via.length > 1 ? 's' : ''}:</div>
        {via.map((v) => {
          const x = baseConn.get(v);
          if (!x) return null;
          return (
            <div key={v}>
              {baseEl.get(x.from)?.name ?? x.from} → {baseEl.get(x.to)?.name ?? x.to}
              {x.toInterface ? <span className="muted">:{x.toInterface}</span> : null}
              {x.aspect ? <span className="muted"> ({x.aspect})</span> : null}
            </div>
          );
        })}
      </div>
    );
  };
  const Link = ({ id }: { id: string }) => (
    <button className="link" onClick={() => onFocus(id)}>
      {ix.el.get(id)?.name ?? ix.zone.get(id)?.name ?? id}
    </button>
  );
  const rules = new Map(analysis.landscape.firewall.map((r) => [r.id, r]));

  let body: React.ReactNode = null;
  if (selection.kind === 'edge') {
    const e = edges.get(selection.id);
    if (!e) return null;
    body = (
      <>
        <h2>
          <Link id={e.source} /> → <Link id={e.target} />
        </h2>
        <p className="muted">{e.connections.length} connection(s)</p>
        {e.connections.map((c) => (
          <div key={c.id}>
            <ConnectionCard c={c} analysis={analysis} rules={rules} findings={findingsByRef.get(c.id) ?? []} Link={Link} />
            <Via c={c} />
          </div>
        ))}
      </>
    );
  } else {
    const z = ix.zone.get(selection.id);
    const el = ix.el.get(selection.id);
    if (z && z.display) {
      const members = analysis.landscape.elements.filter((e) => e.zone === z.id);
      body = (
        <>
          <h2>{z.name}</h2>
          <p className="muted small">{z.display.subtitle}</p>
          <div className="pills">
            <SystemChips ids={z.display.systems} />
          </div>
          {z.display.systems.map((sid) => {
            const s = systems.get(sid);
            if (!s) return null;
            const procs = base.landscape.processes.filter((p) => p.systems.includes(sid));
            const rs = base.landscape.risks.filter((r) => r.systems.includes(sid));
            return (
              <div key={sid} className="system-block">
                <p>
                  <b>{s.name}</b>
                  {s.owner && <span className="muted small"> · {s.owner}</span>}
                  {s.description && <> – {s.description}</>}
                </p>
                {procs.length > 0 && (
                  <>
                    <CiaTable cia={s.cia} a={base} />
                    <p className="small muted">
                      supports {procs.map((p) => p.name).join(', ')}
                      {s.rto && ` · RTO ${s.rto}`}
                      {s.rpo && ` · RPO ${s.rpo}`}
                    </p>
                  </>
                )}
                {rs.map((r) => (
                  <p key={r.id} className="small">
                    <RiskPill level={r.level} /> <b>{r.id}</b> {r.title} <span className={riskState(r).cls}>({riskState(r).text})</span>
                  </p>
                ))}
              </div>
            );
          })}
          <h3>Parts ({members.length})</h3>
          {members.map((m) => (
            <div key={m.id} className="aspect-line">
              <HtmlIcon name={m.icon} fallback={KIND_ICON[m.kind]} size={12} color={KIND_COLOR[m.kind] ?? '#475569'} tile /> <Link id={m.id} />{' '}
              <span className="muted small">{m.tech ?? m.kind}</span>
            </div>
          ))}
        </>
      );
    } else if (z) {
      const st = TRUST_STYLE[z.trust];
      const inZone = (id: string) => ix.zoneChain(ix.el.get(id)?.zone).includes(z.id);
      const ingress = analysis.landscape.firewall.filter((r) => r.to.some((t) => t === z.id || (ix.el.has(t) && inZone(t)) || t === 'any'));
      const egress = analysis.landscape.firewall.filter((r) => r.from.some((f) => f === z.id || (ix.el.has(f) && inZone(f))));
      body = (
        <>
          <h2>
            <HtmlIcon name={z.icon} fallback={TRUST_ICON[z.trust]} size={18} color={TRUST_STYLE[z.trust].stroke} /> {z.name}
          </h2>
          <div className="pill" style={{ background: st.fill, color: st.stroke, borderColor: st.stroke }}>
            {st.label}
          </div>
          {z.microsegmented && <div className="pill">micro-segmented</div>}
          <dl>
            <dt>id</dt>
            <dd>
              <code>{z.id}</code>
            </dd>
            {z.vlan !== undefined && (
              <>
                <dt>VLAN</dt>
                <dd>{z.vlan}</dd>
              </>
            )}
            {z.cidrs.length > 0 && (
              <>
                <dt>CIDRs</dt>
                <dd>{z.cidrs.map((c) => <code key={c}>{c} </code>)}</dd>
              </>
            )}
            {z.parent && (
              <>
                <dt>inside</dt>
                <dd>
                  <Link id={z.parent} />
                </dd>
              </>
            )}
            <dt>defined in</dt>
            <dd className="muted">{z.source.file}</dd>
          </dl>
          {z.description && <p>{z.description}</p>}
          <MetaTable meta={z.meta} />
          <h3>Ingress rules ({ingress.length})</h3>
          <RuleList rules={ingress} analysis={analysis} />
          <h3>Egress rules ({egress.length})</h3>
          <RuleList rules={egress} analysis={analysis} />
        </>
      );
    } else if (el) {
      const outgoing = analysis.landscape.connections.filter((c) => c.from === el.id);
      const incoming = analysis.landscape.connections.filter((c) => c.to === el.id);
      const parents = ix.elementChain(el.id).slice(1);
      const children = ix.children.get(el.id) ?? [];
      const reach = analysis.reachability.filter((r) => r.element === el.id);
      const fs = findingsByRef.get(el.id) ?? [];
      const exposed = analysis.exposed[el.id];
      body = (
        <>
          <h2 className="with-tile">
            <HtmlIcon name={el.icon} fallback={KIND_ICON[el.kind]} size={18} color={KIND_COLOR[el.kind] ?? '#475569'} tile /> {el.name}
          </h2>
          <div className="pills">
            <span className="pill">{el.kind}</span>
            {exposed && <span className="pill danger">🌐 reachable from internet</span>}
            {el.tags.map((t) => (
              <span className="pill tag" key={t}>
                #{t}
              </span>
            ))}
          </div>
          {el.systems.length > 0 && (
            <div className="pills" style={{ marginTop: 6 }}>
              <span className="muted small">part of</span> <SystemChips ids={el.systems} />
            </div>
          )}
          {el.profile && <DeviceProfileInfo id={el.profile} base={base} Link={Link} />}
          {el.profile && <ProfileDevices base={base} profile={el.profile} />}
          {!el.profile && <ElementOpsInfo analysis={analysis} base={base} nodeId={el.id} />}
          {el.cia && (
            <>
              <h3>Protection needs</h3>
              <CiaTable cia={el.cia} a={base} />
              {el.redundancy && <p className="small muted">redundancy: {el.redundancy}</p>}
            </>
          )}
          {analysis.view?.hosted?.[el.id] && (
            <>
              <h3>Runs ({analysis.view.hosted[el.id].length})</h3>
              {analysis.view.hosted[el.id].map((h) => (
                <div key={h.id} className="aspect-line">
                  <HtmlIcon fallback={KIND_ICON[h.kind]} size={11} color={KIND_COLOR[h.kind] ?? '#475569'} tile /> {h.name}{' '}
                  {h.systems.map((sid) => (
                    <span key={sid} className="dot" style={{ background: systems.get(sid)?.color }} title={systems.get(sid)?.name} />
                  ))}
                </div>
              ))}
            </>
          )}
          {el.description && <p>{el.description}</p>}
          <dl>
            <dt>id</dt>
            <dd>
              <code>{el.id}</code>
            </dd>
            {el.tech && (
              <>
                <dt>tech</dt>
                <dd>{el.tech}</dd>
              </>
            )}
            {el.owner && (
              <>
                <dt>owner</dt>
                <dd>{el.owner}</dd>
              </>
            )}
            <dt>zone</dt>
            <dd>
              {el.zone ? (
                ix
                  .zoneChain(el.zone)
                  .reverse()
                  .map((zid, i) => (
                    <span key={zid}>
                      {i > 0 && ' › '}
                      <Link id={zid} />
                    </span>
                  ))
              ) : (
                <span className="muted">none</span>
              )}
            </dd>
            {parents.length > 0 && (
              <>
                <dt>runs on</dt>
                <dd>
                  {parents.map((p, i) => (
                    <span key={p}>
                      {i > 0 && ' › '}
                      <Link id={p} />
                    </span>
                  ))}
                </dd>
              </>
            )}
            {el.ips.length > 0 && (
              <>
                <dt>IP</dt>
                <dd>{el.ips.map((c) => <code key={c}>{c} </code>)}</dd>
              </>
            )}
            {children.length > 0 && (
              <>
                <dt>hosts</dt>
                <dd>
                  {children.map((c, i) => (
                    <span key={c.id}>
                      {i > 0 && ', '}
                      <Link id={c.id} />
                    </span>
                  ))}
                </dd>
              </>
            )}
            <dt>defined in</dt>
            <dd className="muted">{el.source.file}</dd>
          </dl>
          {Object.keys(el.links).length > 0 && (
            <div className="links">
              {Object.entries(el.links).map(([k, v]) => (
                <a key={k} href={v} target="_blank" rel="noreferrer">
                  {k} ↗
                </a>
              ))}
            </div>
          )}

          {(() => {
            const asp = (analysis.landscape.aspects ?? []).filter((a) => a.members.includes(el.id) || a.gaps.includes(el.id) || a.target === el.id);
            if (!asp.length) return null;
            return (
              <>
                <h3>Cross-cutting</h3>
                {asp.map((a) => (
                  <div key={a.id} className="aspect-line">
                    <button className="link" onClick={() => onFocusAspect(a.id)}>
                      <HtmlIcon name={a.icon} fallback="layers" size={12} color={a.color} tile /> {a.name}
                    </button>{' '}
                    {a.target === el.id ? (
                      <span className="muted small">provides this for {a.members.length} elements</span>
                    ) : a.gaps.includes(el.id) ? (
                      <span className="danger-text small">✗ gap – expected but not covered</span>
                    ) : (
                      <span className="ok-text small">✓ covered</span>
                    )}
                  </div>
                ))}
              </>
            );
          })()}

          {fs.length > 0 && (
            <>
              <h3>Findings ({fs.length})</h3>
              <FindingList findings={fs} risks={risks} />
            </>
          )}

          {el.interfaces.length > 0 && (
            <>
              <h3>Interfaces</h3>
              <table className="tbl">
                <tbody>
                  {el.interfaces.map((i) => {
                    const ex = EXPOSURE_STYLE[i.exposure];
                    const r = reach.filter((x) => x.interfaceId === `${el.id}:${i.id}`);
                    return (
                      <tr key={i.id}>
                        <td>
                          <b>{i.name}</b>
                          {i.aspect && <div className="muted small">added by aspect {i.aspect}</div>}
                          <div className="muted">
                            {i.protocol}/{formatPorts(i.ports)} {i.app}
                          </div>
                          {i.endpoint && <div className="muted">{i.endpoint}</div>}
                        </td>
                        <td>
                          <span className="pill" style={{ color: ex.color, borderColor: ex.color }}>
                            {ex.icon} {ex.label}
                          </span>
                          <div className="muted small">
                            {r.length === 0 ? 'no firewall rule opens it' : 'open for: '}
                            {r.map((x) => (
                              <div key={x.ruleId} className={x.fromUntrusted ? 'danger-text' : ''}>
                                {x.sources.join(', ')} <code>{x.ruleId}</code>
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </>
          )}

          <h3>Outgoing ({outgoing.length})</h3>
          {outgoing.map((c) => (
            <ConnectionCard key={c.id} c={c} analysis={analysis} rules={rules} findings={findingsByRef.get(c.id) ?? []} Link={Link} compact />
          ))}
          <h3>Incoming ({incoming.length})</h3>
          {incoming.map((c) => (
            <ConnectionCard key={c.id} c={c} analysis={analysis} rules={rules} findings={findingsByRef.get(c.id) ?? []} Link={Link} compact />
          ))}
          <MetaTable meta={el.meta} />
        </>
      );
    }
  }

  return (
    <aside className="sidebar">
      <button className="close" onClick={onClose} title="Close">
        ✕
      </button>
      {body}
    </aside>
  );
}

function ConnectionCard({
  c,
  analysis,
  rules,
  findings,
  Link,
  compact,
}: {
  c: Connection;
  analysis: Analysis;
  rules: Map<string, FirewallRule>;
  findings: Finding[];
  Link: (p: { id: string }) => React.ReactElement;
  compact?: boolean;
}) {
  const ruleIds = analysis.connectionRules[c.id] ?? [];
  const filtered = analysis.connectionFiltered[c.id];
  return (
    <div className="conn" style={{ borderLeftColor: CONNECTION_COLORS[c.type] }}>
      <div>
        <Link id={c.from} /> → <Link id={c.to} />
        {c.toInterface && <span className="muted">:{c.toInterface}</span>}
      </div>
      <div className="muted small">
        <span style={{ color: CONNECTION_COLORS[c.type] }}>{CONNECTION_LABEL[c.type]}</span> · {c.protocol}/{formatPorts(c.ports)}
        {c.app ? ` · ${c.app}` : ''} · {c.encrypted === true ? '🔒 encrypted' : c.encrypted === false ? '🔓 plaintext' : '❔ encryption unknown'}
        {c.auth ? ` · auth: ${c.auth}` : ''}
        {c.access ? ` · ${c.access}` : ''}
      </div>
      {c.aspect && <div className="muted small">generated by cross-cutting aspect “{c.aspect}”</div>}
      {c.description && <div className="small">{c.description}</div>}
      {c.data.length > 0 && <div className="small">data: {c.data.map((d) => <span key={d} className="pill tag">{d}</span>)}</div>}
      <div className="small">
        {filtered ? (
          ruleIds.length ? (
            <>
              🧱 allowed by{' '}
              {ruleIds.map((r) => (
                <code key={r} title={ruleTitle(rules.get(r))}>
                  {r}
                  {rules.get(r)?.device ? ` @ ${rules.get(r)!.device}` : ''}{' '}
                </code>
              ))}
            </>
          ) : (
            <span className="danger-text">🧱 no firewall rule allows this</span>
          )
        ) : (
          <span className="muted">same zone – not filtered</span>
        )}
      </div>
      {!compact && <div className="muted small">defined in {c.source.file}</div>}
      {findings.length > 0 && <FindingList findings={findings} risks={new Map(analysis.landscape.risks.map((r) => [r.id, r]))} />}
    </div>
  );
}

const ruleTitle = (r?: FirewallRule) =>
  r ? `${r.device ? r.device + ': ' : ''}${r.action} ${r.from.join(',')} → ${r.to.join(',')} ${r.protocol}/${formatPorts(r.ports)}${r.comment ? ' – ' + r.comment : ''}` : '';

function RuleList({ rules, analysis }: { rules: FirewallRule[]; analysis: Analysis }) {
  if (!rules.length) return <p className="muted small">none</p>;
  return (
    <table className="tbl small">
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <td>
              <code>{r.id}</code>
              {r.device && <div className="muted">{r.device}</div>}
            </td>
            <td>
              <span className={r.action === 'deny' ? 'danger-text' : ''}>{r.action}</span> {r.from.join(', ')} → {r.to.join(', ')}{' '}
              <b>
                {r.protocol}/{formatPorts(r.ports)}
              </b>
              {r.comment && <div className="muted">{r.comment}</div>}
              <div className="muted">used by {analysis.ruleUsage[r.id]?.length ?? 0} connection(s)</div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function FindingList({ findings, onClick, risks }: { findings: Finding[]; onClick?: (f: Finding) => void; risks?: Map<string, Risk> }) {
  return (
    <ul className="findings">
      {findings.map((f, i) => (
        <li key={i} onClick={() => onClick?.(f)} className={`${onClick ? 'clickable' : ''}${f.accepted ? ' accepted' : ''}`}>
          <span style={{ color: f.accepted ? '#15803d' : SEVERITY_COLOR[f.severity] }}>{f.accepted ? '✓' : SEVERITY_ICON[f.severity]}</span>
          <div>
            <div>
              {f.rating && <RiskPill level={f.rating.level} />} {f.message}
            </div>
            <div className="muted small">
              {f.code}
              {f.file ? ` · ${f.file}` : ''}
              <FindingRisk f={f} risks={risks} />
            </div>
          </div>
        </li>
      ))}
    </ul>
  );
}

function MetaTable({ meta }: { meta: Meta }) {
  const entries = Object.entries(meta);
  if (!entries.length) return null;
  return (
    <>
      <h3>Metadata</h3>
      <table className="tbl small">
        <tbody>
          {entries.map(([k, v]) => (
            <tr key={k}>
              <td className="muted">{k}</td>
              <td>{typeof v === 'object' ? <code>{JSON.stringify(v)}</code> : String(v)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

/** Device profile: who uses it, what it may reach, the baseline it needs and what is enforced today. */
function DeviceProfileInfo({ id, base, Link }: { id: string; base: Analysis; Link: (p: { id: string }) => React.ReactElement }) {
  const l = base.landscape;
  const p = l.profiles.find((x) => x.id === id);
  if (!p) return null;
  const roles = l.roles.filter((r) => p.roles.includes(r.id));
  return (
    <>
      <h3>Device profile {p.shared ? '· shared device' : '· personal devices'}</h3>
      <p className="small muted">
        {p.count ? `${p.count} devices · ` : ''}managed by {p.managedBy ?? <span className="danger-text">nobody</span>}
        {p.shared ? ' · the role belongs to the device, not to the user' : ' · roles come from the users (AD / Entra groups)'}
      </p>
      <table className="tbl small">
        <tbody>
          {roles.map((r) => (
            <tr key={r.id}>
              <td>
                <b>{r.name}</b>
                {r.privileged && <span className="pill danger"> privileged</span>}
                {r.group && <div className="muted">{r.group}</div>}
              </td>
              <td>
                {r.access.map((t) => (
                  <div key={t}>
                    <Link id={t.split(':')[0]} />
                    <span className="muted">{t.includes(':') ? ':' + t.split(':')[1] : ''}</span>
                  </div>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {p.level && (
        <>
          <h3>Required baseline: {p.level.replace('-', ' ')}</h3>
          {p.levelWhy && <p className="small muted">because {p.levelWhy}</p>}
          <div className="pills">
            {p.required.map((c) => (
              <span key={c} className={`pill ${p.controls.includes(c) ? 'ok-pill' : 'danger'}`} title={p.controls.includes(c) ? 'enforced' : 'required but not enforced yet'}>
                {p.controls.includes(c) ? '✓' : '✗'} {c}
              </span>
            ))}
          </div>
        </>
      )}
      {p.software.length > 0 && <p className="small">software: {p.software.join(', ')}</p>}
      {p.elements.length > 1 && (
        <p className="small">
          networks:{' '}
          {p.elements.map((e, i) => (
            <span key={e}>
              {i > 0 && ', '}
              <Link id={e} />
            </span>
          ))}
        </p>
      )}
    </>
  );
}
