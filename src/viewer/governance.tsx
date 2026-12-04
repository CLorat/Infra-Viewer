import { CIA_DIMS, CIA_DIM_LABEL, ciaLabel } from '../model/cia';
import type { Analysis, Cia, CiaDim, CiaLevel, Finding, Risk, RiskLevel } from '../model/types';

export const CIA_COLOR: Record<CiaLevel, string> = { normal: '#16a34a', high: '#d97706', 'very-high': '#dc2626' };
export const RISK_COLOR: Record<RiskLevel, string> = { low: '#64748b', medium: '#d97706', high: '#dc2626', critical: '#7f1d1d' };

/** "process:outbound-shipping" → "Outbound shipping" etc. */
export function originText(why: string[], a: Analysis): string {
  if (!why.length) return 'default';
  const name = (w: string) => {
    const [kind, ...rest] = w.split(':');
    const id = rest.join(':').replace(/ \(lowered.*$/, '');
    const lowered = /\(lowered from (.*)\)$/.exec(w)?.[1];
    const n =
      kind === 'process'
        ? a.landscape.processes.find((p) => p.id === id)?.name
        : kind === 'system'
          ? a.landscape.systems.find((s) => s.id === id)?.name
          : a.landscape.elements.find((e) => e.id === id)?.name;
    const label = kind === 'runs' ? `runs ${n ?? id}` : kind === 'element' || (kind === 'system' && lowered) ? `set on ${n ?? id}` : (n ?? id);
    return lowered ? `${label} – lowered from ${lowered}` : label;
  };
  return why.map(name).join(' → ');
}

export function CiaChips({ cia, a, small }: { cia: Pick<Cia, CiaDim> & { why?: Cia['why'] }; a?: Analysis; small?: boolean }) {
  return (
    <span className={`cia-chips${small ? ' small' : ''}`}>
      {CIA_DIMS.map((d) => (
        <span
          key={d}
          className="cia-chip"
          style={{ background: CIA_COLOR[cia[d]] }}
          title={`${CIA_DIM_LABEL[d]}: ${ciaLabel(cia[d])}${cia.why && a ? `\nfrom ${originText(cia.why[d], a)}` : ''}`}
        >
          {d.toUpperCase()}
          {!small && <span className="cia-lvl">{cia[d] === 'very-high' ? '++' : cia[d] === 'high' ? '+' : ''}</span>}
        </span>
      ))}
    </span>
  );
}

/** Table: C / I / A with level and where it comes from. */
export function CiaTable({ cia, a }: { cia: Cia; a: Analysis }) {
  return (
    <table className="tbl small cia-table">
      <tbody>
        {CIA_DIMS.map((d) => (
          <tr key={d}>
            <td style={{ width: 110 }}>{CIA_DIM_LABEL[d]}</td>
            <td style={{ width: 80 }}>
              <span className="pill" style={{ color: CIA_COLOR[cia[d]], borderColor: CIA_COLOR[cia[d]] }}>
                {ciaLabel(cia[d])}
              </span>
            </td>
            <td className="muted">{originText(cia.why[d], a)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function RiskPill({ level }: { level: RiskLevel }) {
  return (
    <span className="pill risk-pill" style={{ background: RISK_COLOR[level], borderColor: RISK_COLOR[level] }} title={`risk rating: ${level}`}>
      {level}
    </span>
  );
}

export function riskState(r: Risk): { text: string; cls: string } {
  if (r.accepted) return { text: `accepted until ${r.until}${r.daysLeft! <= 30 ? ` · ${r.daysLeft} days left` : ''}`, cls: r.daysLeft! <= 30 ? 'warn-text' : 'ok-text' };
  if (r.expired) return { text: `acceptance expired ${r.until}`, cls: 'danger-text' };
  if (r.status === 'closed') return { text: 'closed', cls: 'muted' };
  if (r.status === 'accepted') return { text: 'acceptance incomplete', cls: 'danger-text' };
  return { text: r.status, cls: 'danger-text' };
}

/** Risk line shown under a finding. */
export function FindingRisk({ f, risks }: { f: Finding; risks?: Map<string, Risk> }) {
  const r = f.risk ? risks?.get(f.risk) : undefined;
  if (!r) return null;
  const st = riskState(r);
  return (
    <span className={`small ${st.cls}`}>
      {' '}
      · {r.id} {st.text}
    </span>
  );
}

const LEVEL_ORDER: RiskLevel[] = ['critical', 'high', 'medium', 'low'];

export function RisksPanel({ analysis, onPick, onClose }: { analysis: Analysis; onPick(r: Risk): void; onClose(): void }) {
  const risks = [...analysis.landscape.risks].sort(
    (x, y) => Number(x.accepted || x.status === 'closed') - Number(y.accepted || y.status === 'closed') || LEVEL_ORDER.indexOf(x.level) - LEVEL_ORDER.indexOf(y.level),
  );
  const unrisked = analysis.findings.filter((f) => !f.risk && f.rating && f.severity !== 'info');
  const byLevel = LEVEL_ORDER.map((l) => [l, unrisked.filter((f) => f.rating!.level === l).length] as const).filter(([, n]) => n);
  const open = risks.filter((r) => !r.accepted && r.status !== 'closed').length;
  return (
    <div className="panel findings-panel flows-panel">
      <div className="panel-head">
        <h4>Risk register</h4>
        <span className="small muted">
          {risks.length} risks · <span className={open ? 'danger-text' : 'ok-text'}>{open} not accepted</span> · as of {analysis.asOf}
        </span>
        <button className="close" onClick={onClose}>
          ✕
        </button>
      </div>
      <table className="tbl small flows">
        <thead>
          <tr>
            <th>Risk</th>
            <th>Level</th>
            <th>Status</th>
            <th>Owner</th>
            <th>Covers</th>
          </tr>
        </thead>
        <tbody>
          {risks.map((r) => {
            const st = riskState(r);
            return (
              <tr key={r.id} className={`clickable${r.accepted || r.status === 'closed' ? ' accepted' : ''}`} onClick={() => onPick(r)}>
                <td>
                  <b>{r.id}</b> {r.title}
                  {(r.reason || r.treatment) && <div className="muted">{r.accepted ? r.reason : (r.treatment ?? r.reason)}</div>}
                </td>
                <td>
                  <RiskPill level={r.level} />
                </td>
                <td className={st.cls}>
                  {st.text}
                  {r.change && <div className="muted">change {r.change}</div>}
                </td>
                <td>{r.owner ?? <span className="danger-text">none</span>}</td>
                <td className="muted">{r.covers.length ? `${r.findings.length} finding(s)` : [...r.systems, ...r.elements].join(', ') || 'manual'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {byLevel.length > 0 && (
        <p className="small muted" style={{ marginBottom: 0 }}>
          Findings not in the register yet:{' '}
          {byLevel.map(([l, n]) => (
            <span key={l} style={{ marginRight: 8 }}>
              <RiskPill level={l} /> {n}
            </span>
          ))}
          – see Checks, add them to <code>risks:</code> to accept or track them.
        </p>
      )}
    </div>
  );
}
