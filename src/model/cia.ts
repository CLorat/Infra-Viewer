import type { Cia, CiaDim, CiaLevel, CiaSpec, Element, Finding, Landscape } from './types.ts';

// ---------------------------------------------------------------------------
// Protection needs (CIA) – BSI style maximum principle:
//   process → systems it uses → components of those systems → servers they run on.
// Lowering a value is allowed only with a written reason (distribution effect).
// ---------------------------------------------------------------------------

export const CIA_LEVELS: CiaLevel[] = ['normal', 'high', 'very-high'];
export const CIA_DIMS: CiaDim[] = ['c', 'i', 'a'];
export const CIA_DIM_LABEL: Record<CiaDim, string> = { c: 'Confidentiality', i: 'Integrity', a: 'Availability' };
export const ciaRank = (l: CiaLevel | undefined) => (l ? CIA_LEVELS.indexOf(l) : -1);

export const blankCia = (): Cia => ({ c: 'normal', i: 'normal', a: 'normal', why: { c: [], i: [], a: [] } });

/** Parse "15m", "4h", "1d", "2w" to minutes. */
export function durationMinutes(s: string | undefined): number | undefined {
  const m = s ? /^\s*(\d+(?:\.\d+)?)\s*(m|min|h|d|w)\s*$/i.exec(s) : null;
  if (!m) return undefined;
  const f: Record<string, number> = { m: 1, min: 1, h: 60, d: 1440, w: 10080 };
  return Number(m[1]) * f[m[2].toLowerCase()];
}

export function validCiaSpec(spec: unknown): spec is CiaSpec {
  if (!spec || typeof spec !== 'object') return false;
  return Object.entries(spec).every(([k, v]) => CIA_DIMS.includes(k as CiaDim) && CIA_LEVELS.includes(v as CiaLevel));
}

/** Raise `into` to `from` per dimension, recording where the value came from. */
function raise(into: Cia, from: Cia | CiaSpec, why: (d: CiaDim) => string[]) {
  for (const d of CIA_DIMS) {
    const v = from[d];
    if (v && ciaRank(v) > ciaRank(into[d])) {
      into[d] = v;
      into.why[d] = why(d);
    }
  }
}

/**
 * Apply an explicit override: raising is always fine, lowering needs a reason,
 * else a `cia-lowered` warning is reported and the inherited value is kept.
 */
function override(cia: Cia, spec: CiaSpec | undefined, reason: string | undefined, ref: string, warn: (msg: string) => void) {
  if (!spec) return;
  for (const d of CIA_DIMS) {
    const v = spec[d];
    if (!v || v === cia[d]) continue;
    if (ciaRank(v) > ciaRank(cia[d])) {
      cia[d] = v;
      cia.why[d] = [ref];
    } else if (reason) {
      cia.why[d] = [`${ref} (lowered from ${cia[d]}: ${reason})`];
      cia[d] = v;
    } else {
      warn(`${ref} lowers ${CIA_DIM_LABEL[d].toLowerCase()} from ${cia[d]} to ${v} without "ciaReason" – the inherited value is kept`);
    }
  }
}

/** Fill in process, system and element CIA. Called by resolve(). */
export function computeCia(l: Landscape, findings: Finding[]) {
  const warn = (refs: string[], file: string) => (message: string) =>
    findings.push({ severity: 'warning', code: 'cia-lowered', message, refs, file });

  // systems ← processes
  const sysById = new Map(l.systems.map((s) => [s.id, s]));
  for (const s of l.systems) {
    s.cia = blankCia();
    s.processes = [];
  }
  for (const p of l.processes) {
    for (const sid of p.systems) {
      const s = sysById.get(sid);
      if (!s) continue;
      s.processes.push(p.id);
      raise(s.cia, p.cia, () => [`process:${p.id}`]);
      for (const k of ['rto', 'rpo'] as const) {
        const cur = durationMinutes(s[k]);
        const v = durationMinutes(p[k]);
        if (v !== undefined && (cur === undefined || v < cur)) s[k] = p[k];
      }
    }
  }
  for (const s of l.systems) override(s.cia, s.ciaOverride, s.ciaReason, `system:${s.id}`, warn([], s.source.file));

  // elements ← their systems
  const direct = new Map<string, Cia>();
  for (const e of l.elements) {
    if (!e.systems.length && !e.ciaOverride) continue;
    const cia = blankCia();
    for (const sid of e.systems) {
      const s = sysById.get(sid);
      if (s) raise(cia, s.cia, (d) => [...s.cia.why[d], `system:${s.id}`]);
    }
    direct.set(e.id, cia);
  }

  // servers ← what runs on them (bottom-up), then element overrides
  const children = new Map<string, Element[]>();
  for (const e of l.elements) if (e.parent) (children.get(e.parent) ?? children.set(e.parent, []).get(e.parent)!).push(e);
  const done = new Map<string, Cia | undefined>();
  const effective = (e: Element, depth = 0): Cia | undefined => {
    if (done.has(e.id)) return done.get(e.id);
    done.set(e.id, undefined); // cycle guard
    let cia = direct.get(e.id) ? structuredClone(direct.get(e.id)!) : undefined;
    for (const ch of children.get(e.id) ?? []) {
      const c = depth < 64 ? effective(ch, depth + 1) : undefined;
      if (!c) continue;
      cia ??= blankCia();
      raise(cia, c, (d) => [...c.why[d], `runs:${ch.id}`]);
    }
    if (e.ciaOverride) {
      cia ??= blankCia();
      override(cia, e.ciaOverride, e.ciaReason, `element:${e.id}`, warn([e.id], e.source.file));
    }
    done.set(e.id, cia);
    return cia;
  };
  for (const e of l.elements) e.cia = effective(e);
}

/** CIA an element needs because of its *own* systems / override – not what is hosted on it. */
export function ownCia(e: Element): Cia | undefined {
  if (!e.cia) return undefined;
  if (!e.systems.length && !e.ciaOverride) return undefined;
  const out = blankCia();
  for (const d of CIA_DIMS) {
    // values that only come from hosted components ("runs:") do not count
    if (!e.cia.why[d].some((w) => w.startsWith('runs:'))) {
      out[d] = e.cia[d];
      out.why[d] = e.cia.why[d];
    }
  }
  return out;
}

/** "very-high" → "very high" */
export const ciaLabel = (l: CiaLevel) => l.replace('-', ' ');
