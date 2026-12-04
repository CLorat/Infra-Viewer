// What the diagram draws. Everything here is presentation only – the sidebar always
// shows the full detail of what is selected.

export interface Display {
  /** Interface rows (port · protocol · exposure) on the boxes. */
  interfaces: boolean;
  /** Port labels on the lines (selected / highlighted lines always get one). */
  edgeLabels: boolean;
  /** Cross-cutting badges (SIEM, EDR, backup …) at the bottom of boxes. */
  aspectBadges: boolean;
  /** Error / warning counters and 🌐 on boxes. */
  findingBadges: boolean;
  /** Live status badges (Prometheus, GLPI). */
  live: boolean;
  /** Selecting a system / process / role / risk shows only what belongs to it (else: highlight). */
  isolate: boolean;
}

export type DetailLevel = 'simple' | 'detailed';

export const PRESETS: Record<DetailLevel, Display> = {
  simple: { interfaces: false, edgeLabels: false, aspectBadges: false, findingBadges: true, live: false, isolate: true },
  detailed: { interfaces: true, edgeLabels: true, aspectBadges: true, findingBadges: true, live: true, isolate: true },
};

export const DISPLAY_LABEL: Record<keyof Display, string> = {
  interfaces: 'Interfaces on boxes',
  edgeLabels: 'Port labels on lines',
  aspectBadges: 'Cross-cutting badges',
  findingBadges: 'Finding counters',
  live: 'Live status badges',
  isolate: 'Selecting a system shows only its parts',
};

const KEY = 'infra-viewer.display';

/** Saved choice of this browser, else the model's default (`diagram.detail`), else simple. */
export function loadDisplay(modelDefault?: DetailLevel): Display {
  const preset = PRESETS[modelDefault ?? 'simple'];
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? 'null') as Partial<Display> | null;
    if (saved && typeof saved === 'object') return { ...preset, ...saved };
  } catch {
    /* no storage */
  }
  return { ...preset };
}

export function saveDisplay(d: Display | null) {
  try {
    if (d) localStorage.setItem(KEY, JSON.stringify(d));
    else localStorage.removeItem(KEY);
  } catch {
    /* no storage */
  }
}

export const presetOf = (d: Display): DetailLevel | undefined =>
  (Object.keys(PRESETS) as DetailLevel[]).find((k) => (Object.keys(d) as Array<keyof Display>).every((x) => PRESETS[k][x] === d[x]));
