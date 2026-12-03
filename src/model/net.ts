import type { PortRange } from './types.ts';

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

export function parsePorts(spec: unknown): PortRange[] {
  if (spec === undefined || spec === null || spec === 'any' || spec === '*') return [];
  const items = Array.isArray(spec) ? spec : [spec];
  const out: PortRange[] = [];
  for (const item of items) {
    if (typeof item === 'number') {
      out.push({ from: item, to: item });
      continue;
    }
    const s = String(item).trim();
    for (const part of s.split(',')) {
      const p = part.trim();
      if (!p) continue;
      const m = /^(\d+)\s*-\s*(\d+)$/.exec(p);
      if (m) {
        const a = Number(m[1]);
        const b = Number(m[2]);
        if (a > b || b > 65535) throw new Error(`invalid port range "${p}"`);
        out.push({ from: a, to: b });
      } else if (/^\d+$/.test(p)) {
        const n = Number(p);
        if (n > 65535) throw new Error(`invalid port "${p}"`);
        out.push({ from: n, to: n });
      } else {
        throw new Error(`invalid port "${p}"`);
      }
    }
  }
  return out;
}

/** Empty list means "any port". */
export function portsCover(rule: PortRange[], wanted: PortRange[]): boolean {
  if (rule.length === 0) return true;
  if (wanted.length === 0) return false; // connection to "any" port needs an any-port rule
  return wanted.every((w) => rule.some((r) => r.from <= w.from && r.to >= w.to));
}

export function portsOverlap(a: PortRange[], b: PortRange[]): boolean {
  if (a.length === 0 || b.length === 0) return true;
  return a.some((x) => b.some((y) => x.from <= y.to && y.from <= x.to));
}

export function portCount(r: PortRange[]): number {
  if (r.length === 0) return 65536;
  return r.reduce((n, p) => n + (p.to - p.from + 1), 0);
}

export function formatPorts(r: PortRange[]): string {
  if (r.length === 0) return 'any';
  return r.map((p) => (p.from === p.to ? String(p.from) : `${p.from}-${p.to}`)).join(',');
}

// ---------------------------------------------------------------------------
// IPv4 CIDR (IPv6 is accepted syntactically but only compared literally)
// ---------------------------------------------------------------------------

export interface Cidr {
  base: number;
  bits: number;
  v6?: string;
}

export function isCidrLike(s: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s) || (s.includes(':') && /^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(s));
}

export function parseCidr(s: string): Cidr {
  if (s.includes(':')) return { base: 0, bits: 0, v6: s.toLowerCase() };
  const [ip, bitsStr] = s.split('/');
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new Error(`invalid IPv4 address "${s}"`);
  }
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`invalid prefix length in "${s}"`);
  const raw = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  return { base: (raw & mask(bits)) >>> 0, bits };
}

function mask(bits: number): number {
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

/** true if `inner` is fully contained in `outer`. */
export function cidrContains(outer: string, inner: string): boolean {
  const o = parseCidr(outer);
  const i = parseCidr(inner);
  if (o.v6 || i.v6) return o.v6 === i.v6 || o.v6 === '::/0';
  return o.bits <= i.bits && ((i.base & mask(o.bits)) >>> 0) === o.base;
}
