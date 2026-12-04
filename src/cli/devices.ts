#!/usr/bin/env node
/**
 * Target configuration per device profile – e.g. as the to-do list for Intune:
 * roles on the device, the protection level they need, required vs. enforced
 * controls, software, networks and VPN pools.
 *
 *   npm run devices              # all profiles
 *   npm run devices -- --json
 */
import { resolve } from 'node:path';
import { loadLandscape } from '../model/load';

process.stdout.on('error', (e: NodeJS.ErrnoException) => {
  if (e.code === 'EPIPE') process.exit(0);
  throw e;
});

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const dir = resolve(args.find((a) => !a.startsWith('--')) ?? process.env.LANDSCAPE_DIR ?? 'landscape');
const a = loadLandscape(dir);
const l = a.landscape;

const rows = l.profiles.map((p) => {
  const roles = l.roles.filter((r) => p.roles.includes(r.id));
  const els = p.elements.map((id) => l.elements.find((e) => e.id === id)!);
  return {
    id: p.id,
    name: p.name,
    kind: p.kind,
    count: p.count,
    shared: p.shared,
    managedBy: p.managedBy ?? null,
    roles: roles.map((r) => ({ id: r.id, name: r.name, group: r.group, privileged: r.privileged, access: r.access })),
    level: p.level ?? null,
    because: p.levelWhy ?? null,
    required: p.required,
    enforced: p.controls,
    missing: p.missing,
    software: p.software,
    networks: els.map((e) => ({ element: e.id, zone: e.zone, vpn: e.vpn ?? null, cidrs: l.zones.find((z) => z.id === e.zone)?.cidrs ?? [] })),
  };
});

if (flags.has('--json')) {
  console.log(JSON.stringify(rows, null, 2));
} else {
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  const c = (code: number, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  for (const r of rows) {
    console.log(c(1, `${r.name}`) + c(2, `  (${r.id}, ${r.kind}${r.count ? ` ×${r.count}` : ''}${r.shared ? ', shared device' : ''}, managed by ${r.managedBy ?? 'nobody'})`));
    console.log(`  roles      ${r.roles.map((x) => `${x.name}${x.group ? ` [${x.group}]` : ''}${x.privileged ? ' (privileged)' : ''}`).join(', ') || c(31, 'none')}`);
    console.log(`  level      ${r.level ?? '-'}${r.because ? c(2, `  because ${r.because}`) : ''}`);
    console.log(`  controls   ${r.required.map((x) => (r.enforced.includes(x) ? c(32, `✔ ${x}`) : c(31, `✖ ${x}`))).join('  ') || '-'}`);
    if (r.software.length) console.log(`  software   ${r.software.join(', ')}`);
    for (const n of r.networks) console.log(`  network    ${n.vpn ? `VPN ${n.vpn} pool` : 'on site'} ${n.zone} ${c(2, n.cidrs.join(' '))}`);
    console.log();
  }
  const missing = rows.reduce((n, r) => n + r.missing.length, 0);
  console.log(`${rows.length} device profiles, ${missing} required control(s) not enforced yet`);
}
