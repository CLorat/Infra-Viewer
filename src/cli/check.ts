#!/usr/bin/env node
/**
 * Validate the landscape and run firewall / exposure checks.
 *
 *   npm run check                       # landscape/ ; fails on errors
 *   npm run check -- path/to/dir --strict   # also fail on warnings
 *   npm run check -- --json             # machine readable output
 */
import { resolve } from 'node:path';
import { loadLandscape } from '../model/load';

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const dir = resolve(args.find((a) => !a.startsWith('--')) ?? process.env.LANDSCAPE_DIR ?? 'landscape');

const a = loadLandscape(dir);
const errors = a.findings.filter((f) => f.severity === 'error');
const warnings = a.findings.filter((f) => f.severity === 'warning');
const infos = a.findings.filter((f) => f.severity === 'info');

if (flags.has('--json')) {
  console.log(JSON.stringify({ findings: a.findings, exposed: a.exposed }, null, 2));
} else {
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  const c = (code: number, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const icon = { error: c(31, '✖ error  '), warning: c(33, '▲ warning'), info: c(36, 'ℹ info   ') };
  const l = a.landscape;
  console.log(c(1, `${l.title}`) + c(2, `  (${a.files.length} files, ${l.zones.length} zones, ${l.elements.length} elements, ${l.connections.length} connections, ${l.firewall.length} firewall rules)`));
  console.log();
  const shown = flags.has('--quiet') ? [...errors, ...warnings] : a.findings;
  for (const f of shown) {
    console.log(`${icon[f.severity]} ${c(2, f.code.padEnd(24))} ${f.message}${f.file ? c(2, `  [${f.file}]`) : ''}`);
  }
  const exposed = Object.entries(a.exposed);
  if (exposed.length) {
    console.log();
    console.log(c(1, 'Internet-reachable elements:'));
    for (const [id, x] of exposed) console.log(`  🌐 ${id}  interfaces: ${x.interfaces.join(', ')}  via ${x.viaRules.join(', ')}`);
  }
  console.log();
  console.log(`${errors.length} error(s), ${warnings.length} warning(s), ${infos.length} info`);
}

if (errors.length || (flags.has('--strict') && warnings.length)) process.exit(1);
