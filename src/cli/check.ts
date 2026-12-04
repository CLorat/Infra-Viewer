#!/usr/bin/env node
/**
 * Validate the landscape and run firewall / exposure / protection-need checks.
 *
 *   npm run check                            # landscape/ ; fails on errors
 *   npm run check -- path/to/dir --strict    # also fail on warnings
 *   npm run check -- --json                  # machine readable output
 *   npm run check -- --accepted              # also list findings covered by accepted risks
 *   npm run check -- --now 2027-04-01        # evaluate risk expiry as of another day
 *
 * Findings covered by an accepted, unexpired risk (landscape risks:) are not problems
 * and never fail the check.
 */
import { resolve } from 'node:path';
import { loadLandscape } from '../model/load';
import type { Finding } from '../model/types';

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const nowArg = args[args.indexOf('--now') + 1];
const now = flags.has('--now') ? new Date(`${nowArg}T12:00:00Z`) : undefined;
if (now && isNaN(now.getTime())) {
  console.error('--now expects YYYY-MM-DD');
  process.exit(2);
}
const positional = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--now');
const dir = resolve(positional[0] ?? process.env.LANDSCAPE_DIR ?? 'landscape');

const a = loadLandscape(dir, { now });
const problems = a.findings.filter((f) => !f.accepted);
const accepted = a.findings.filter((f) => f.accepted);
const errors = problems.filter((f) => f.severity === 'error');
const warnings = problems.filter((f) => f.severity === 'warning');
const infos = problems.filter((f) => f.severity === 'info');

if (flags.has('--json')) {
  console.log(JSON.stringify({ asOf: a.asOf, findings: a.findings, risks: a.landscape.risks, exposed: a.exposed }, null, 2));
} else {
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  const c = (code: number, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const icon = { error: c(31, '✖ error  '), warning: c(33, '▲ warning'), info: c(36, 'ℹ info   ') };
  const lvl = { low: c(2, 'low     '), medium: c(33, 'medium  '), high: c(31, 'high    '), critical: c(41, 'CRITICAL') + ' ' };
  const line = (f: Finding) =>
    `${icon[f.severity]} ${f.rating ? lvl[f.rating.level] : '        '} ${c(2, f.code.padEnd(24))} ${f.message}${f.risk ? c(35, `  (${f.risk})`) : ''}${f.file ? c(2, `  [${f.file}]`) : ''}`;
  const l = a.landscape;
  console.log(c(1, `${l.title}`) + c(2, `  (${a.files.length} files, ${l.zones.length} zones, ${l.elements.length} elements, ${l.connections.length} connections, ${l.firewall.length} firewall rules, as of ${a.asOf})`));
  console.log();
  for (const f of flags.has('--quiet') ? [...errors, ...warnings] : problems) console.log(line(f));

  if (l.risks.length) {
    console.log();
    console.log(c(1, 'Risk register:'));
    for (const r of l.risks) {
      const state = r.accepted
        ? c(32, `accepted until ${r.until}`) + (r.daysLeft! <= 30 ? c(33, ` (${r.daysLeft} days left)`) : '')
        : r.expired
          ? c(31, `EXPIRED ${r.until}`)
          : c(31, r.status);
      console.log(`  ${r.id.padEnd(12)} ${lvl[r.level]} ${state.padEnd(color ? 32 : 23)} ${r.title}${r.findings.length ? c(2, `  [${r.findings.length} finding(s)]`) : ''}`);
    }
    if (flags.has('--accepted') && accepted.length) {
      console.log();
      console.log(c(1, 'Accepted findings:'));
      for (const f of accepted) console.log(c(2, line(f)));
    }
  }
  const exposed = Object.entries(a.exposed);
  if (exposed.length) {
    console.log();
    console.log(c(1, 'Internet-reachable elements:'));
    for (const [id, x] of exposed) console.log(`  🌐 ${id}  interfaces: ${x.interfaces.join(', ')}  via ${x.viaRules.join(', ')}`);
  }
  console.log();
  console.log(`${errors.length} error(s), ${warnings.length} warning(s), ${infos.length} info` + (accepted.length ? `, ${accepted.length} accepted` : ''));
}

if (errors.length || (flags.has('--strict') && warnings.length)) process.exit(1);
