#!/usr/bin/env node
/**
 * Firewall flows that are actually needed, derived from the component connections
 * and rolled up to the servers / VMs / clusters they run on.
 *
 *   npm run rules                 # table of flows that cross a firewall
 *   npm run rules -- --missing    # only flows no rule allows yet
 *   npm run rules -- --csv > firewall-request.csv
 */
import { resolve } from 'node:path';
import { formatPorts } from '../model/net.ts';
import { loadLandscape } from '../model/load.ts';
import { flowsCsv, requiredFlows } from '../model/views.ts';

process.stdout.on('error', (e: NodeJS.ErrnoException) => e.code === 'EPIPE' && process.exit(0));
const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const dir = resolve(args.find((a) => !a.startsWith('--')) ?? process.env.LANDSCAPE_DIR ?? 'landscape');
const a = loadLandscape(dir);
const all = requiredFlows(a).flows.filter((f) => f.filtered);
const notAllowed = all.filter((f) => f.status !== 'allowed').length;
let flows = all;
if (flags.has('--missing')) flows = flows.filter((f) => f.status !== 'allowed');

if (flags.has('--csv')) {
  process.stdout.write(flowsCsv(a, flows));
} else {
  const name = (id: string) => a.landscape.elements.find((e) => e.id === id)?.name ?? id;
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  const c = (code: number, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const st = { allowed: c(32, '✔ allowed'), missing: c(31, '✖ MISSING'), denied: c(31, '✖ denied '), unfiltered: '  -' };
  const rows = flows
    .sort((x, y) => (x.fromZone ?? '').localeCompare(y.fromZone ?? '') || name(x.from).localeCompare(name(y.from)))
    .map((f) => [
      st[f.status],
      `${name(f.from)} (${f.sources.join(' ')})`,
      `${name(f.to)} (${f.destinations.join(' ')})`,
      `${f.protocol}/${formatPorts(f.ports)}`,
      f.apps.join('/'),
      f.rules.join(',') || '-',
      `${f.via.length}`,
    ]);
  const head = ['status', 'source', 'destination', 'port', 'app', 'rules', 'conns'];
  const strip = (s: string) => s.replace(/\x1b\[\d+m/g, '');
  const w = head.map((h, i) => Math.max(h.length, ...rows.map((r) => strip(r[i]).length)));
  const line = (r: string[]) => r.map((x, i) => x + ' '.repeat(w[i] - strip(x).length)).join('  ');
  console.log(c(1, line(head)));
  rows.forEach((r) => console.log(line(r)));
  console.log(`\n${all.length} server-to-server flows cross a firewall, ${notAllowed} not allowed`);
  if (notAllowed) process.exitCode = 1;
}
