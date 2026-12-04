#!/usr/bin/env node
/**
 * Fetch the live status (GLPI = inventory, changes, problems; Prometheus / Alertmanager
 * = health, alerts) and write it to status/*.json. The viewer and `npm run check --status`
 * compare it with the model. Run it from cron / a systemd timer, e.g. every 5 minutes.
 *
 *   npm run sync                         # everything configured
 *   npm run sync -- glpi                 # only GLPI   (e.g. every 30 min)
 *   npm run sync -- monitoring           # only Prometheus / Alertmanager (e.g. every minute)
 *   npm run sync -- --out /srv/status    # other output directory (default status/)
 *   npm run sync -- --publish dist/status.json   # also write the merged file next to the built viewer
 *   npm run sync -- --incidents          # also read open GLPI incidents linked to assets
 *
 * URLs come from `integrations:` in the landscape YAML; override them and pass the secrets
 * with environment variables – never in git:
 *   GLPI_URL, GLPI_APP_TOKEN, GLPI_USER_TOKEN
 *   PROMETHEUS_URL, ALERTMANAGER_URL, PROMETHEUS_TOKEN (optional bearer token)
 */
import { existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { loadLandscape, loadStatus } from '../model/load';
import { fetchGlpi } from '../sync/glpi';
import { fetchMonitoring } from '../sync/prometheus';

const args = process.argv.slice(2);
const opt = (name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const what = new Set(args.filter((a, i) => !a.startsWith('--') && !['--out', '--publish', '--dir'].includes(args[i - 1])));
const want = (k: string) => what.size === 0 || what.has(k) || what.has('all');
const dir = resolve(opt('--dir') ?? process.env.LANDSCAPE_DIR ?? 'landscape');
const out = resolve(opt('--out') ?? process.env.STATUS_DIR ?? 'status');
const publish = opt('--publish');

const cfg = loadLandscape(dir).landscape.integrations;
const env = process.env;

/** Write via a temp file so the viewer never reads half a file. */
function writeJson(path: string, data: unknown) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, JSON.stringify(data, null, 1) + '\n');
  renameSync(tmp, path);
}

let failed = false;
const run = async (name: string, fn: () => Promise<string>) => {
  try {
    console.log(`${name}: ${await fn()}`);
  } catch (e) {
    failed = true;
    console.error(`${name}: FAILED – ${(e as Error).message}`);
  }
};

if (want('glpi')) {
  const url = env.GLPI_URL || cfg.glpi?.url;
  if (!url) {
    if (what.has('glpi')) (failed = true), console.error('glpi: no URL (integrations.glpi.url or GLPI_URL)');
  } else if (!env.GLPI_USER_TOKEN) {
    failed = true;
    console.error('glpi: set GLPI_USER_TOKEN (and GLPI_APP_TOKEN if the API client requires one)');
  } else {
    await run('glpi', async () => {
      const s = await fetchGlpi({ url, appToken: env.GLPI_APP_TOKEN, userToken: env.GLPI_USER_TOKEN!, itemtypes: cfg.glpi?.itemtypes, incidents: args.includes('--incidents') });
      writeJson(join(out, 'glpi.json'), s);
      return `${s.assets.length} assets, ${s.tickets.filter((t) => t.open).length} open changes/problems → ${join(out, 'glpi.json')}`;
    });
  }
}

if (want('monitoring')) {
  const prometheus = env.PROMETHEUS_URL || cfg.prometheus?.url;
  const alertmanager = env.ALERTMANAGER_URL || cfg.alertmanager?.url;
  if (!prometheus && !alertmanager) {
    if (what.has('monitoring')) (failed = true), console.error('monitoring: no URL (integrations.prometheus.url or PROMETHEUS_URL)');
  } else {
    await run('monitoring', async () => {
      const s = await fetchMonitoring({ prometheus, alertmanager, token: env.PROMETHEUS_TOKEN, instanceLabel: cfg.prometheus?.instanceLabel });
      writeJson(join(out, 'monitoring.json'), s);
      const down = s.targets.filter((t) => t.health === 'down').length;
      return `${s.targets.length} targets (${down} down), ${s.alerts.filter((a) => a.state === 'firing').length} alerts firing → ${join(out, 'monitoring.json')}`;
    });
  }
}

if (publish) {
  const s = existsSync(out) ? loadStatus(out) : undefined;
  if (s) {
    writeJson(resolve(publish), s);
    console.log(`published ${resolve(publish)}`);
  }
}
process.exit(failed ? 1 : 0);
