import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { parse } from 'yaml';
import { analyzeFiles, type AnalyzeOptions } from './check.ts';
import type { SourceFile } from './resolve.ts';
import type { Analysis, ElementSpec, Finding, LandscapeFile, Status, ZoneSpec } from './types.ts';

const MIME: Record<string, string> = { '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp' };

/**
 * `icon: icons/fortinet.svg` (relative to the YAML file) is inlined as a data URI so the
 * viewer – and the static build – work without serving extra files.
 */
function inlineIcons(data: LandscapeFile, yamlPath: string, problems: Finding[], file: string) {
  const fix = (o: { icon?: string; id?: string }) => {
    const icon = o.icon;
    if (!icon || /^(data:|https?:)/.test(icon) || !MIME[extname(icon).toLowerCase()]) return;
    const p = resolve(dirname(yamlPath), icon);
    if (!existsSync(p)) {
      problems.push({ severity: 'warning', code: 'missing-icon', message: `icon file "${icon}" of ${o.id} not found`, refs: o.id ? [o.id] : [], file });
      o.icon = undefined;
      return;
    }
    o.icon = `data:${MIME[extname(p).toLowerCase()]};base64,${readFileSync(p).toString('base64')}`;
  };
  const walkEl = (e: ElementSpec) => {
    fix(e);
    e.children?.forEach(walkEl);
  };
  const walkZone = (z: ZoneSpec) => {
    fix(z);
    z.zones?.forEach(walkZone);
  };
  data.elements?.forEach(walkEl);
  data.zones?.forEach(walkZone);
  data.aspects?.forEach(fix);
}

export function findYamlFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    if (name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...findYamlFiles(p));
    else if (/\.ya?ml$/i.test(name)) out.push(p);
  }
  return out;
}

/**
 * Live status written by `npm run sync`: `glpi.json` and `monitoring.json` in `dir`
 * (or one merged `status.json`). Returns undefined if there is none.
 */
export function loadStatus(dir: string): Status | undefined {
  if (!existsSync(dir)) return undefined;
  const read = (name: string) => {
    const p = join(dir, name);
    if (!existsSync(p)) return undefined;
    try {
      return JSON.parse(readFileSync(p, 'utf8'));
    } catch {
      return undefined; // half-written file – next sync fixes it
    }
  };
  const merged = (read('status.json') ?? {}) as Status;
  const status: Status = { glpi: read('glpi.json') ?? merged.glpi, monitoring: read('monitoring.json') ?? merged.monitoring };
  return status.glpi || status.monitoring ? status : undefined;
}

/** Read every YAML file below `dir` and run the full analysis. */
export function loadLandscape(dir: string, opts: AnalyzeOptions = {}): Analysis & { files: string[]; sources: SourceFile[] } {
  const paths = findYamlFiles(dir);
  const files: SourceFile[] = [];
  const parseErrors: Finding[] = [];
  for (const p of paths) {
    const file = relative(process.cwd(), p);
    try {
      const data = parse(readFileSync(p, 'utf8')) as LandscapeFile;
      if (data && typeof data === 'object') inlineIcons(data, p, parseErrors, file);
      files.push({ file, data });
    } catch (e) {
      parseErrors.push({ severity: 'error', code: 'yaml-syntax', message: (e as Error).message.split('\n')[0], refs: [], file });
    }
  }
  const analysis = analyzeFiles(files, opts);
  analysis.findings.unshift(...parseErrors);
  return { ...analysis, files: files.map((f) => f.file), sources: files };
}
