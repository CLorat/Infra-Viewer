import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { parse } from 'yaml';
import { analyzeFiles } from './check.ts';
import type { SourceFile } from './resolve.ts';
import type { Analysis, Finding } from './types.ts';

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

/** Read every YAML file below `dir` and run the full analysis. */
export function loadLandscape(dir: string): Analysis & { files: string[] } {
  const paths = findYamlFiles(dir);
  const files: SourceFile[] = [];
  const parseErrors: Finding[] = [];
  for (const p of paths) {
    const file = relative(process.cwd(), p);
    try {
      files.push({ file, data: parse(readFileSync(p, 'utf8')) });
    } catch (e) {
      parseErrors.push({ severity: 'error', code: 'yaml-syntax', message: (e as Error).message.split('\n')[0], refs: [], file });
    }
  }
  const analysis = analyzeFiles(files);
  analysis.findings.unshift(...parseErrors);
  return { ...analysis, files: files.map((f) => f.file) };
}
