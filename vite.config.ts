import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import { loadLandscape, loadStatus } from './src/model/load.ts';

/**
 * Exposes the analysed landscape (YAML → resolved model + check results, compared with
 * the live status in status/) as `virtual:landscape` and pushes updates to the browser
 * whenever a YAML or status file changes. Also serves the status as /status.json – the
 * same file `npm run sync -- --publish dist/status.json` writes next to a built viewer.
 */
function landscape(dir: string, statusDir: string): Plugin {
  const VID = 'virtual:landscape';
  const RID = '\0' + VID;
  const load = () => loadLandscape(dir, { status: loadStatus(statusDir) });
  return {
    name: 'infra-landscape',
    resolveId: (id) => (id === VID ? RID : undefined),
    load(id) {
      if (id !== RID) return;
      return `export default ${JSON.stringify(load())};`;
    },
    configureServer(server) {
      server.watcher.add([dir, statusDir]);
      server.middlewares.use('/status.json', (_req, res) => {
        const s = loadStatus(statusDir);
        res.statusCode = s ? 200 : 404;
        res.setHeader('Content-Type', s ? 'application/json' : 'text/plain');
        res.setHeader('Cache-Control', 'no-store');
        res.end(s ? JSON.stringify(s) : 'no status – run npm run sync');
      });
      const onChange = (file: string) => {
        const yaml = file.startsWith(dir) && /\.ya?ml$/i.test(file);
        const status = file.startsWith(statusDir) && /\.json$/i.test(file);
        if (!yaml && !status) return;
        const mod = server.moduleGraph.getModuleById(RID);
        if (mod) server.moduleGraph.invalidateModule(mod);
        const a = load();
        server.config.logger.info(`landscape reloaded (${yaml ? 'model' : 'status'}): ${a.findings.filter((f) => f.severity === 'error' && !f.accepted).length} error(s)`, { timestamp: true });
        server.ws.send({ type: 'custom', event: 'landscape:update', data: a });
      };
      server.watcher.on('change', onChange);
      server.watcher.on('add', onChange);
      server.watcher.on('unlink', onChange);
    },
  };
}

export default defineConfig({
  base: './',
  build: { chunkSizeWarningLimit: 2500 }, // elkjs is large
  plugins: [react(), landscape(resolve(process.env.LANDSCAPE_DIR ?? 'landscape'), resolve(process.env.STATUS_DIR ?? 'status'))],
});
