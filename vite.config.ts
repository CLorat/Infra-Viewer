import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import { loadLandscape } from './src/model/load.ts';

/**
 * Exposes the analysed landscape (YAML → resolved model + check results) as
 * `virtual:landscape` and pushes updates to the browser whenever a YAML file changes.
 */
function landscape(dir: string): Plugin {
  const VID = 'virtual:landscape';
  const RID = '\0' + VID;
  return {
    name: 'infra-landscape',
    resolveId: (id) => (id === VID ? RID : undefined),
    load(id) {
      if (id !== RID) return;
      return `export default ${JSON.stringify(loadLandscape(dir))};`;
    },
    configureServer(server) {
      server.watcher.add(dir);
      const onChange = (file: string) => {
        if (!file.startsWith(dir) || !/\.ya?ml$/i.test(file)) return;
        const mod = server.moduleGraph.getModuleById(RID);
        if (mod) server.moduleGraph.invalidateModule(mod);
        const a = loadLandscape(dir);
        server.config.logger.info(`landscape reloaded: ${a.findings.filter((f) => f.severity === 'error').length} error(s)`, { timestamp: true });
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
  plugins: [react(), landscape(resolve(process.env.LANDSCAPE_DIR ?? 'landscape'))],
});
