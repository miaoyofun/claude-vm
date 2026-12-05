import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function stripNodeOnlyMountGuardForRenderer(): Plugin {
  return {
    name: 'claudedeck-strip-node-mount-guard',
    enforce: 'pre',
    load(id) {
      const normalizedId = (id.split('?')[0] ?? id).replace(/\\/g, '/');
      if (normalizedId.endsWith('/packages/shared/dist/mount-guard.js')) {
        return 'export {};';
      }
      return null;
    },
  };
}

function relaxCspForViteDevServer(isServe: boolean): Plugin {
  return {
    name: 'claudedeck-dev-csp-relax',
    transformIndexHtml(html) {
      if (!isServe) {
        return html;
      }
      return html.replace("script-src 'self';", "script-src 'self' 'unsafe-inline';");
    },
  };
}

export default defineConfig(({ command }) => ({
  root: __dirname,
  base: './',
  plugins: [
    stripNodeOnlyMountGuardForRenderer(),
    relaxCspForViteDevServer(command === 'serve'),
    react(),
  ],
  build: {
    outDir: 'dist-renderer',
    emptyOutDir: true,
    target: 'esnext',
    rollupOptions: {
      treeshake: {
        moduleSideEffects: false,
      },
    },
  },
  server: {
    port: 5179,
    strictPort: true,
  },
}));
