import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const FLEET_AUDIT_MAIN_ONLY_STUB =
  'export function runFleetIsolationAudit() { throw new Error("fleet-audit is main-process only"); } export function computeProfileSubnetSlot() { throw new Error("fleet-audit is main-process only"); }';

const PROD_MOCK_BRIDGE_STUB = [
  "export { validateMountPathClientPreview } from './mount-preview-validator.js';",
  'export function resetMockBridgeForTesting() {}',
  'export function isMockFallbackAllowed() { return false; }',
  'export function isMockBridgeActive() { return false; }',
  'export function getBridgeApi() {',
  "  if (typeof window !== 'undefined' && window.claudedeck) {",
  '    return window.claudedeck;',
  '  }',
  "  throw new Error('Claude-VM Preload initialization error: window.claudedeck is unavailable in production mode.');",
  '}',
].join('\n');

function stripNodeOnlyMountGuardForRenderer(): Plugin {
  return {
    name: 'claudedeck-strip-node-mount-guard',
    enforce: 'pre',
    load(id) {
      const normalizedId = (id.split('?')[0] ?? id).replace(/\\/g, '/');
      if (normalizedId.endsWith('/packages/shared/dist/fleet-audit.js')) {
        return FLEET_AUDIT_MAIN_ONLY_STUB;
      }
      if (
        normalizedId.endsWith('/packages/shared/dist/mount-guard.js') ||
        normalizedId.endsWith('/packages/shared/dist/backup-crypto.js')
      ) {
        return 'export {};';
      }
      return null;
    },
  };
}

function stripDevMockBridgeForProdBuild(isProdBuild: boolean): Plugin {
  return {
    name: 'claudedeck-strip-dev-mock-bridge',
    enforce: 'pre',
    load(id) {
      if (!isProdBuild || Boolean(process.env.VITEST)) {
        return null;
      }
      const normalizedId = (id.split('?')[0] ?? id).replace(/\\/g, '/');
      if (normalizedId.endsWith('/src/renderer/bridge/mock-bridge.ts')) {
        return PROD_MOCK_BRIDGE_STUB;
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
    stripDevMockBridgeForProdBuild(command === 'build'),
    relaxCspForViteDevServer(command === 'serve'),
    react(),
  ],
  build: {
    outDir: 'dist-renderer',
    emptyOutDir: true,
    target: 'esnext',
    modulePreload: {
      polyfill: false,
    },
    rollupOptions: {
      treeshake: {
        moduleSideEffects: false,
      },
      output: {
        manualChunks(id) {
          const normalizedId = (id.split('?')[0] ?? id).replace(/\\/g, '/');
          if (
            normalizedId.includes('/node_modules/react/') ||
            normalizedId.includes('/node_modules/react-dom/') ||
            normalizedId.includes('/node_modules/scheduler/')
          ) {
            return 'vendor-react';
          }
          if (normalizedId.includes('/node_modules/lucide-react/')) {
            return 'vendor-icons';
          }
          if (normalizedId.includes('/packages/')) {
            return 'shared-core';
          }
          if (
            normalizedId.includes('/src/renderer/rfb/') ||
            normalizedId.endsWith('/src/renderer/components/VncCanvasViewer.tsx') ||
            normalizedId.endsWith('/src/renderer/components/VncPopoutView.tsx')
          ) {
            return 'vnc-engine';
          }
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5179,
    strictPort: true,
  },
}));
