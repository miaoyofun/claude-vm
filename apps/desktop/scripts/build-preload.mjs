import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const FLEET_AUDIT_MAIN_ONLY_STUB =
  'export function runFleetIsolationAudit() { throw new Error("fleet-audit is main-process only"); } export function computeProfileSubnetSlot() { throw new Error("fleet-audit is main-process only"); }';

const preloadCleanSharedPlugin = {
  name: 'claudedeck-preload-clean-shared',
  enforce: 'pre',
  load(id) {
    const normalizedId = id.split('?')[0].replace(/\\/g, '/');
    if (normalizedId.endsWith('/packages/shared/dist/fleet-audit.js')) {
      return FLEET_AUDIT_MAIN_ONLY_STUB;
    }
    if (
      normalizedId.endsWith('/packages/shared/dist/mount-guard.js') ||
      normalizedId.endsWith('/packages/shared/dist/backup-crypto.js') ||
      normalizedId.endsWith('/packages/shared/dist/env-sanitizer.js') ||
      normalizedId.endsWith('/packages/shared/dist/geo-locale.js')
    ) {
      return 'export {};';
    }
    return null;
  },
};

await build({
  configFile: false,
  root: rootDir,
  logLevel: 'warn',
  plugins: [preloadCleanSharedPlugin],
  build: {
    outDir: path.join(rootDir, 'dist-electron', 'preload'),
    emptyOutDir: false,
    target: 'es2022',
    minify: true,
    sourcemap: false,
    lib: {
      entry: path.join(rootDir, 'src', 'preload', 'index.ts'),
      formats: ['cjs'],
      fileName: () => 'index.cjs',
    },
    rollupOptions: {
      external: ['electron'],
      treeshake: {
        moduleSideEffects: false,
      },
    },
  },
});

await build({
  configFile: false,
  root: rootDir,
  logLevel: 'warn',
  build: {
    outDir: path.join(rootDir, 'dist-electron', 'preload'),
    emptyOutDir: false,
    target: 'es2022',
    minify: true,
    sourcemap: false,
    lib: {
      entry: path.join(rootDir, 'src', 'preload', 'isolated-window-preload.ts'),
      formats: ['cjs'],
      fileName: () => 'isolated-window.cjs',
    },
    rollupOptions: {
      external: ['electron'],
      treeshake: {
        moduleSideEffects: false,
      },
    },
  },
});
