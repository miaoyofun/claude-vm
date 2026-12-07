#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const serverDir = path.join(repoRoot, 'apps', 'server');
const desktopDir = path.join(repoRoot, 'apps', 'desktop');

export const DEFAULT_VPS_SERVER_BUNDLE_PATH = path.join(
  serverDir,
  'dist',
  'claude-vm-server.bundle.cjs',
);

function resolveEsbuild() {
  const rootRequire = createRequire(path.join(repoRoot, 'package.json'));
  try {
    return rootRequire('esbuild');
  } catch {
    // Fall through to workspace resolution under strict pnpm node_modules
  }

  const desktopPkgPath = path.join(desktopDir, 'package.json');
  if (fs.existsSync(desktopPkgPath)) {
    const desktopRequire = createRequire(desktopPkgPath);
    try {
      return desktopRequire('esbuild');
    } catch {
      // Fall through to vite transitive dependency
    }
    try {
      const vitePkgPath = desktopRequire.resolve('vite/package.json');
      return createRequire(vitePkgPath)('esbuild');
    } catch {
      // Fall through to vitest transitive dependency
    }
  }

  const vitestPkgPath = rootRequire.resolve('vitest/package.json');
  const vitestRequire = createRequire(vitestPkgPath);
  const viteFromVitest = vitestRequire.resolve('vite/package.json');
  return createRequire(viteFromVitest)('esbuild');
}

function readEmbeddedServerVersion() {
  for (const candidate of [
    path.join(serverDir, 'package.json'),
    path.join(repoRoot, 'package.json'),
  ]) {
    if (fs.existsSync(candidate)) {
      const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
      if (typeof parsed.version === 'string' && parsed.version.trim().length > 0) {
        return parsed.version.trim();
      }
    }
  }
  return '0.1.0';
}

function createVpsServerEsbuildPlugin(embeddedVersion) {
  const normalizedServerCliPath = path.resolve(serverDir, 'src', 'cli.ts');

  return {
    name: 'claude-vm-vps-server-workspace',
    setup(build) {
      build.onResolve({ filter: /^@claudedeck\/([a-z0-9-]+)$/ }, (args) => {
        const match = /^@claudedeck\/([a-z0-9-]+)$/.exec(args.path);
        if (!match) {
          return null;
        }
        const pkgSlug = match[1];
        const pkgRoot = path.join(repoRoot, 'packages', pkgSlug);
        const tsEntry = path.join(pkgRoot, 'src', 'index.ts');
        if (fs.existsSync(tsEntry)) {
          return { path: tsEntry };
        }
        const distEntry = path.join(pkgRoot, 'dist', 'index.js');
        if (fs.existsSync(distEntry)) {
          return { path: distEntry };
        }
        return null;
      });

      build.onLoad({ filter: /cli\.ts$/ }, (args) => {
        if (path.resolve(args.path) !== normalizedServerCliPath) {
          return null;
        }
        let contents = fs.readFileSync(args.path, 'utf8');
        // Strip leading shebang so we emit a single deterministic shebang banner
        contents = contents.replace(/^#![^\r\n]*\r?\n/, '');
        // Embed deterministic build-time server version so standalone remote VPS bundle never reads unrelated ../package.json
        const versionPattern = /function readServerPackageVersion\(\):\s*string\s*\{[\s\S]*?\n\}/;
        if (!versionPattern.test(contents)) {
          throw new Error(
            `VPS server bundle plugin failed: readServerPackageVersion() not found in ${args.path}`,
          );
        }
        contents = contents.replace(
          versionPattern,
          [
            'function readServerPackageVersion(): string {',
            `  return ${JSON.stringify(embeddedVersion)};`,
            '}',
          ].join('\n'),
        );
        return {
          contents,
          loader: 'ts',
          resolveDir: path.dirname(args.path),
        };
      });
    },
  };
}

function parseOutfileArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--outfile=')) {
      const val = arg.slice('--outfile='.length).trim();
      if (!val) {
        throw new Error('--outfile requires a non-empty path');
      }
      return path.resolve(val);
    }
    if (arg === '--outfile') {
      const next = (argv[++i] ?? '').trim();
      if (!next) {
        throw new Error('--outfile requires a non-empty path');
      }
      return path.resolve(next);
    }
  }
  return DEFAULT_VPS_SERVER_BUNDLE_PATH;
}

export async function bundleVpsServer({
  outfile = DEFAULT_VPS_SERVER_BUNDLE_PATH,
  quiet = false,
} = {}) {
  const esbuild = resolveEsbuild();
  const entryPoint = path.join(serverDir, 'src', 'cli.ts');
  if (!fs.existsSync(entryPoint)) {
    throw new Error(`Missing VPS server CLI entry point: ${entryPoint}`);
  }

  const resolvedOutfile = path.resolve(outfile);
  fs.mkdirSync(path.dirname(resolvedOutfile), { recursive: true });
  const embeddedVersion = readEmbeddedServerVersion();

  if (!quiet) {
    process.stdout.write(
      `[bundle-vps-server] Bundling self-contained VPS daemon (v${embeddedVersion}) -> ${path.relative(repoRoot, resolvedOutfile) || resolvedOutfile}\n`,
    );
  }

  await esbuild.build({
    absWorkingDir: repoRoot,
    entryPoints: [entryPoint],
    outfile: resolvedOutfile,
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    mainFields: ['main', 'module'],
    conditions: ['node'],
    minify: false,
    sourcemap: false,
    legalComments: 'none',
    external: ['bufferutil', 'utf-8-validate'],
    banner: {
      js: 'const __claudeVmServerImportMetaUrl = require("node:url").pathToFileURL(__filename).href;',
    },
    define: {
      'import.meta.url': '__claudeVmServerImportMetaUrl',
    },
    plugins: [createVpsServerEsbuildPlugin(embeddedVersion)],
    logLevel: 'warning',
  });

  let bundledText = fs.readFileSync(resolvedOutfile, 'utf8');
  if (!bundledText.startsWith('#!')) {
    bundledText = `#!/usr/bin/env node\n${bundledText}`;
    fs.writeFileSync(resolvedOutfile, bundledText, 'utf8');
  }

  if (process.platform !== 'win32') {
    fs.chmodSync(resolvedOutfile, 0o755);
  }

  if (
    bundledText.includes('ws does not work in the browser') ||
    bundledText.includes('browserExports.WebSocketServer')
  ) {
    throw new Error(
      'VPS server bundle self-check failed: browser stub for `ws` was bundled instead of Node.js `WebSocketServer`.',
    );
  }
  if (!bundledText.includes('WebSocketServer') || !bundledText.includes('websocket-server.js')) {
    throw new Error(
      'VPS server bundle self-check failed: Node.js `ws/lib/websocket-server.js` (`WebSocketServer`) is missing from bundle.',
    );
  }

  const homeDir = os.homedir();
  if (homeDir && homeDir !== '/' && homeDir.length > 3) {
    const homeVariants = new Set([
      homeDir,
      homeDir.replace(/\\/g, '/'),
      JSON.stringify(homeDir).slice(1, -1),
    ]);
    for (const candidate of homeVariants) {
      if (candidate && bundledText.includes(candidate)) {
        throw new Error(
          'VPS server bundle self-check failed: host home directory path leaked into bundle output.',
        );
      }
    }
  }

  execFileSync(process.execPath, ['--check', resolvedOutfile], { stdio: 'inherit' });

  return {
    outfile: resolvedOutfile,
    version: embeddedVersion,
    sizeBytes: fs.statSync(resolvedOutfile).size,
  };
}

const isDirectCliEntry =
  Boolean(process.argv[1]) &&
  fs.realpathSync(path.resolve(process.argv[1])) ===
    fs.realpathSync(fileURLToPath(import.meta.url));

if (isDirectCliEntry) {
  const targetOutfile = parseOutfileArg(process.argv.slice(2));
  const result = await bundleVpsServer({ outfile: targetOutfile });
  process.stdout.write(
    `[bundle-vps-server] Ready (${(result.sizeBytes / 1024).toFixed(1)} KiB).\n`,
  );
}
