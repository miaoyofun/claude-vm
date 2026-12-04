#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SMOKE_TIMEOUT_MS = 25_000;
const SMOKE_OK_PREFIX = 'CLAUDEDECK_SMOKE_OK ';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const desktopDir = path.join(repoRoot, 'apps', 'desktop');

function resolveElectronBinary() {
  try {
    const requireFromDesktop = createRequire(path.join(desktopDir, 'package.json'));
    const resolved = requireFromDesktop('electron');
    if (typeof resolved === 'string' && resolved.length > 0 && fs.existsSync(resolved)) {
      return resolved;
    }
  } catch {
    // Fall back to local .bin shim if electron package export cannot be resolved directly
  }
  return path.join(
    desktopDir,
    'node_modules',
    '.bin',
    process.platform === 'win32' ? 'electron.cmd' : 'electron',
  );
}

const electronBin = resolveElectronBinary();
const mainEntry = path.join(desktopDir, 'dist-electron', 'main', 'index.js');
const preloadEntry = path.join(desktopDir, 'dist-electron', 'preload', 'index.cjs');
const isolatedPreloadEntry = path.join(
  desktopDir,
  'dist-electron',
  'preload',
  'isolated-window.cjs',
);
const rendererHtml = path.join(desktopDir, 'dist-renderer', 'index.html');

function assertArtifactExists(filePath, hint) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing required smoke-test artifact: ${filePath}\nHint: ${hint}`);
  }
}

async function main() {
  assertArtifactExists(electronBin, 'Install dependencies first.');
  assertArtifactExists(mainEntry, 'Run `pnpm --filter @claudedeck/desktop build:main` first.');
  assertArtifactExists(preloadEntry, 'Run `pnpm --filter @claudedeck/desktop build:main` first.');
  assertArtifactExists(
    isolatedPreloadEntry,
    'Run `pnpm --filter @claudedeck/desktop build:main` first.',
  );
  assertArtifactExists(
    rendererHtml,
    'Run `pnpm --filter @claudedeck/desktop build:renderer` first.',
  );

  const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'claudedeck-smoke-'));
  const startedAt = Date.now();

  try {
    const env = { ...process.env };
    delete env.ELECTRON_RUN_AS_NODE;
    delete env.CLAUDEDECK_RENDERER_URL;
    env.CLAUDEDECK_SMOKE_TEST = '1';
    env.CLAUDEDECK_DATA_DIR = tempDataDir;

    const result = await new Promise((resolve, reject) => {
      const useWinCmdFallback =
        process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(electronBin);
      const spawnCommand = useWinCmdFallback ? process.env.ComSpec || 'cmd.exe' : electronBin;
      const spawnArgs = useWinCmdFallback ? ['/d', '/s', '/c', electronBin, mainEntry] : [mainEntry];

      const child = spawn(spawnCommand, spawnArgs, {
        cwd: repoRoot,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      });

      let stdout = '';
      let stderr = '';
      let timedOut = false;

      const timeoutHandle = setTimeout(() => {
        timedOut = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore kill error
        }
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Ignore kill error
          }
        }, 2_000).unref();
      }, SMOKE_TIMEOUT_MS);

      child.stdout.on('data', (chunk) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', (chunk) => {
        stderr += chunk.toString('utf8');
      });

      child.on('error', (err) => {
        clearTimeout(timeoutHandle);
        reject(err);
      });

      child.on('close', (code, signal) => {
        clearTimeout(timeoutHandle);
        resolve({ code, signal, stdout, stderr, timedOut });
      });
    });

    const elapsedMs = Date.now() - startedAt;

    if (result.timedOut) {
      throw new Error(
        `Electron smoke test timed out after ${SMOKE_TIMEOUT_MS}ms.\n--- stdout ---\n${result.stdout}\n--- stderr ---\n${result.stderr}`,
      );
    }

    if (result.code !== 0) {
      throw new Error(
        `Electron smoke test exited with code=${String(result.code)} signal=${String(result.signal)} (${elapsedMs}ms).\n--- stdout ---\n${result.stdout}\n--- stderr ---\n${result.stderr}`,
      );
    }

    const okLine = result.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.startsWith(SMOKE_OK_PREFIX));

    if (!okLine) {
      throw new Error(
        `Electron exited 0 (${elapsedMs}ms) but did not emit "${SMOKE_OK_PREFIX}<json>".\n--- stdout ---\n${result.stdout}\n--- stderr ---\n${result.stderr}`,
      );
    }

    const rawJson = okLine.slice(SMOKE_OK_PREFIX.length);
    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch (err) {
      throw new Error(
        `Failed to parse smoke-test JSON payload: ${err instanceof Error ? err.message : String(err)}\nPayload: ${rawJson}`,
      );
    }

    if (
      !parsed ||
      parsed.ok !== true ||
      parsed.checks?.bridgeReady !== true ||
      parsed.checks?.sandboxIsolated !== true ||
      parsed.checks?.cspPresent !== true ||
      parsed.checks?.rootRendered !== true
    ) {
      throw new Error(`Smoke-test assertions did not all pass: ${JSON.stringify(parsed)}`);
    }

    process.stdout.write(
      `Electron smoke test PASSED in ${elapsedMs}ms\n${JSON.stringify(parsed, null, 2)}\n`,
    );
  } finally {
    fs.rmSync(tempDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
