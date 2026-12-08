#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SMOKE_TIMEOUT_MS = 60_000;
const SMOKE_OK_PREFIX = 'CLAUDEDECK_SMOKE_OK ';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const desktopDir = path.join(repoRoot, 'apps', 'desktop');

const MOCK_GEOIP_PAYLOAD = {
  ip: '198.51.100.77',
  country_code: 'US',
  country_name: 'United States',
  city: 'Los Angeles',
  timezone: { id: 'America/Los_Angeles' },
  connection: { asn: 15169 },
};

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

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind ephemeral loopback server port.'));
        return;
      }
      resolve(addr.port);
    });
  });
}

function closeServerWithSockets(server, sockets) {
  return new Promise((resolve) => {
    for (const sock of sockets) {
      sock.destroy();
    }
    sockets.clear();
    server.close(() => resolve());
  });
}

async function startMockGeoIpServer() {
  const sockets = new Set();
  let requestsServed = 0;

  const server = http.createServer((_req, res) => {
    requestsServed += 1;
    const body = JSON.stringify(MOCK_GEOIP_PAYLOAD);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      Connection: 'close',
    });
    res.end(body);
  });

  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.once('close', () => sockets.delete(sock));
  });

  const port = await listenServer(server);
  return {
    port,
    url: `http://127.0.0.1:${port}/geoip`,
    getRequestsServed: () => requestsServed,
    close: () => closeServerWithSockets(server, sockets),
  };
}

async function startMockHttpProxyServer(allowedTargetPort) {
  const sockets = new Set();
  let requestsForwarded = 0;

  const server = http.createServer((req, res) => {
    const rawUrl = req.url ?? '';
    let targetUrl;
    try {
      targetUrl =
        rawUrl.startsWith('http://') || rawUrl.startsWith('https://')
          ? new URL(rawUrl)
          : new URL(`http://${req.headers.host ?? ''}${rawUrl}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Proxy Request');
      return;
    }

    const targetPort = Number.parseInt(targetUrl.port || '80', 10);
    if (
      targetUrl.protocol !== 'http:' ||
      targetUrl.hostname !== '127.0.0.1' ||
      targetPort !== allowedTargetPort
    ) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Smoke proxy strictly forwards only to local GeoIP fixture.');
      return;
    }

    requestsForwarded += 1;
    const upstreamReq = http.request(
      {
        host: '127.0.0.1',
        port: allowedTargetPort,
        method: req.method ?? 'GET',
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers: {
          Accept: 'application/json',
          Connection: 'close',
        },
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
      }
      res.end(`Smoke proxy upstream error: ${err.message}`);
    });
    req.pipe(upstreamReq);
  });

  server.on('connect', (req, clientSocket, head) => {
    sockets.add(clientSocket);
    clientSocket.once('close', () => sockets.delete(clientSocket));

    const authority = (req.url ?? '').trim();
    const expectedAuthority = `127.0.0.1:${allowedTargetPort}`;
    if (authority !== expectedAuthority) {
      clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    requestsForwarded += 1;
    const upstreamSocket = net.connect(allowedTargetPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    sockets.add(upstreamSocket);
    upstreamSocket.once('close', () => sockets.delete(upstreamSocket));
    upstreamSocket.on('error', () => {
      clientSocket.destroy();
      upstreamSocket.destroy();
    });
    clientSocket.on('error', () => {
      upstreamSocket.destroy();
      clientSocket.destroy();
    });
  });

  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.once('close', () => sockets.delete(sock));
  });

  const port = await listenServer(server);
  return {
    port,
    getRequestsForwarded: () => requestsForwarded,
    close: () => closeServerWithSockets(server, sockets),
  };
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

  let geoIpServer = null;
  let proxyServer = null;

  try {
    geoIpServer = await startMockGeoIpServer();
    proxyServer = await startMockHttpProxyServer(geoIpServer.port);

    const env = { ...process.env };
    delete env.ELECTRON_RUN_AS_NODE;
    delete env.ELECTRON_FORCE_IS_PACKAGED;
    delete env.CLAUDEDECK_RENDERER_URL;
    env.CLAUDEDECK_SMOKE_TEST = '1';
    env.CLAUDEDECK_DATA_DIR = tempDataDir;
    env.CLAUDEDECK_SMOKE_PROXY_PORT = String(proxyServer.port);
    env.CLAUDEDECK_SMOKE_GEOIP_URL = geoIpServer.url;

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
      let killHandle = null;

      const clearTimers = () => {
        clearTimeout(timeoutHandle);
        if (killHandle !== null) {
          clearTimeout(killHandle);
          killHandle = null;
        }
      };

      const timeoutHandle = setTimeout(() => {
        timedOut = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore kill error
        }
        killHandle = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Ignore kill error
          }
        }, 2_000);
        killHandle.unref();
      }, SMOKE_TIMEOUT_MS);

      child.stdout.on('data', (chunk) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', (chunk) => {
        stderr += chunk.toString('utf8');
      });

      child.on('error', (err) => {
        clearTimers();
        reject(err);
      });

      child.on('close', (code, signal) => {
        clearTimers();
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

    const proof = parsed?.isolatedWindowProof;
    const selfTestStatuses =
      proof?.window?.selfTestStatuses && typeof proof.window.selfTestStatuses === 'object'
        ? proof.window.selfTestStatuses
        : {};
    const requiredSelfTestKeys = [
      'tz',
      'tzOffset',
      'locale',
      'screen',
      'webgl',
      'canvas',
      'webrtc',
      'ipc',
      'webdriver',
      'audio',
      'battery',
    ];
    const observedUa =
      typeof proof?.window?.observedUserAgent === 'string' ? proof.window.observedUserAgent : '';
    const observedWorkerUa =
      typeof proof?.window?.observedWorkerUserAgent === 'string'
        ? proof.window.observedWorkerUserAgent
        : '';
    const observedBrands = Array.isArray(proof?.window?.observedUserAgentBrands)
      ? proof.window.observedUserAgentBrands
      : [];
    const renderedCsp = typeof parsed?.cspContent === 'string' ? parsed.cspContent : '';
    if (
      !parsed ||
      parsed.ok !== true ||
      parsed.checks?.bridgeReady !== true ||
      parsed.checks?.sandboxIsolated !== true ||
      parsed.checks?.cspPresent !== true ||
      parsed.checks?.cspNoWildcardWss !== true ||
      renderedCsp.length === 0 ||
      /(?:^|\s)wss:(?:\s|;|$)/.test(renderedCsp) ||
      parsed.checks?.rootRendered !== true ||
      parsed.bridgeMethodCount !== 73 ||
      typeof parsed.limaInstall?.installed !== 'boolean' ||
      typeof parsed.watchdogStatus?.running !== 'boolean' ||
      typeof parsed.appUpdates?.currentVersion !== 'string' ||
      typeof parsed.appUpdates?.updateAvailable !== 'boolean' ||
      !proof ||
      proof.egress?.ok !== true ||
      proof.egress?.exitIp !== '198.51.100.77' ||
      proof.egress?.timezone !== 'America/Los_Angeles' ||
      proof.egress?.alignedLocale !== 'en_US.UTF-8' ||
      proof.dispatch?.matchedProfile !== true ||
      proof.window?.cdpOverridesApplied !== true ||
      proof.window?.webglPolicy !== 'disabled' ||
      proof.window?.canvasPolicy !== 'block-readback' ||
      proof.window?.observedTimeZone !== 'America/Los_Angeles' ||
      (proof.window?.observedTimezoneOffset !== 420 &&
        proof.window?.observedTimezoneOffset !== 480) ||
      proof.window?.observedAudioDeterministic !== true ||
      proof.window?.observedBatteryCharging !== true ||
      proof.window?.observedBatteryLevel !== 1 ||
      proof.window?.observedLanguage !== 'en-US' ||
      observedUa.length === 0 ||
      !/Chrome\//i.test(observedUa) ||
      /Electron\//i.test(observedUa) ||
      /claudedeck-desktop\//i.test(observedUa) ||
      /claude-vm\//i.test(observedUa) ||
      !observedBrands.includes('Chromium') ||
      !observedBrands.includes('Google Chrome') ||
      observedBrands.some((brand) => /Electron|claudedeck|claude-vm/i.test(String(brand))) ||
      proof.window?.observedWebdriver !== false ||
      typeof proof.window?.expectedHardwareConcurrency !== 'number' ||
      proof.window?.observedHardwareConcurrency !== proof.window?.expectedHardwareConcurrency ||
      proof.window?.observedWorkerHardwareConcurrency !==
        proof.window?.expectedHardwareConcurrency ||
      typeof proof.window?.expectedDeviceMemory !== 'number' ||
      proof.window?.observedDeviceMemory !== proof.window?.expectedDeviceMemory ||
      proof.window?.observedWorkerTimeZone !== 'America/Los_Angeles' ||
      !/Chrome\//i.test(observedWorkerUa) ||
      /Electron\//i.test(observedWorkerUa) ||
      /claudedeck-desktop\//i.test(observedWorkerUa) ||
      /claude-vm\//i.test(observedWorkerUa) ||
      proof.window?.hasClaudeDeckBridge !== false ||
      proof.window?.hasNodeRequire !== false ||
      proof.window?.observedScreenWidth !== proof.window?.expectedScreenWidth ||
      proof.window?.observedScreenHeight !== proof.window?.expectedScreenHeight ||
      !requiredSelfTestKeys.every((key) => selfTestStatuses[key] === 'PASS') ||
      proof.fullResetPartitionCleared !== true
    ) {
      throw new Error(`Smoke-test assertions did not all pass: ${JSON.stringify(parsed)}`);
    }

    if (proxyServer.getRequestsForwarded() < 1 || geoIpServer.getRequestsServed() < 1) {
      throw new Error(
        `Expected real proxy traversal (proxyForwarded=${proxyServer.getRequestsForwarded()}, geoIpServed=${geoIpServer.getRequestsServed()}).`,
      );
    }

    process.stdout.write(
      `Electron smoke test PASSED in ${elapsedMs}ms (proxyForwarded=${proxyServer.getRequestsForwarded()}, geoIpServed=${geoIpServer.getRequestsServed()})\n${SMOKE_OK_PREFIX}${JSON.stringify(parsed)}\n`,
    );
  } finally {
    if (proxyServer) {
      await proxyServer.close().catch(() => undefined);
    }
    if (geoIpServer) {
      await geoIpServer.close().catch(() => undefined);
    }
    try {
      fs.rmSync(tempDataDir, { recursive: true, force: true });
    } catch {
      // Ignore best-effort temporary data dir cleanup errors
    }
  }
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
