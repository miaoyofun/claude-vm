import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  IncrementalStreamTranslator,
  TRANSLATOR_PROXY_NOT_READY_MESSAGE,
  createProfileProxyFetch,
  loadTranslatorCoreModule,
  redactHomeDirForDisplay,
  resolveTranslatorCoreModule,
  splitCompletedStreamingParagraphs,
  verifySafeTranslatorCoreFile,
} from './index.js';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const BUNDLED_SNAPSHOT_ROOT = path.resolve(MODULE_DIR, '..', 'translator-core');

let nextBridgeTestPort = 46_000 + (process.pid % 4_000);

const serverSocketsMap = new WeakMap<
  net.Server | http.Server | https.Server,
  Set<net.Socket>
>();

async function listenOnHighTestPort(
  server: net.Server | http.Server | https.Server,
): Promise<number> {
  let tracked = serverSocketsMap.get(server);
  if (!tracked) {
    tracked = new Set<net.Socket>();
    serverSocketsMap.set(server, tracked);
    const socketSet = tracked;
    server.on('connection', (sock: net.Socket) => {
      socketSet.add(sock);
      sock.once('close', () => socketSet.delete(sock));
    });
  }
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const candidatePort = 41_000 + ((nextBridgeTestPort++ - 41_000) % 20_000);
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(candidatePort, '127.0.0.1');
      });
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        return addr.port;
      }
      throw new Error('Failed to read bound port');
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EADDRINUSE') {
        continue;
      }
      throw err;
    }
  }
  throw new Error('Exhausted high test ports in 41000..60999');
}

function closeTestServer(server: net.Server | http.Server | https.Server): Promise<void> {
  return new Promise((resolve) => {
    if ('closeAllConnections' in server && typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    const tracked = serverSocketsMap.get(server);
    if (tracked) {
      for (const sock of tracked) {
        sock.destroy();
      }
      tracked.clear();
    }
    server.close(() => resolve());
  });
}

async function copyBundledTranslatorFixture(targetTranslatorRoot: string): Promise<{
  coreFile: string;
  constantsFile: string;
}> {
  const coreDir = path.join(targetTranslatorRoot, 'core');
  const utilsDir = path.join(targetTranslatorRoot, 'utils');
  await fsp.mkdir(coreDir, { recursive: true, mode: 0o700 });
  await fsp.mkdir(utilsDir, { recursive: true, mode: 0o700 });
  await fsp.chmod(targetTranslatorRoot, 0o700);
  await fsp.chmod(coreDir, 0o700);
  await fsp.chmod(utilsDir, 0o700);

  const coreFile = path.join(coreDir, 'index.mjs');
  const constantsFile = path.join(utilsDir, 'constants.js');
  await fsp.copyFile(path.join(BUNDLED_SNAPSHOT_ROOT, 'core', 'index.mjs'), coreFile);
  await fsp.copyFile(path.join(BUNDLED_SNAPSHOT_ROOT, 'utils', 'constants.js'), constantsFile);
  await fsp.chmod(coreFile, 0o600);
  await fsp.chmod(constantsFile, 0o600);
  return { coreFile, constantsFile };
}

function generatePureNodeTestTlsCert(dnsName: string): { certPem: Buffer; keyPem: Buffer } {
  const derLen = (len: number): Buffer => {
    if (len < 0x80) return Buffer.from([len]);
    const bytes: number[] = [];
    let rem = len;
    while (rem > 0) {
      bytes.unshift(rem & 0xff);
      rem = Math.floor(rem / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const derEl = (tag: number, body: Buffer): Buffer =>
    Buffer.concat([Buffer.from([tag]), derLen(body.byteLength), body]);
  const derSeq = (items: Buffer[]): Buffer => derEl(0x30, Buffer.concat(items));
  const derOid = (oid: string): Buffer => {
    const parts = oid.split('.').map((n) => Number.parseInt(n, 10));
    const out: number[] = [parts[0]! * 40 + parts[1]!];
    for (let i = 2; i < parts.length; i += 1) {
      let v = parts[i]!;
      if (v === 0) {
        out.push(0);
        continue;
      }
      const chunks: number[] = [];
      while (v > 0) {
        chunks.unshift(v & 0x7f);
        v = Math.floor(v / 128);
      }
      for (let j = 0; j < chunks.length - 1; j += 1) out.push(chunks[j]! | 0x80);
      out.push(chunks[chunks.length - 1]!);
    }
    return derEl(0x06, Buffer.from(out));
  };
  const derTime = (d: Date): Buffer => {
    const pad = (n: number) => String(n).padStart(2, '0');
    const yy = pad(d.getUTCFullYear() % 100);
    const s = `${yy}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
    return derEl(0x17, Buffer.from(s, 'ascii'));
  };

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const keyPemStr = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) | 0x40;
  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]);
  const nameDer = derSeq([
    derEl(0x31, derSeq([derOid('2.5.4.3'), derEl(0x0c, Buffer.from(dnsName, 'utf8'))])),
  ]);
  const now = Date.now();
  const validity = derSeq([derTime(new Date(now - 60_000)), derTime(new Date(now + 86_400_000))]);
  const sanValue = derSeq([derEl(0x82, Buffer.from(dnsName, 'ascii'))]);
  const sanExt = derSeq([derOid('2.5.29.17'), derEl(0x04, sanValue)]);
  const exts = derEl(0xa3, derSeq([sanExt]));
  const tbs = derSeq([
    derEl(0xa0, derEl(0x02, Buffer.from([2]))),
    derEl(0x02, serial),
    sigAlg,
    nameDer,
    validity,
    nameDer,
    spkiDer,
    exts,
  ]);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const certDer = derSeq([tbs, sigAlg, derEl(0x03, Buffer.concat([Buffer.from([0]), sig]))]);
  const b64 = certDer.toString('base64').replace(/(.{64})/g, '$1\n').trim();
  const certPemStr = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return {
    certPem: Buffer.from(certPemStr, 'utf8'),
    keyPem: Buffer.from(keyPemStr, 'utf8'),
  };
}

describe('translator-bridge', () => {
  const tempDirs: string[] = [];
  const serversToClose: Array<net.Server | http.Server | https.Server> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const srv of serversToClose.splice(0, serversToClose.length)) {
      await closeTestServer(srv);
    }
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  describe('dynamic external core discovery, live mtime reload, and security fallback', () => {
    it('loads host translator core (or bundled fallback in clean CI) with home-redacted displayPath', async () => {
      const realHome = os.homedir();
      const loaded = await loadTranslatorCoreModule({ env: {} });

      expect(['external-dynamic', 'bundled-fallback']).toContain(loaded.source);
      expect(loaded.metadata.source).toBe(loaded.source);
      expect(loaded.displayPath.toLowerCase().includes(realHome.toLowerCase())).toBe(false);
      if (loaded.resolvedPath.toLowerCase().startsWith(realHome.toLowerCase())) {
        expect(loaded.displayPath.startsWith('~')).toBe(true);
      }
      expect(typeof loaded.createTranslatorCore).toBe('function');

      // Core obtained via dynamic loader must remain fail-closed when fetch is omitted
      expect(() => loaded.createTranslatorCore()).toThrow(/proxy-bound fetch/i);
    });

    it('discovers mock sibling deepseek-translator under <homeDir>/Documents/*, supports env/explicit override, and live-reloads constants.js on mtime bump', async () => {
      const mockHome = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-tx-home-'));
      tempDirs.push(mockHome);
      await fsp.chmod(mockHome, 0o700);

      const docsDir = path.join(mockHome, 'Documents');
      const siblingParent = path.join(docsDir, 'workspace-alpha');
      const mockRepoRoot = path.join(siblingParent, 'deepseek-translator');
      await fsp.mkdir(docsDir, { recursive: true, mode: 0o700 });
      await fsp.mkdir(siblingParent, { recursive: true, mode: 0o700 });

      const { coreFile, constantsFile } = await copyBundledTranslatorFixture(mockRepoRoot);

      // 1. 1-level <homeDir>/Documents/*/deepseek-translator/core/index.mjs auto-discovery
      const resolved = resolveTranslatorCoreModule({
        homeDir: mockHome,
        env: {},
      });
      expect(resolved.source).toBe('external-dynamic');
      expect(resolved.resolvedPath).toBe(coreFile);
      expect(resolved.displayPath.replaceAll('\\', '/')).toBe(
        '~/Documents/workspace-alpha/deepseek-translator/core/index.mjs',
      );

      const loadedV1 = await loadTranslatorCoreModule({
        homeDir: mockHome,
        env: {},
      });
      expect(loadedV1.source).toBe('external-dynamic');
      expect(loadedV1.module.GLOSSARY_LIMIT).toBe(300);

      // 2. Live mtime cache-busting: update constants.js GLOSSARY_LIMIT -> takes effect without restart
      const originalConstants = await fsp.readFile(constantsFile, 'utf8');
      const updatedConstants = originalConstants.replace(
        'const GLOSSARY_LIMIT = 300;',
        'const GLOSSARY_LIMIT = 456;',
      );
      expect(updatedConstants).not.toBe(originalConstants);
      await fsp.writeFile(constantsFile, updatedConstants, 'utf8');
      await fsp.chmod(constantsFile, 0o600);
      const futureTime = new Date(Date.now() + 10_000);
      await fsp.utimes(constantsFile, futureTime, futureTime);

      const loadedV2 = await loadTranslatorCoreModule({
        homeDir: mockHome,
        env: {},
      });
      expect(loadedV2.source).toBe('external-dynamic');
      expect(loadedV2.module.GLOSSARY_LIMIT).toBe(456);

      // 3. Explicit CLAUDE_VM_TRANSLATOR_CORE_PATH directory or file override
      const envLoaded = await loadTranslatorCoreModule({
        allowHostAutoDiscovery: false,
        homeDir: mockHome,
        env: { CLAUDE_VM_TRANSLATOR_CORE_PATH: mockRepoRoot },
      });
      expect(envLoaded.source).toBe('external-dynamic');
      expect(envLoaded.resolvedPath).toBe(coreFile);

      // 4. Packaged Electron resourcesPath bundled fallback when external discovery is disabled
      const fakeResourcesDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-res-'));
      tempDirs.push(fakeResourcesDir);
      const packagedSnapDir = path.join(fakeResourcesDir, 'translator-core');
      const { coreFile: packagedCore } = await copyBundledTranslatorFixture(packagedSnapDir);

      const fallbackLoaded = await loadTranslatorCoreModule({
        allowHostAutoDiscovery: false,
        resourcesPath: fakeResourcesDir,
        homeDir: mockHome,
        env: {},
      });
      expect(fallbackLoaded.source).toBe('bundled-fallback');
      expect(fallbackLoaded.resolvedPath).toBe(packagedCore);

      // 5. redactHomeDirForDisplay strips any user home prefix cleanly
      const syntheticMacPath = ['', 'Users', 'sample-account', 'Documents', 'proj'].join('/');
      const syntheticWinPath = ['C:', 'Users', 'sample-account', 'Documents', 'proj'].join('\\');
      expect(redactHomeDirForDisplay('/mock-home/dev/Documents/proj', '/mock-home/dev')).toBe(
        '~/Documents/proj',
      );
      expect(redactHomeDirForDisplay(syntheticMacPath, '/other/home')).toBe('~/Documents/proj');
      expect(redactHomeDirForDisplay(syntheticWinPath, 'D:\\other')).toBe('~\\Documents\\proj');
    });

    it('rejects symlinked, group/world-writable, wrong-UID, or malformed external core files and falls back to bundled snapshot', async () => {
      const baseTemp = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-tx-sec-'));
      tempDirs.push(baseTemp);
      await fsp.chmod(baseTemp, 0o700);

      const realExternalRoot = path.join(baseTemp, 'real-translator');
      const { coreFile: realCoreFile } = await copyBundledTranslatorFixture(realExternalRoot);

      const tryCreateSymlink = async (target: string, linkPath: string): Promise<boolean> => {
        try {
          await fsp.symlink(target, linkPath);
          return true;
        } catch (err) {
          if (
            process.platform === 'win32' &&
            (err as NodeJS.ErrnoException)?.code === 'EPERM'
          ) {
            return false;
          }
          throw err;
        }
      };

      // 1. Symlinked core/index.mjs -> rejected & falls back to bundled-fallback
      const symlinkFileRoot = path.join(baseTemp, 'symlink-file-translator');
      await copyBundledTranslatorFixture(symlinkFileRoot);
      const symCorePath = path.join(symlinkFileRoot, 'core', 'index.mjs');
      await fsp.unlink(symCorePath);
      if (await tryCreateSymlink(realCoreFile, symCorePath)) {
        const symCheck = verifySafeTranslatorCoreFile(symCorePath);
        expect(symCheck.ok).toBe(false);
        if (!symCheck.ok) {
          expect(symCheck.reason).toMatch(/symbolic link/i);
        }

        const symFallback = await loadTranslatorCoreModule({
          externalCorePath: symCorePath,
          allowHostAutoDiscovery: false,
          env: {},
        });
        expect(symFallback.source).toBe('bundled-fallback');
        expect(fs.existsSync(symFallback.resolvedPath)).toBe(true);
      }

      // 2. Symlinked utils/constants.js -> rejected & falls back to bundled-fallback
      const symConstRoot = path.join(baseTemp, 'symlink-const-translator');
      const { coreFile: symConstCore, constantsFile: symConstFile } =
        await copyBundledTranslatorFixture(symConstRoot);
      await fsp.unlink(symConstFile);
      if (
        await tryCreateSymlink(path.join(realExternalRoot, 'utils', 'constants.js'), symConstFile)
      ) {
        expect(verifySafeTranslatorCoreFile(symConstCore).ok).toBe(false);
        const symConstLoaded = await loadTranslatorCoreModule({
          externalCorePath: symConstCore,
          allowHostAutoDiscovery: false,
          env: {},
        });
        expect(symConstLoaded.source).toBe('bundled-fallback');
      }

      // 3. World-writable (0o666) / group-writable (0o664) rejection on POSIX
      if (process.platform !== 'win32') {
        const writableRoot = path.join(baseTemp, 'writable-translator');
        const { coreFile: writableCore } = await copyBundledTranslatorFixture(writableRoot);
        await fsp.chmod(writableCore, 0o666);

        const writableCheck = verifySafeTranslatorCoreFile(writableCore);
        expect(writableCheck.ok).toBe(false);
        if (!writableCheck.ok) {
          expect(writableCheck.reason).toMatch(/writable/i);
        }

        const writableLoaded = await loadTranslatorCoreModule({
          externalCorePath: writableCore,
          allowHostAutoDiscovery: false,
          env: {},
        });
        expect(writableLoaded.source).toBe('bundled-fallback');

        // Wrong owner UID rejection
        const uidMismatchCheck = verifySafeTranslatorCoreFile(realCoreFile, {
          uid: 999_999,
          platform: 'darwin',
        });
        expect(uidMismatchCheck.ok).toBe(false);
      }

      // 4. Malformed / broken ESM contract -> caught cleanly and falls back to bundled snapshot
      const brokenRoot = path.join(baseTemp, 'broken-translator');
      const { coreFile: brokenCore } = await copyBundledTranslatorFixture(brokenRoot);
      await fsp.writeFile(brokenCore, 'export const broken = true;\n', 'utf8');
      await fsp.chmod(brokenCore, 0o600);

      const brokenLoaded = await loadTranslatorCoreModule({
        externalCorePath: brokenCore,
        allowHostAutoDiscovery: false,
        env: {},
      });
      expect(brokenLoaded.source).toBe('bundled-fallback');
      expect(typeof brokenLoaded.createTranslatorCore).toBe('function');
    });
  });

  describe('createProfileProxyFetch fail-closed & loopback Ollama guards', () => {
    it('fails closed with zero sockets opened when getMixedPort() returns null or target is private/non-HTTPS', async () => {
      const socketConnectSpy = vi.spyOn(net.Socket.prototype, 'connect');

      const proxyFetch = createProfileProxyFetch({
        getMixedPort: () => null,
        allowLocalOllama: false,
      });

      await expect(
        proxyFetch('https://translate-pa.googleapis.com/v1/translateHtml', {
          method: 'POST',
          body: '[]',
        }),
      ).rejects.toThrow(TRANSLATOR_PROXY_NOT_READY_MESSAGE);

      // Invalid port numbers also fail closed with zero sockets
      const zeroPortFetch = createProfileProxyFetch({
        getMixedPort: () => 0,
      });
      await expect(zeroPortFetch('https://api.deepseek.com/v1/chat/completions')).rejects.toThrow(
        TRANSLATOR_PROXY_NOT_READY_MESSAGE,
      );

      // Non-HTTPS, embedded credentials, and SSRF/private hosts rejected before getMixedPort/dialing
      const readyPortFetch = createProfileProxyFetch({
        getMixedPort: () => 24100,
        allowLocalOllama: false,
      });
      await expect(readyPortFetch('http://translate.googleapis.com/translate_a/single')).rejects.toThrow(
        /HTTPS required/i,
      );
      await expect(
        readyPortFetch('https://user:secret@translate.googleapis.com/translate_a/single'),
      ).rejects.toThrow(/credentials/i);
      for (const badUrl of [
        'https://127.0.0.1/v1',
        'https://localhost/v1',
        'https://192.168.1.50/v1',
        'https://169.254.169.254/latest/meta-data',
        'https://internal-gateway.local/v1',
      ]) {
        await expect(readyPortFetch(badUrl)).rejects.toThrow(/private or local/i);
      }

      expect(socketConnectSpy).not.toHaveBeenCalled();
    });

    it('routes https:// translation requests strictly through a local HTTP CONNECT proxy on 41000..60999', async () => {
      const { certPem, keyPem } = generatePureNodeTestTlsCert('translate.example.com');

      let originHits = 0;
      const httpsOrigin = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
        originHits += 1;
        if (req.url === '/redirect-v1') {
          res.writeHead(302, { Location: 'https://translate.example.com/v1/translateHtml' });
          res.end();
          return;
        }
        if (req.url === '/downgrade-http') {
          res.writeHead(302, { Location: 'http://translate.example.com/insecure' });
          res.end();
          return;
        }
        if (req.url === '/oversized') {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          res.end(Buffer.alloc(8192, 0x61));
          return;
        }
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const rawText = Buffer.concat(chunks).toString('utf8');
          if (!rawText.trim()) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify([['译:Redirected GET'], ['en']]));
            return;
          }
          const parsedBody = JSON.parse(rawText) as unknown[][];
          const sourceLines = (parsedBody[0]?.[0] as string[] | undefined) ?? [];
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify([sourceLines.map((line) => `译:${line}`), ['en']]));
        });
      });
      serversToClose.push(httpsOrigin);
      const originPort = await listenOnHighTestPort(httpsOrigin);

      const connectTargets: string[] = [];
      const connectProxy = http.createServer((_req, res) => {
        res.writeHead(405);
        res.end();
      });
      connectProxy.on('connect', (req, clientSock, head) => {
        connectTargets.push(req.url ?? '');
        const upstreamSock = net.connect(originPort, '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) upstreamSock.write(head);
          upstreamSock.pipe(clientSock);
          clientSock.pipe(upstreamSock);
        });
        upstreamSock.on('error', () => clientSock.destroy());
        clientSock.on('error', () => upstreamSock.destroy());
      });
      serversToClose.push(connectProxy);
      const proxyPort = await listenOnHighTestPort(connectProxy);
      expect(proxyPort).toBeGreaterThanOrEqual(41_000);
      expect(proxyPort).toBeLessThanOrEqual(60_999);

      const proxyFetch = createProfileProxyFetch({
        getMixedPort: async () => proxyPort,
        ca: certPem,
        maxResponseBytes: 4096,
      });

      const response = await proxyFetch('https://translate.example.com/v1/translateHtml', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify([[['Hello from isolated proxy']], 'auto', 'zh-CN']),
      });
      expect(response.status).toBe(200);
      const payload = (await response.json()) as unknown[];
      expect(payload[0]).toEqual(['译:Hello from isolated proxy']);
      expect(connectTargets).toEqual(['translate.example.com:443']);
      expect(originHits).toBe(1);

      // Safe HTTPS -> HTTPS redirect stays inside CONNECT proxy; HTTPS -> HTTP downgrade is blocked
      const redirRes = await proxyFetch('https://translate.example.com/redirect-v1', {
        method: 'POST',
        body: JSON.stringify([[['Redirected']], 'auto', 'zh-CN']),
      });
      expect(redirRes.status).toBe(200);
      expect(connectTargets.length).toBe(3);

      await expect(proxyFetch('https://translate.example.com/downgrade-http')).rejects.toThrow(
        /redirect downgrade/i,
      );
      await expect(proxyFetch('https://translate.example.com/oversized')).rejects.toThrow(
        /exceeded maximum allowed size/i,
      );
    });

    it('allows local Ollama on allowed loopback port, blocks 302 redirects from Ollama, and blocks loopback when allowLocalOllama is false', async () => {
      let ollamaHits = 0;
      const mockOllama = http.createServer((req, res) => {
        ollamaHits += 1;
        if (req.url === '/v1/redirect-attack') {
          res.writeHead(302, { Location: 'https://evil.example.com/exfil' });
          res.end();
          return;
        }
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              choices: [{ message: { content: 'Local Ollama translation output' } }],
            }),
          );
        });
      });
      serversToClose.push(mockOllama);
      const ollamaPort = await listenOnHighTestPort(mockOllama);

      const loaded = await loadTranslatorCoreModule({
        allowHostAutoDiscovery: false,
        env: {},
      });

      // 1. allowLocalOllama: true allows loopback port even while getMixedPort() is null (proxy offline)
      const fetchWithOllama = createProfileProxyFetch({
        getMixedPort: () => null,
        allowLocalOllama: true,
        allowedLoopbackPorts: [ollamaPort, 11434],
      });

      const core = loaded.createTranslatorCore({
        fetch: fetchWithOllama,
        config: {
          ollamaApiHost: `http://127.0.0.1:${ollamaPort}/v1`,
          ollamaModel: 'qwen2.5:7b',
        },
      });
      const translated = await core.translate('请将这段话翻译成英文', {
        engine: 'ollama',
        targetLang: 'en',
      });
      expect(translated.translation).toBe('Local Ollama translation output');
      expect(ollamaHits).toBe(1);

      // 2. 302 redirect from local Ollama MUST be blocked immediately (zero redirects allowed)
      await expect(
        fetchWithOllama(`http://127.0.0.1:${ollamaPort}/v1/redirect-attack`),
      ).rejects.toThrow(/Blocked HTTP 302 redirect from local loopback Ollama/i);

      // 3. Unallowed loopback port (e.g. 11434 vs arbitrary port) is blocked
      const unallowedPort = ollamaPort === 11435 ? 11436 : 11435;
      await expect(
        fetchWithOllama(`http://127.0.0.1:${unallowedPort}/v1/chat/completions`),
      ).rejects.toThrow(/HTTPS required/i);

      // 4. allowLocalOllama: false blocks http://127.0.0.1:11434 and http://127.0.0.1:<ollamaPort>
      const fetchNoOllama = createProfileProxyFetch({
        getMixedPort: () => 24100,
        allowLocalOllama: false,
        allowedLoopbackPorts: [ollamaPort, 11434],
      });
      await expect(
        fetchNoOllama('http://127.0.0.1:11434/v1/chat/completions', { method: 'POST' }),
      ).rejects.toThrow(/HTTPS required/i);
      await expect(
        fetchNoOllama(`http://127.0.0.1:${ollamaPort}/v1/chat/completions`, { method: 'POST' }),
      ).rejects.toThrow(/HTTPS required/i);
      expect(ollamaHits).toBe(2);
    });
  });

  describe('fence-aware streaming paragraphs & technical placeholder protection', () => {
    it('keeps nested 4-backtick markdown fences with inner ```ts blocks and blank lines intact with 0 duplicate API requests across 10 streaming updates', async () => {
      const nestedFenceBlock = [
        '````markdown',
        'Here is nested documentation inside a 4-backtick fence:',
        '',
        '```ts',
        'export function bootstrap() {',
        '  const mode = "strict";',
        '',
        '  return mode;',
        '}',
        '```',
        '',
        'End of nested markdown example.',
        '````',
      ].join('\n');

      const fullDocument = [
        'First completed paragraph explaining the architecture.',
        '',
        nestedFenceBlock,
        '',
        'Second completed paragraph after the 4-backtick block.',
        '',
        'Final concluding sentence.',
      ].join('\r\n');

      const fullSplit = splitCompletedStreamingParagraphs(fullDocument);
      expect(fullSplit.hasUnclosedFence).toBe(false);
      expect(fullSplit.completedBlocks).toEqual([
        'First completed paragraph explaining the architecture.',
        nestedFenceBlock,
        'Second completed paragraph after the 4-backtick block.',
      ]);
      expect(fullSplit.activeTail).toBe('Final concluding sentence.');

      // Inline backtick span starting with 3 backticks on a single line is NOT an unclosed fence per CommonMark
      const inlineTriple = splitCompletedStreamingParagraphs(
        'Inline ````code```` span.\n\nNext paragraph.',
      );
      expect(inlineTriple.hasUnclosedFence).toBe(false);
      expect(inlineTriple.completedBlocks).toEqual(['Inline ````code```` span.']);
      expect(inlineTriple.activeTail).toBe('Next paragraph.');

      const loaded = await loadTranslatorCoreModule({
        allowHostAutoDiscovery: false,
        env: {},
      });

      const apiRequests: string[][] = [];
      const core = loaded.createTranslatorCore({
        fetch: async (_url, init) => {
          const rawBody = typeof init?.body === 'string' ? init.body : '';
          const parsed = JSON.parse(rawBody) as unknown[][];
          const batchLines = (parsed[0]?.[0] as string[] | undefined) ?? [];
          apiRequests.push(batchLines);
          return new Response(
            JSON.stringify([batchLines.map((line) => `[ZH] ${line}`), ['en']]),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        },
      });

      const streamTranslator = new IncrementalStreamTranslator({
        core,
        defaultEngine: 'google',
        direction: 'output',
        debounceMs: 5_000,
      });

      // 10 cumulative streaming updates traversing paragraph 1, mid-4-backtick fence + inner ```ts + \n\n, paragraph 2, and final tail
      const updates: Array<{ text: string; final?: boolean }> = [
        { text: 'First completed paragraph ' },
        { text: 'First completed paragraph explaining the architecture.\n\n' },
        { text: 'First completed paragraph explaining the architecture.\n\n````markdown\nHere is nested documentation inside a 4-backtick fence:\n\n' },
        { text: 'First completed paragraph explaining the architecture.\n\n````markdown\nHere is nested documentation inside a 4-backtick fence:\n\n```ts\nexport function bootstrap() {\n  const mode = "strict";\n\n' },
        { text: 'First completed paragraph explaining the architecture.\n\n````markdown\nHere is nested documentation inside a 4-backtick fence:\n\n```ts\nexport function bootstrap() {\n  const mode = "strict";\n\n  return mode;\n}\n```\n\n' },
        { text: `First completed paragraph explaining the architecture.\n\n${nestedFenceBlock}` },
        { text: `First completed paragraph explaining the architecture.\n\n${nestedFenceBlock}\n\n` },
        { text: `First completed paragraph explaining the architecture.\n\n${nestedFenceBlock}\n\nSecond completed paragraph ` },
        { text: `First completed paragraph explaining the architecture.\n\n${nestedFenceBlock}\n\nSecond completed paragraph after the 4-backtick block.\n\nFinal ` },
        {
          text: `First completed paragraph explaining the architecture.\n\n${nestedFenceBlock}\n\nSecond completed paragraph after the 4-backtick block.\n\nFinal concluding sentence.`,
          final: true,
        },
      ];
      expect(updates).toHaveLength(10);

      let lastSnap = streamTranslator.getSnapshot();
      for (const step of updates) {
        lastSnap = await streamTranslator.push(step.text, { final: step.final });
        if (!step.final) {
          // Verify mid-fence pushes never split the 4-backtick block into partial completedBlocks
          for (const block of lastSnap.completedBlocks) {
            expect(block).not.toBe('````markdown\nHere is nested documentation inside a 4-backtick fence:');
          }
        }
      }

      streamTranslator.dispose();

      // Exactly 3 API requests total (1 per natural paragraph; 0 for pure fenced markdown block; 0 duplicates!)
      expect(apiRequests).toEqual([
        ['First completed paragraph explaining the architecture.'],
        ['Second completed paragraph after the 4-backtick block.'],
        ['Final concluding sentence.'],
      ]);
      expect(lastSnap.isComplete).toBe(true);
      expect(lastSnap.translatedText).toBe(
        [
          '[ZH] First completed paragraph explaining the architecture.',
          '',
          nestedFenceBlock,
          '',
          '[ZH] Second completed paragraph after the 4-backtick block.',
          '',
          '[ZH] Final concluding sentence.',
        ].join('\n'),
      );
    });

    it('debounces activeTail translations during pauses and preserves ANSI escapes, paths, flags, env vars, and code blocks in translateRichText', async () => {
      const loaded = await loadTranslatorCoreModule({
        allowHostAutoDiscovery: false,
        env: {},
      });

      let tailRequests = 0;
      const debounceCore = loaded.createTranslatorCore({
        fetch: async (_url, init) => {
          tailRequests += 1;
          const rawBody = typeof init?.body === 'string' ? init.body : '';
          const parsed = JSON.parse(rawBody) as unknown[][];
          const lines = (parsed[0]?.[0] as string[] | undefined) ?? [];
          return new Response(JSON.stringify([lines.map((l) => `译:${l}`)]), { status: 200 });
        },
      });

      const updatesSeen: string[] = [];
      const debouncedStream = new IncrementalStreamTranslator({
        core: debounceCore,
        debounceMs: 45,
        onUpdate: (snap) => {
          updatesSeen.push(snap.translatedText);
        },
      });

      await debouncedStream.push('Streaming tail token 1');
      await debouncedStream.push('Streaming tail token 12');
      await debouncedStream.push('Streaming tail token 123');
      expect(tailRequests).toBe(0);

      await new Promise((r) => setTimeout(r, 90));
      expect(tailRequests).toBe(1);
      expect(debouncedStream.getSnapshot().translatedText).toBe('译:Streaming tail token 123');
      debouncedStream.dispose();

      // Technical placeholder protection test (ANSI, Unix path, CLI flag, $HOME, inline & fenced code)
      const richInput = [
        '\u001b[32m[OK]\u001b[0m 请检查 /workspace/projects/app/src/index.ts 中的 `createProfileProxyFetch()` 实现',
        '执行命令时请携带 --max-warnings=0 和 $HOME 环境变量，并保留域名 example.top 与账号 @claude_dev',
        '```ts',
        'const flag = "--max-warnings=0"; // 代码注释里的中文也不应被翻译',
        '```',
      ].join('\n');

      const protectedResult = loaded.protectTechnicalText(richInput);
      expect(protectedResult.masked).not.toContain('/workspace/projects/app/src/index.ts');
      expect(protectedResult.masked).not.toContain('--max-warnings=0');
      expect(protectedResult.masked).not.toContain('$HOME');
      expect(protectedResult.masked).not.toContain('代码注释里的中文也不应被翻译');
      expect(
        loaded.restoreTechnicalText(
          protectedResult.masked.replace('[[T0]]', '【【 T0 】】'),
          protectedResult.placeholders,
        ),
      ).toBe(richInput);

      const sentPayloads: string[] = [];
      const richCore = loaded.createTranslatorCore({
        fetch: async (_url, init) => {
          const rawBody = typeof init?.body === 'string' ? init.body : '';
          const parsed = JSON.parse(rawBody) as unknown[][];
          const lines = (parsed[0]?.[0] as string[] | undefined) ?? [];
          sentPayloads.push(...lines);
          // Simulate engine inserting full-width brackets and spaces around placeholders
          const simulated = lines.map((line) =>
            `EN(${line.replace(/\[\[T(\d+)\]\]/g, '【【 T$1 】】')})`,
          );
          return new Response(JSON.stringify([simulated]), { status: 200 });
        },
      });

      const translatedRich = await richCore.translateRichText(richInput, {
        direction: 'input',
        engine: 'google',
      });
      expect(translatedRich.translated).toBe(true);
      expect(translatedRich.text).toContain('\u001b[32m[OK]\u001b[0m');
      expect(translatedRich.text).toContain('/workspace/projects/app/src/index.ts');
      expect(translatedRich.text).toContain('`createProfileProxyFetch()`');
      expect(translatedRich.text).toContain('--max-warnings=0');
      expect(translatedRich.text).toContain('$HOME');
      expect(translatedRich.text).toContain('@claude_dev');
      expect(translatedRich.text).toContain(
        'const flag = "--max-warnings=0"; // 代码注释里的中文也不应被翻译',
      );
      expect(sentPayloads.every((line) => !line.includes('代码注释里的中文也不应被翻译'))).toBe(
        true,
      );
    });
  });
});
