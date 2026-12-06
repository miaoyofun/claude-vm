import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  FALLBACK_MIHOMO_VERSION,
  MAX_MIHOMO_DECOMPRESSED_BYTES,
  MAX_MIHOMO_DOWNLOAD_BYTES,
  assertAllowedMihomoDownloadUrl,
  buildVersionedMihomoAssetName,
  extractExecutableFromZipBuffer,
  getMihomoInstallInfo,
  installMihomoBinary,
  isValidNativeExecutableMagic,
  resolveLatestMihomoReleaseTag,
} from './index.js';

function listenOnRandomLocalPort(server: http.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        resolve(addr.port);
      } else {
        reject(new Error('Failed to obtain bound port'));
      }
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const TEST_CRC32_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function testCrc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = TEST_CRC32_TABLE[(crc ^ buf[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

interface SyntheticZipEntryInput {
  name: string;
  data: Buffer;
  method?: number; // 0 = stored, 8 = deflate (default 8)
  flags?: number;
  versionMadeBy?: number;
  externalAttrs?: number;
  declaredUncompressedSize?: number;
  declaredCrc32?: number;
}

function buildSyntheticZip(entries: readonly SyntheticZipEntryInput[]): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let localOffset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const method = entry.method ?? 8;
    const flags = entry.flags ?? 0;
    const versionMadeBy = entry.versionMadeBy ?? 0x0314;
    const externalAttrs = entry.externalAttrs ?? 0;
    const compressed =
      method === 8
        ? zlib.deflateRawSync(entry.data)
        : Buffer.from(entry.data);
    const crc = entry.declaredCrc32 ?? testCrc32(entry.data);
    const uncompressedSize = entry.declaredUncompressedSize ?? entry.data.length;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(flags, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc >>> 0, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressedSize, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    const cdHeader = Buffer.alloc(46);
    cdHeader.writeUInt32LE(0x02014b50, 0);
    cdHeader.writeUInt16LE(versionMadeBy, 4);
    cdHeader.writeUInt16LE(20, 6);
    cdHeader.writeUInt16LE(flags, 8);
    cdHeader.writeUInt16LE(method, 10);
    cdHeader.writeUInt16LE(0, 12);
    cdHeader.writeUInt16LE(0, 14);
    cdHeader.writeUInt32LE(crc >>> 0, 16);
    cdHeader.writeUInt32LE(compressed.length, 20);
    cdHeader.writeUInt32LE(uncompressedSize, 24);
    cdHeader.writeUInt16LE(nameBuf.length, 28);
    cdHeader.writeUInt16LE(0, 30);
    cdHeader.writeUInt16LE(0, 32);
    cdHeader.writeUInt16LE(0, 34);
    cdHeader.writeUInt16LE(0, 36);
    cdHeader.writeUInt32LE(externalAttrs >>> 0, 38);
    cdHeader.writeUInt32LE(localOffset, 42);

    localParts.push(localHeader, nameBuf, compressed);
    cdParts.push(cdHeader, nameBuf);
    localOffset += localHeader.length + nameBuf.length + compressed.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(localOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

describe('@claudedeck/proxy-core — installMihomoBinary', () => {
  const tempDirs: string[] = [];
  const serversToClose: http.Server[] = [];

  async function makeTempDir(prefix: string): Promise<string> {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    for (const srv of serversToClose.splice(0, serversToClose.length)) {
      await closeServer(srv);
    }
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  describe('URL allowlist & transport security invariants', () => {
    it('blocks non-GitHub hosts and cleartext http:// URLs by default', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-sec-');

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'http://github.com/MetaCubeX/mihomo/releases/latest/download/mihomo.gz',
        }),
      ).rejects.toThrow(/Only HTTPS GitHub release URLs/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'http://127.0.0.1:18080/mihomo.gz',
        }),
      ).rejects.toThrow(/Only HTTPS GitHub release URLs/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://evil.example.com/mihomo-darwin-arm64.gz',
        }),
      ).rejects.toThrow(/Blocked Mihomo download host/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com.evil.example/mihomo.gz',
        }),
      ).rejects.toThrow(/Blocked Mihomo download host/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://169.254.169.254/latest/meta-data/iam',
        }),
      ).rejects.toThrow(/Blocked Mihomo download host/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://user:pass@github.com/MetaCubeX/mihomo/releases/latest/download/a.gz',
        }),
      ).rejects.toThrow(/embedded credentials/i);

      // CDN hosts are forbidden as initial URLs (allowed ONLY on redirect hops)
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://objects.githubusercontent.com/github-production-release-asset/foo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/Blocked Mihomo download host/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://release-assets.githubusercontent.com/github-production-release-asset/foo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/Blocked Mihomo download host/i);

      // Non-443 port, non-MetaCubeX/mihomo/releases path, and dot path segments are blocked
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com:8443/MetaCubeX/mihomo/releases/latest/download/mihomo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/non-standard Mihomo download port/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com/evil/mihomo/releases/latest/download/mihomo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/Blocked Mihomo download path/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com/MetaCubeX/mihomo/releases/v1/../releases/download/mihomo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/dot path segments/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com/MetaCubeX/mihomo/releases/download/%2e%2e/mihomo.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/dot path segments/i);

      // 1. Default URL (no downloadUrl) without expectedSha256 MUST fail closed
      await expect(
        installMihomoBinary({
          workDir,
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).rejects.toThrow(/expectedSha256/i);

      await expect(
        installMihomoBinary({
          workDir,
          platform: 'linux',
          arch: 'x64',
        }),
      ).rejects.toThrow(/expectedSha256/i);

      // Custom downloadUrl requires non-empty 64-hex expectedSha256 when !allowInsecureTestUrl
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.0/mihomo-darwin-arm64.gz',
        }),
      ).rejects.toThrow(/expectedSha256/i);

      // Redirect-hop helper allows CDN hosts ONLY on redirect hops and blocks github.com repo escape
      expect(() =>
        assertAllowedMihomoDownloadUrl(
          new URL('https://objects.githubusercontent.com/asset-123'),
          false,
          true,
        ),
      ).not.toThrow();
      expect(() =>
        assertAllowedMihomoDownloadUrl(
          new URL('https://release-assets.githubusercontent.com/asset-456'),
          false,
          true,
        ),
      ).not.toThrow();
      expect(() =>
        assertAllowedMihomoDownloadUrl(
          new URL('https://github.com/MetaCubeX/mihomo/releases/download/v1.19.0/mihomo.gz'),
          false,
          true,
        ),
      ).not.toThrow();
      expect(() =>
        assertAllowedMihomoDownloadUrl(
          new URL('https://github.com/other-org/other-repo/releases/download/v1/x.gz'),
          false,
          true,
        ),
      ).toThrow(/Blocked Mihomo redirect path/i);

      expect(fs.existsSync(path.join(workDir, 'bin'))).toBe(false);
    });

    it('rejects .zip URLs BEFORE downloading and enforces a single wall-clock deadline across redirect hops', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-zip-deadline-');
      let requestCount = 0;
      let slowRequestCount = 0;

      const server = http.createServer((req, res) => {
        requestCount += 1;
        if (req.url === '/to-zip') {
          res.writeHead(302, { Location: '/assets/mihomo-windows-amd64.zip' });
          res.end();
          return;
        }
        if (req.url?.startsWith('/slow/')) {
          slowRequestCount += 1;
          const hop = Number.parseInt(req.url.slice('/slow/'.length), 10);
          setTimeout(() => {
            if (!res.destroyed) {
              res.writeHead(302, { Location: `/slow/${hop + 1}` });
              res.end();
            }
          }, 140);
          return;
        }
        res.writeHead(200);
        res.end('ok');
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      // 1. Initial .zip URL rejected on POSIX (darwin/linux) BEFORE any HTTP request is issued
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo-windows-amd64.zip`,
          platform: 'darwin',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);
      expect(requestCount).toBe(0);

      // 2. Default win32 asset without expectedSha256 MUST fail closed BEFORE any network call,
      //    while .zip URL on linux is still rejected BEFORE any network call
      await expect(
        installMihomoBinary({
          workDir,
          platform: 'win32',
          arch: 'x64',
        }),
      ).rejects.toThrow(/expectedSha256/i);
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo-windows-amd64.zip`,
          platform: 'linux',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);
      expect(requestCount).toBe(0);

      // 3. Redirect target ending in .zip rejected on POSIX BEFORE fetching the .zip URL
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/to-zip`,
          platform: 'darwin',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);
      expect(requestCount).toBe(1);

      // 4. Single wall-clock deadline across redirect hops (multiple 140ms hops exceed 450ms total budget)
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/slow/0`,
          timeoutMs: 450,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/timed out/i);
      expect(slowRequestCount).toBeGreaterThanOrEqual(2);
    });

    it('validates native executable magic bytes for Linux ELF, macOS Mach-O, and Windows PE (unit + installMihomoBinary E2E)', async () => {
      const elfBuf = Buffer.concat([
        Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
        Buffer.alloc(56, 0x00),
      ]);
      const machO64Buf = Buffer.concat([
        Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]),
        Buffer.alloc(56, 0x00),
      ]);
      const peBuf = Buffer.concat([
        Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),
        Buffer.alloc(56, 0x00),
      ]);
      const shellScriptBuf = Buffer.from('#!/bin/sh\necho pwned\n', 'utf8');
      const htmlErrorBuf = Buffer.from('<!DOCTYPE html><html><body>404</body></html>', 'utf8');

      // Linux ELF
      expect(isValidNativeExecutableMagic(elfBuf, 'linux')).toBe(true);
      expect(isValidNativeExecutableMagic(machO64Buf, 'linux')).toBe(false);
      expect(isValidNativeExecutableMagic(peBuf, 'linux')).toBe(false);
      expect(isValidNativeExecutableMagic(shellScriptBuf, 'linux')).toBe(false);
      expect(isValidNativeExecutableMagic(htmlErrorBuf, 'linux')).toBe(false);
      expect(isValidNativeExecutableMagic(Buffer.from([0x7f, 0x45]), 'linux')).toBe(false);

      // macOS Mach-O (all 6 variants: 64-bit, 32-bit, FAT, both endiannesses)
      for (const magic of [
        0xfeedfacf,
        0xcffaedfe,
        0xcafebabe,
        0xfeedface,
        0xcefaedfe,
        0xbebafeca,
      ]) {
        const buf = Buffer.alloc(8);
        buf.writeUInt32BE(magic, 0);
        expect(isValidNativeExecutableMagic(buf, 'darwin')).toBe(true);
      }
      expect(isValidNativeExecutableMagic(elfBuf, 'darwin')).toBe(false);
      expect(isValidNativeExecutableMagic(peBuf, 'darwin')).toBe(false);
      expect(isValidNativeExecutableMagic(shellScriptBuf, 'darwin')).toBe(false);
      expect(isValidNativeExecutableMagic(htmlErrorBuf, 'darwin')).toBe(false);

      // Windows MZ
      expect(isValidNativeExecutableMagic(peBuf, 'win32')).toBe(true);
      expect(isValidNativeExecutableMagic(elfBuf, 'win32')).toBe(false);
      expect(isValidNativeExecutableMagic(machO64Buf, 'win32')).toBe(false);
      expect(isValidNativeExecutableMagic(shellScriptBuf, 'win32')).toBe(false);
      expect(isValidNativeExecutableMagic(Buffer.from([0x4d]), 'win32')).toBe(false);

      // E2E installMihomoBinary rejects non-native payload even with valid matching SHA-256
      const workDir = await makeTempDir('claudedeck-mihomo-magic-e2e-');
      const badGz = zlib.gzipSync(shellScriptBuf);
      const server = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/gzip' });
        res.end(badGz);
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo-darwin-arm64.gz`,
          expectedSha256: sha256Hex(badGz),
          platform: 'darwin',
          arch: 'arm64',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/magic-byte verification/i);
      expect(fs.existsSync(path.join(workDir, 'bin', 'mihomo'))).toBe(false);
    });

    it('re-validates the host allowlist on every redirect hop and enforces the 5-redirect cap', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-redir-');

      const server = http.createServer((req, res) => {
        if (req.url === '/evil-redirect') {
          res.writeHead(302, { Location: 'https://evil.example.com/payload.gz' });
          res.end();
          return;
        }
        if (req.url?.startsWith('/loop/')) {
          const hop = Number.parseInt(req.url.slice('/loop/'.length), 10);
          res.writeHead(302, { Location: `/loop/${hop + 1}` });
          res.end();
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/evil-redirect`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/Blocked Mihomo download host "evil.example.com"/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/loop/0`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/maximum redirect limit \(5\)/i);
    });
  });

  describe('download, SHA-256 verification, decompression, and atomic install', () => {
    it('downloads a gzipped mock binary via local fixture server, verifies SHA-256, and installs executable 0o755 binary', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-ok-');
      // Realistic Mach-O 64-bit little-endian header + mock payload
      const rawBinary = Buffer.concat([
        Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]),
        Buffer.from('mihomo-mock-v1.19-darwin-arm64', 'utf8'),
      ]);
      const gzippedPayload = zlib.gzipSync(rawBinary);
      const expectedSha = sha256Hex(gzippedPayload);

      let requestCount = 0;
      const server = http.createServer((req, res) => {
        requestCount += 1;
        if (req.url === '/releases/latest/mihomo-darwin-arm64.gz') {
          res.writeHead(302, { Location: '/cdn/mihomo-darwin-arm64.gz' });
          res.end();
          return;
        }
        if (req.url === '/cdn/mihomo-darwin-arm64.gz') {
          res.writeHead(200, {
            'Content-Type': 'application/gzip',
            'Content-Length': String(gzippedPayload.length),
          });
          res.end(gzippedPayload);
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      const result = await installMihomoBinary({
        workDir,
        downloadUrl: `http://127.0.0.1:${port}/releases/latest/mihomo-darwin-arm64.gz`,
        expectedSha256: expectedSha.toUpperCase(), // verify case-insensitive hex normalization
        platform: 'darwin',
        arch: 'arm64',
        allowInsecureTestUrl: true,
      });

      expect(requestCount).toBe(2);
      expect(result.installed).toBe(true);
      expect(result.binaryPath).toBe(path.join(workDir, 'bin', 'mihomo'));
      expect(result.sha256).toBe(expectedSha);
      expect(result.bytesWritten).toBe(rawBinary.length);
      expect(() => new Date(result.installedAt).toISOString()).not.toThrow();

      // Verify exact extracted bytes, binDir 0o700, and binary 0o755 permissions
      const installedBytes = await fsp.readFile(result.binaryPath);
      expect(installedBytes.equals(rawBinary)).toBe(true);

      const binDirStat = await fsp.stat(path.join(workDir, 'bin'));
      expect(binDirStat.mode & 0o777).toBe(0o700);

      const stat = await fsp.stat(result.binaryPath);
      expect(stat.mode & 0o777).toBe(0o755);

      // Verify no stray .mihomo.tmp-* files remain
      const binEntries = await fsp.readdir(path.join(workDir, 'bin'));
      expect(binEntries).toEqual(['mihomo']);

      // Confirm getMihomoInstallInfo now detects the installed executable
      const info = getMihomoInstallInfo({ workDir, platform: 'darwin', arch: 'arm64' });
      expect(info.installed).toBe(true);
      expect(info.binaryPath).toBe(result.binaryPath);
    });

    it('supports raw non-gzipped binaries and win32 mihomo.exe target path', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-raw-');
      const rawBinary = Buffer.from('MZ-mock-mihomo-executable-payload', 'utf8');
      const expectedSha = sha256Hex(rawBinary);

      const server = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(rawBinary);
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      const result = await installMihomoBinary({
        workDir,
        downloadUrl: `http://127.0.0.1:${port}/mihomo.exe`,
        expectedSha256: expectedSha,
        platform: 'win32',
        arch: 'x64',
        allowInsecureTestUrl: true,
      });

      expect(result.installed).toBe(true);
      expect(result.binaryPath).toBe(path.join(workDir, 'bin', 'mihomo.exe'));
      expect(result.bytesWritten).toBe(rawBinary.length);
      expect((await fsp.readFile(result.binaryPath)).equals(rawBinary)).toBe(true);
    });

    it('rejects mismatched SHA-256 without creating or modifying target binary or leaving temp files', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-badsha-');
      const payload = zlib.gzipSync(Buffer.from('#!/bin/sh\necho tampered\n', 'utf8'));
      const wrongSha = 'a'.repeat(64);

      const server = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/gzip' });
        res.end(payload);
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      // 1. Fresh directory: no bin/ or partial files created
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo.gz`,
          expectedSha256: wrongSha,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/SHA-256 verification failed/i);

      expect(fs.existsSync(path.join(workDir, 'bin', 'mihomo'))).toBe(false);
      expect(fs.existsSync(path.join(workDir, 'bin'))).toBe(false);

      // 2. Existing binary must remain completely untouched on mismatch
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const existingPath = path.join(binDir, 'mihomo');
      await fsp.writeFile(existingPath, 'original-trusted-binary', { mode: 0o755 });

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo.gz`,
          expectedSha256: wrongSha,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/SHA-256 verification failed/i);

      expect(await fsp.readFile(existingPath, 'utf8')).toBe('original-trusted-binary');
      expect(await fsp.readdir(binDir)).toEqual(['mihomo']);
    });

    it('rejects downloads exceeding the 80 MiB cap (both declared Content-Length and chunked stream)', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-oversize-');

      const server = http.createServer((req, res) => {
        if (req.url === '/huge-header') {
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(MAX_MIHOMO_DOWNLOAD_BYTES + 1024),
          });
          res.write(Buffer.alloc(1024));
          res.end();
          return;
        }

        if (req.url === '/huge-chunked') {
          // Stream > 80 MiB without Content-Length using a single reusable 1 MiB chunk
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          const oneMiB = Buffer.alloc(1024 * 1024, 0x41);
          let sent = 0;
          const targetBytes = MAX_MIHOMO_DOWNLOAD_BYTES + 2 * 1024 * 1024;
          const pump = () => {
            while (sent < targetBytes && !res.destroyed) {
              sent += oneMiB.length;
              const ok = res.write(oneMiB);
              if (!ok) {
                res.once('drain', pump);
                return;
              }
            }
            if (!res.destroyed) {
              res.end();
            }
          };
          req.on('close', () => {
            res.destroy();
          });
          pump();
          return;
        }

        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/huge-header`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/exceeds maximum allowed size/i);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/huge-chunked`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/exceeded maximum allowed size/i);

      expect(fs.existsSync(path.join(workDir, 'bin', 'mihomo'))).toBe(false);
    });

    it('blocks gzip decompression bombs exceeding the 128 MiB maxOutputLength limit', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-bomb-');
      // 130 MiB of zeroes compresses to ~130 KiB as gzip — fast to build and transmit!
      const uncompressedSize = MAX_MIHOMO_DECOMPRESSED_BYTES + 2 * 1024 * 1024;
      const bombGz = zlib.gzipSync(Buffer.alloc(uncompressedSize, 0));
      expect(bombGz.length).toBeLessThan(512 * 1024);

      const server = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/gzip' });
        res.end(bombGz);
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/bomb.gz`,
          expectedSha256: sha256Hex(bombGz),
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/Failed to decompress Mihomo \.gz archive/i);

      expect(fs.existsSync(path.join(workDir, 'bin', 'mihomo'))).toBe(false);
    });

    it('extracts Windows .zip archives safely (Deflate + Stored + LICENSE), resolves versioned GitHub release URLs, and blocks zip-slip/symlinks/bombs', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-winzip-');
      const peExePayload = Buffer.concat([
        Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),
        Buffer.from('mihomo-windows-amd64-compatible-v1.19.21-pe-payload', 'utf8'),
      ]);
      const validWinZip = buildSyntheticZip([
        { name: 'mihomo-windows-amd64-compatible.exe', data: peExePayload, method: 8 },
        { name: 'LICENSE', data: Buffer.from('GPL-3.0', 'utf8'), method: 0 },
      ]);
      const storedWinZip = buildSyntheticZip([
        { name: 'mihomo-windows-arm64.exe', data: peExePayload, method: 0 },
      ]);

      // Verify getMihomoInstallInfo keeps clean unversioned recommendedAssetName contract
      expect(
        getMihomoInstallInfo({ workDir, platform: 'darwin', arch: 'arm64' }).recommendedAssetName,
      ).toBe('mihomo-darwin-arm64.gz');
      expect(
        getMihomoInstallInfo({ workDir, platform: 'win32', arch: 'x64' }).recommendedAssetName,
      ).toBe('mihomo-windows-amd64-compatible.zip');
      expect(
        buildVersionedMihomoAssetName('mihomo-darwin-arm64.gz', 'v1.19.21'),
      ).toBe('mihomo-darwin-arm64-v1.19.21.gz');
      expect(
        buildVersionedMihomoAssetName('mihomo-windows-amd64-compatible.zip', 'v1.19.21'),
      ).toBe('mihomo-windows-amd64-compatible-v1.19.21.zip');

      const requestedPaths: string[] = [];
      const server = http.createServer((req, res) => {
        requestedPaths.push(`${req.method}:${req.url}`);
        if (req.url === '/MetaCubeX/mihomo/releases/latest') {
          res.writeHead(302, {
            Location: 'https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.21',
          });
          res.end();
          return;
        }
        if (req.url === '/MetaCubeX/mihomo/releases/unredirected-latest') {
          res.writeHead(503);
          res.end();
          return;
        }
        if (
          req.url ===
          '/MetaCubeX/mihomo/releases/download/v1.19.21/mihomo-windows-amd64-compatible-v1.19.21.zip'
        ) {
          res.writeHead(200, { 'Content-Type': 'application/zip' });
          res.end(validWinZip);
          return;
        }
        if (
          req.url ===
          `/MetaCubeX/mihomo/releases/download/${FALLBACK_MIHOMO_VERSION}/mihomo-windows-arm64-${FALLBACK_MIHOMO_VERSION}.zip`
        ) {
          res.writeHead(200, { 'Content-Type': 'application/zip' });
          res.end(storedWinZip);
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      // 1. Default downloadUrl omitted on win32 -> resolves v1.19.21 tag via HEAD redirect and extracts .zip -> mihomo.exe
      const resWinX64 = await installMihomoBinary({
        workDir,
        releasesLatestUrl: `http://127.0.0.1:${port}/MetaCubeX/mihomo/releases/latest`,
        expectedSha256: sha256Hex(validWinZip),
        platform: 'win32',
        arch: 'x64',
        allowInsecureTestUrl: true,
      });
      expect(resWinX64.installed).toBe(true);
      expect(resWinX64.binaryPath).toBe(path.join(workDir, 'bin', 'mihomo.exe'));
      expect((await fsp.readFile(resWinX64.binaryPath)).equals(peExePayload)).toBe(true);
      expect(requestedPaths).toContain('HEAD:/MetaCubeX/mihomo/releases/latest');
      expect(requestedPaths).toContain(
        'GET:/MetaCubeX/mihomo/releases/download/v1.19.21/mihomo-windows-amd64-compatible-v1.19.21.zip',
      );
      expect(getMihomoInstallInfo({ workDir, platform: 'win32', arch: 'x64' }).installed).toBe(true);

      // 2. Fallback to FALLBACK_MIHOMO_VERSION when latest redirect endpoint is unreachable/503 + Stored (method=0) .zip
      const fallbackTag = await resolveLatestMihomoReleaseTag({
        releasesUrl: `http://127.0.0.1:${port}/MetaCubeX/mihomo/releases/unredirected-latest`,
        allowInsecureTestUrl: true,
      });
      expect(fallbackTag).toBe(FALLBACK_MIHOMO_VERSION);

      const workDirArm = await makeTempDir('claudedeck-mihomo-winarm-');
      const resWinArm = await installMihomoBinary({
        workDir: workDirArm,
        releasesLatestUrl: `http://127.0.0.1:${port}/MetaCubeX/mihomo/releases/unredirected-latest`,
        expectedSha256: sha256Hex(storedWinZip),
        platform: 'win32',
        arch: 'arm64',
        allowInsecureTestUrl: true,
      });
      expect(resWinArm.installed).toBe(true);
      expect((await fsp.readFile(resWinArm.binaryPath)).equals(peExePayload)).toBe(true);

      // 3. Reject zip-slip traversal, backslashes, drive colons, symlinks, encrypted entries, >4 entries, multiple .exe, and zip bombs
      for (const badPath of [
        '../mihomo.exe',
        'sub/../../mihomo.exe',
        '/mihomo.exe',
        'bin\\mihomo.exe',
        'C:mihomo.exe',
      ]) {
        const badZip = buildSyntheticZip([{ name: badPath, data: peExePayload }]);
        expect(() => extractExecutableFromZipBuffer(badZip)).toThrow(/path|traversal/i);
      }

      // Symlink entry (POSIX S_IFLNK = 0o120000)
      const symlinkZip = buildSyntheticZip([
        {
          name: 'mihomo.exe',
          data: peExePayload,
          versionMadeBy: 0x0314,
          externalAttrs: (0o120777 << 16) >>> 0,
        },
      ]);
      expect(() => extractExecutableFromZipBuffer(symlinkZip)).toThrow(/symbolic link/i);

      // Encrypted entry (bit 0)
      const encryptedZip = buildSyntheticZip([
        { name: 'mihomo.exe', data: peExePayload, flags: 0x0001 },
      ]);
      expect(() => extractExecutableFromZipBuffer(encryptedZip)).toThrow(/encrypted/i);

      // Unsupported compression method
      const bzipZip = buildSyntheticZip([
        { name: 'mihomo.exe', data: peExePayload, method: 12 },
      ]);
      expect(() => extractExecutableFromZipBuffer(bzipZip)).toThrow(/compression method/i);

      // More than 4 entries
      const tooManyEntriesZip = buildSyntheticZip([
        { name: 'mihomo.exe', data: peExePayload },
        { name: 'LICENSE', data: Buffer.from('a') },
        { name: 'README.md', data: Buffer.from('b') },
        { name: 'NOTICE', data: Buffer.from('c') },
        { name: 'COPYING', data: Buffer.from('d') },
      ]);
      expect(() => extractExecutableFromZipBuffer(tooManyEntriesZip)).toThrow(/entries/i);

      // Multiple .exe entries & unexpected .bat script
      const multiExeZip = buildSyntheticZip([
        { name: 'mihomo.exe', data: peExePayload },
        { name: 'helper.exe', data: peExePayload },
      ]);
      expect(() => extractExecutableFromZipBuffer(multiExeZip)).toThrow(/1 \.exe entry/i);

      const unexpectedScriptZip = buildSyntheticZip([
        { name: 'mihomo.exe', data: peExePayload },
        { name: 'autorun.bat', data: Buffer.from('@echo off') },
      ]);
      expect(() => extractExecutableFromZipBuffer(unexpectedScriptZip)).toThrow(/unexpected/i);

      // Zip bomb: 130 MiB of zeroes inflated via deflateRaw exceeds 128 MiB cap (even if CD lies about uncompressedSize!)
      const rawBombPayload = Buffer.alloc(MAX_MIHOMO_DECOMPRESSED_BYTES + 2 * 1024 * 1024, 0);
      const spoofedBombZip = buildSyntheticZip([
        {
          name: 'mihomo.exe',
          data: rawBombPayload,
          method: 8,
          declaredUncompressedSize: 64,
        },
      ]);
      expect(() => extractExecutableFromZipBuffer(spoofedBombZip)).toThrow(
        /Failed to decompress Mihomo \.zip|exceeds/i,
      );
    });
  });
});
