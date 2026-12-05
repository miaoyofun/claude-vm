import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MAX_MIHOMO_DECOMPRESSED_BYTES,
  MAX_MIHOMO_DOWNLOAD_BYTES,
  assertAllowedMihomoDownloadUrl,
  getMihomoInstallInfo,
  installMihomoBinary,
  isValidNativeExecutableMagic,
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
          }, 55);
          return;
        }
        res.writeHead(200);
        res.end('ok');
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      // 1. Initial .zip URL rejected BEFORE any HTTP request is issued
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/mihomo-windows-amd64.zip`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);
      expect(requestCount).toBe(0);

      // 2. Default win32 asset (.zip) rejected BEFORE any network call
      await expect(
        installMihomoBinary({
          workDir,
          platform: 'win32',
          arch: 'x64',
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);

      // 3. Redirect target ending in .zip rejected BEFORE fetching the .zip URL
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/to-zip`,
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);
      expect(requestCount).toBe(1);

      // 4. Single wall-clock deadline across redirect hops (multiple 55ms hops exceed 180ms total budget)
      await expect(
        installMihomoBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/slow/0`,
          timeoutMs: 180,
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
  });
});
