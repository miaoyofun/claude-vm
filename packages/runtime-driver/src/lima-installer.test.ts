import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  LIMA_RELEASES_URL,
  MAX_LIMA_DECOMPRESSED_BYTES,
  MAX_LIMA_DOWNLOAD_BYTES,
  PINNED_LIMA_VERSION,
  assertAllowedLimaDownloadUrl,
  extractLimaTarGzToDir,
  getLimaInstallInfo,
  installLimaBinary,
  isValidLimaExecutableMagic,
  resolvePinnedLimaReleaseSpec,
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

function makeMachO64MockBinary(tag = 'limactl-v2.3.0-darwin-arm64'): Buffer {
  return Buffer.concat([
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]),
    Buffer.from(tag, 'utf8'),
  ]);
}

function makeElfMockBinary(tag = 'limactl-v2.3.0-linux-x86_64'): Buffer {
  return Buffer.concat([
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
    Buffer.from(tag, 'utf8'),
  ]);
}

interface SyntheticTarEntry {
  name: string;
  prefix?: string;
  typeflag?: string; // '0', '\0', '1', '2', '3', '4', '5', '6', 'x', 'g', 'L', 'K'
  mode?: number;
  linkname?: string;
  data?: Buffer;
  ustarMagic?: boolean;
}

function writeOctalField(target: Buffer, offset: number, length: number, value: number): void {
  const oct = value.toString(8).padStart(length - 1, '0');
  target.write(oct, offset, length - 1, 'ascii');
  target[offset + length - 1] = 0;
}

function createTarHeaderBlock(opts: {
  name: string;
  prefix?: string;
  mode: number;
  size: number;
  typeflag: string;
  linkname?: string;
  ustarMagic?: boolean;
}): Buffer {
  const header = Buffer.alloc(512, 0);
  const nameBytes = Buffer.from(opts.name, 'utf8');
  nameBytes.copy(header, 0, 0, Math.min(100, nameBytes.length));

  writeOctalField(header, 100, 8, opts.mode);
  writeOctalField(header, 108, 8, 0);
  writeOctalField(header, 116, 8, 0);
  writeOctalField(header, 124, 12, opts.size);
  writeOctalField(header, 136, 12, Math.floor(Date.now() / 1000));

  // Fill checksum field with spaces prior to computing sum
  header.fill(0x20, 148, 156);
  header[156] = opts.typeflag === '\0' ? 0 : opts.typeflag.charCodeAt(0);

  if (opts.linkname) {
    const linkBytes = Buffer.from(opts.linkname, 'utf8');
    linkBytes.copy(header, 157, 0, Math.min(100, linkBytes.length));
  }

  if (opts.ustarMagic !== false) {
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
  }

  if (opts.prefix) {
    const prefixBytes = Buffer.from(opts.prefix, 'utf8');
    prefixBytes.copy(header, 345, 0, Math.min(155, prefixBytes.length));
  }

  let sum = 0;
  for (let i = 0; i < 512; i++) {
    sum += header[i]!;
  }
  const chkOct = sum.toString(8).padStart(6, '0');
  header.write(chkOct, 148, 6, 'ascii');
  header[154] = 0;
  header[155] = 0x20;

  return header;
}

function encodePaxRecord(key: string, value: string): Buffer {
  const body = `${key}=${value}\n`;
  const bodyByteLen = Buffer.byteLength(body, 'utf8');
  let totalLen = String(bodyByteLen + 3).length + 1 + bodyByteLen;
  while (String(totalLen).length + 1 + bodyByteLen !== totalLen) {
    totalLen = String(totalLen).length + 1 + bodyByteLen;
  }
  return Buffer.from(`${totalLen} ${body}`, 'utf8');
}

function buildSyntheticTar(entries: readonly SyntheticTarEntry[]): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    const data = entry.data ?? Buffer.alloc(0);
    const typeflag = entry.typeflag ?? '0';
    const mode = entry.mode ?? (typeflag === '5' ? 0o755 : 0o644);
    const header = createTarHeaderBlock({
      name: entry.name,
      prefix: entry.prefix,
      mode,
      size: data.length,
      typeflag,
      linkname: entry.linkname,
      ustarMagic: entry.ustarMagic,
    });
    blocks.push(header);
    if (data.length > 0) {
      blocks.push(data);
      const remainder = data.length % 512;
      if (remainder !== 0) {
        blocks.push(Buffer.alloc(512 - remainder, 0));
      }
    }
  }
  // Two 512-byte zero EOF blocks
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

function buildSyntheticTarGz(entries: readonly SyntheticTarEntry[]): Buffer {
  return zlib.gzipSync(buildSyntheticTar(entries));
}

describe('@claudedeck/runtime-driver — lima-installer', () => {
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

  describe('resolvePinnedLimaReleaseSpec & getLimaInstallInfo', () => {
    it('resolves exact pinned v2.3.0 specs and SHA-256 digests for darwin/linux and null for unsupported platforms', () => {
      expect(resolvePinnedLimaReleaseSpec('darwin', 'arm64')).toEqual({
        version: PINNED_LIMA_VERSION,
        platform: 'darwin',
        arch: 'arm64',
        assetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
        sha256: 'b7af444bd8f91d3c307477e562f2cf3bd7595d62b9429185e4fa841563578cfc',
      });

      expect(resolvePinnedLimaReleaseSpec('darwin', 'x64')).toEqual({
        version: 'v2.3.0',
        platform: 'darwin',
        arch: 'x64',
        assetName: 'lima-2.3.0-Darwin-x86_64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-x86_64.tar.gz',
        sha256: 'd58bc7d6b8158d638720d8c8fdb17eb58527dfead6a29a5b60f48a35ee4a65a6',
      });

      expect(resolvePinnedLimaReleaseSpec('darwin', 'amd64')?.assetName).toBe(
        'lima-2.3.0-Darwin-x86_64.tar.gz',
      );

      expect(resolvePinnedLimaReleaseSpec('linux', 'arm64')).toEqual({
        version: 'v2.3.0',
        platform: 'linux',
        arch: 'arm64',
        assetName: 'lima-2.3.0-Linux-aarch64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-aarch64.tar.gz',
        sha256: '7e295d243d9b9439fa05628500daff4371a6861cc7e995ac4af4a0781f736cc6',
      });

      expect(resolvePinnedLimaReleaseSpec('linux', 'x64')).toEqual({
        version: 'v2.3.0',
        platform: 'linux',
        arch: 'x64',
        assetName: 'lima-2.3.0-Linux-x86_64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-x86_64.tar.gz',
        sha256: 'cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9',
      });

      expect(resolvePinnedLimaReleaseSpec('linux', 'amd64')?.assetName).toBe(
        'lima-2.3.0-Linux-x86_64.tar.gz',
      );

      expect(resolvePinnedLimaReleaseSpec('win32', 'x64')).toBeNull();
      expect(resolvePinnedLimaReleaseSpec('win32', 'arm64')).toBeNull();
      expect(resolvePinnedLimaReleaseSpec('freebsd', 'x64')).toBeNull();
      expect(resolvePinnedLimaReleaseSpec('darwin', 'ia32')).toBeNull();
    });

    it('returns schema-validated LimaInstallInfo across platforms and detects managed bin/limactl', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-info-');
      const workDir = path.join(baseTemp, 'lima');

      expect(
        getLimaInstallInfo({
          workDir,
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        managedInstallSupported: true,
        platform: 'darwin',
        arch: 'arm64',
        pinnedVersion: 'v2.3.0',
        recommendedAssetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
        recommendedReleaseUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
        targetInstallDir: workDir,
        brewCommand: 'brew install lima',
        baseVmName: 'claudedeck-base',
        baseVmStatus: 'unavailable',
      });

      expect(
        getLimaInstallInfo({
          workDir,
          binaryPath: '/home/linuxbrew/.linuxbrew/bin/limactl',
          platform: 'linux',
          arch: 'x64',
          baseVmName: 'custom-base',
          baseVmStatus: 'running',
        }),
      ).toEqual({
        installed: true,
        binaryPath: '/home/linuxbrew/.linuxbrew/bin/limactl',
        managedInstallSupported: true,
        platform: 'linux',
        arch: 'x64',
        pinnedVersion: 'v2.3.0',
        recommendedAssetName: 'lima-2.3.0-Linux-x86_64.tar.gz',
        recommendedReleaseUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-x86_64.tar.gz',
        targetInstallDir: workDir,
        brewCommand: 'brew install lima',
        baseVmName: 'custom-base',
        baseVmStatus: 'running',
      });

      expect(
        getLimaInstallInfo({
          workDir,
          platform: 'win32',
          arch: 'x64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        managedInstallSupported: false,
        platform: 'win32',
        arch: 'x64',
        pinnedVersion: 'v2.3.0',
        recommendedAssetName: 'lima-2.3.0-Windows-AMD64.zip',
        recommendedReleaseUrl: LIMA_RELEASES_URL,
        targetInstallDir: workDir,
        brewCommand: null,
        baseVmName: 'claudedeck-base',
        baseVmStatus: 'unavailable',
      });

      expect(
        getLimaInstallInfo({
          workDir,
          platform: 'win32',
          arch: 'arm64',
        }).recommendedAssetName,
      ).toBe('lima-2.3.0-Windows-ARM64.zip');

      // Populate <workDir>/bin/limactl and confirm auto-detection
      await fsp.mkdir(path.join(workDir, 'bin'), { recursive: true });
      const managedBin = path.join(workDir, 'bin', 'limactl');
      await fsp.writeFile(managedBin, makeMachO64MockBinary(), { mode: 0o755 });

      const detected = getLimaInstallInfo({
        workDir,
        platform: 'darwin',
        arch: 'arm64',
        baseVmStatus: 'stopped',
      });
      expect(detected.installed).toBe(true);
      expect(detected.binaryPath).toBe(managedBin);
      expect(detected.baseVmStatus).toBe('stopped');
    });
  });

  describe('URL allowlist & network hardening', () => {
    it('enforces strict HTTPS GitHub allowlist, blocks credentials/ports/traversal, and restricts CDN hosts to redirects', () => {
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL(
            'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
          ),
        ),
      ).not.toThrow();

      // Cleartext HTTP blocked
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL(
            'http://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
          ),
        ),
      ).toThrow(/Only HTTPS GitHub release URLs/i);

      // Embedded credentials blocked
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL(
            'https://token:secret@github.com/lima-vm/lima/releases/download/v2.3.0/lima.tar.gz',
          ),
        ),
      ).toThrow(/embedded credentials/i);

      // Non-standard port blocked
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL(
            'https://github.com:8443/lima-vm/lima/releases/download/v2.3.0/lima.tar.gz',
          ),
        ),
      ).toThrow(/non-standard Lima download port/i);

      // Wrong repository path blocked
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://github.com/attacker/lima/releases/download/v2.3.0/lima.tar.gz'),
        ),
      ).toThrow(/Blocked Lima download path/i);

      // Dot segment / encoded traversal blocked
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://github.com/lima-vm/lima/releases/download/%2e%2e/lima.tar.gz'),
          false,
          false,
          'https://github.com/lima-vm/lima/releases/download/%2e%2e/lima.tar.gz',
        ),
      ).toThrow(/dot path segments/i);

      // CDN hosts forbidden on initial hop, permitted on redirect hop
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://objects.githubusercontent.com/github-production-release-asset/123'),
          false,
          false,
        ),
      ).toThrow(/Blocked Lima download host/i);

      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://objects.githubusercontent.com/github-production-release-asset/123'),
          false,
          true,
        ),
      ).not.toThrow();

      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://release-assets.githubusercontent.com/asset/456'),
          false,
          true,
        ),
      ).not.toThrow();

      // allowInsecureTestUrl ONLY permits loopback hosts for http://
      expect(() =>
        assertAllowedLimaDownloadUrl(new URL('http://127.0.0.1:19999/lima.tar.gz'), true, false),
      ).not.toThrow();
      expect(() =>
        assertAllowedLimaDownloadUrl(new URL('http://localhost:19999/lima.tar.gz'), true, false),
      ).not.toThrow();
      expect(() =>
        assertAllowedLimaDownloadUrl(new URL('http://[::1]:19999/lima.tar.gz'), true, false),
      ).not.toThrow();
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('http://evil.example.com:8080/lima.tar.gz'),
          true,
          false,
        ),
      ).toThrow(/Only HTTPS GitHub release URLs/i);
      expect(() =>
        assertAllowedLimaDownloadUrl(
          new URL('https://evil.example.com/lima.tar.gz'),
          true,
          true,
        ),
      ).toThrow(/Blocked Lima download host/i);
    });

    it('enforces redirect hop limit (5), blocks off-allowlist redirects, and aborts oversized streams (> 120 MiB)', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-net-');
      const workDir = path.join(baseTemp, 'lima');

      const server = http.createServer((req, res) => {
        if (req.url === '/evil-redirect') {
          res.writeHead(302, { Location: 'https://evil.example.com/lima.tar.gz' });
          res.end();
          return;
        }
        if (req.url?.startsWith('/loop/')) {
          const hop = Number.parseInt(req.url.slice('/loop/'.length), 10);
          res.writeHead(302, { Location: `/loop/${hop + 1}` });
          res.end();
          return;
        }
        if (req.url === '/huge-header') {
          res.writeHead(200, {
            'Content-Type': 'application/gzip',
            'Content-Length': String(MAX_LIMA_DOWNLOAD_BYTES + 4096),
          });
          res.end(Buffer.alloc(64));
          return;
        }
        if (req.url === '/huge-stream') {
          res.writeHead(200, { 'Content-Type': 'application/gzip' });
          const oneMiB = Buffer.alloc(1024 * 1024, 0x42);
          let sent = 0;
          const target = MAX_LIMA_DOWNLOAD_BYTES + 2 * 1024 * 1024;
          const pump = () => {
            while (sent < target && !res.destroyed) {
              sent += oneMiB.length;
              if (!res.write(oneMiB)) {
                res.once('drain', pump);
                return;
              }
            }
            if (!res.destroyed) res.end();
          };
          req.on('close', () => res.destroy());
          pump();
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      await expect(
        installLimaBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/evil-redirect`,
          expectedSha256: 'a'.repeat(64),
          platform: 'darwin',
          arch: 'arm64',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/Blocked Lima download host "evil.example.com"/i);

      await expect(
        installLimaBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/loop/0`,
          expectedSha256: 'a'.repeat(64),
          platform: 'darwin',
          arch: 'arm64',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/maximum redirect limit \(5\)/i);

      await expect(
        installLimaBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/huge-header`,
          expectedSha256: 'a'.repeat(64),
          platform: 'darwin',
          arch: 'arm64',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/exceeds maximum allowed size/i);

      await expect(
        installLimaBinary({
          workDir,
          downloadUrl: `http://127.0.0.1:${port}/huge-stream`,
          expectedSha256: 'a'.repeat(64),
          platform: 'darwin',
          arch: 'arm64',
          allowInsecureTestUrl: true,
        }),
      ).rejects.toThrow(/exceeded maximum allowed size/i);

      expect(fs.existsSync(workDir)).toBe(false);
    });
  });

  describe('Pure-Node .tar.gz extraction, PAX/GNU LongLink, Tar-Slip, and atomic swap', () => {
    it('extracts UStar prefix, PAX extended headers, GNU LongLink, executable permissions, and Lima relative symlinks (../../lima/templates)', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-tar-ok-');
      const workDir = path.join(baseTemp, 'lima');

      const limactlBytes = makeMachO64MockBinary();
      const guestAgentBytes = makeElfMockBinary('lima-guestagent-linux-aarch64');
      const defaultTemplateYaml = Buffer.from('vmType: vz\n', 'utf8');
      const longDocRelPath =
        'share/doc/lima/deeply/nested/documentation/subfolder/with/very/long/filename-exceeding-100-chars-guide.md';
      const gnuLongRelPath =
        'share/lima/examples/another-extremely-long-gnu-longlink-template-directory-structure-for-testing/debian-13.yaml';

      const paxPayload = Buffer.concat([encodePaxRecord('path', `./${longDocRelPath}`)]);
      const gnuPathPayload = Buffer.from(`./${gnuLongRelPath}\0`, 'utf8');

      const tarGz = buildSyntheticTarGz([
        { name: './', typeflag: '5' },
        { name: './bin/', typeflag: '5' },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: limactlBytes },
        { name: './bin/lima', typeflag: '2', linkname: 'limactl' },
        {
          prefix: './libexec/lima',
          name: 'lima-guestagent.Linux-aarch64',
          typeflag: '0',
          mode: 0o644, // under libexec/ -> upgraded to 0o755
          data: guestAgentBytes,
        },
        {
          name: './share/lima/templates/default.yaml',
          typeflag: '0',
          mode: 0o644,
          data: defaultTemplateYaml,
        },
        // Real Lima tarball relative symlink: ./share/doc/lima/templates -> ../../lima/templates
        {
          name: './share/doc/lima/templates',
          typeflag: '2',
          linkname: '../../lima/templates',
        },
        // PAX extended header ('x')
        {
          name: 'PaxHeader/guide.md',
          typeflag: 'x',
          data: paxPayload,
        },
        {
          name: 'truncated-guide.md',
          typeflag: '0',
          mode: 0o644,
          data: Buffer.from('# Guide\n', 'utf8'),
        },
        // GNU LongLink ('L')
        {
          name: '././@LongLink',
          typeflag: 'L',
          data: gnuPathPayload,
        },
        {
          name: 'truncated-gnu.yaml',
          typeflag: '0',
          mode: 0o644,
          data: Buffer.from('arch: aarch64\n', 'utf8'),
        },
      ]);

      const res = await extractLimaTarGzToDir(tarGz, workDir, { platform: 'darwin' });
      expect(res.binaryPath).toBe(path.join(workDir, 'bin', 'limactl'));
      expect((await fsp.readFile(res.binaryPath)).equals(limactlBytes)).toBe(true);

      const guestAgentPath = path.join(
        workDir,
        'libexec',
        'lima',
        'lima-guestagent.Linux-aarch64',
      );
      expect((await fsp.readFile(guestAgentPath)).equals(guestAgentBytes)).toBe(true);

      const yamlPath = path.join(workDir, 'share', 'lima', 'templates', 'default.yaml');
      expect(await fsp.readFile(yamlPath, 'utf8')).toBe('vmType: vz\n');

      if (process.platform !== 'win32') {
        const workDirStat = await fsp.stat(workDir);
        expect(workDirStat.mode & 0o777).toBe(0o700);
        expect((await fsp.stat(path.join(workDir, 'bin'))).mode & 0o022).toBe(0);

        const limactlStat = await fsp.stat(res.binaryPath);
        expect(limactlStat.mode & 0o777).toBe(0o755);
        expect((await fsp.stat(guestAgentPath)).mode & 0o777).toBe(0o755);
        expect((await fsp.stat(yamlPath)).mode & 0o777).toBe(0o644);
      }

      // Verify relative symlink ./share/doc/lima/templates -> ../../lima/templates works
      const templatesLink = path.join(workDir, 'share', 'doc', 'lima', 'templates');
      const templatesLinkStat = await fsp
        .lstat(templatesLink)
        .catch((err: NodeJS.ErrnoException) => {
          if (process.platform === 'win32' && err?.code === 'ENOENT') {
            return null;
          }
          throw err;
        });
      if (templatesLinkStat !== null) {
        expect(templatesLinkStat.isSymbolicLink()).toBe(true);
        expect((await fsp.readlink(templatesLink)).replace(/\\/g, '/')).toBe(
          '../../lima/templates',
        );
        expect(await fsp.readFile(path.join(templatesLink, 'default.yaml'), 'utf8')).toBe(
          'vmType: vz\n',
        );
      }

      // Verify PAX and GNU LongLink files
      expect(await fsp.readFile(path.join(workDir, longDocRelPath), 'utf8')).toBe('# Guide\n');
      expect(await fsp.readFile(path.join(workDir, gnuLongRelPath), 'utf8')).toBe(
        'arch: aarch64\n',
      );
    });

    it('blocks Tar-Slip path traversal, escaping symlinks, hardlinks/devices/FIFOs, entry floods, gzip bombs, and non-native binaries', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-tar-sec-');
      const workDir = path.join(baseTemp, 'lima');
      const validLimactl = makeMachO64MockBinary();

      // 1. Direct `..` path traversal
      const dotDotTarGz = buildSyntheticTarGz([
        { name: '../escaped.txt', typeflag: '0', data: Buffer.from('pwn', 'utf8') },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(dotDotTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/Security violation/i);
      expect(fs.existsSync(path.join(baseTemp, 'escaped.txt'))).toBe(false);

      // 2. Absolute path in tar
      const absTarGz = buildSyntheticTarGz([
        { name: '/tmp/evil-limactl', typeflag: '0', data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(absTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/absolute path/i);

      // 3. PAX override containing `..` traversal or NUL byte
      const paxTraversalTarGz = buildSyntheticTarGz([
        {
          name: 'PaxHeader/x',
          typeflag: 'x',
          data: encodePaxRecord('path', 'share/../../escape.sh'),
        },
        { name: './bin/safe', typeflag: '0', data: Buffer.from('bad', 'utf8') },
      ]);
      await expect(
        extractLimaTarGzToDir(paxTraversalTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/Security violation/i);

      const gnuNulTarGz = buildSyntheticTarGz([
        {
          name: '././@LongLink',
          typeflag: 'L',
          data: Buffer.from('./bin/limactl\0.evil\0', 'utf8'),
        },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(gnuNulTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/NUL byte/i);

      // 4. Relative symlink escaping root (`share/doc/escape -> ../../../etc/passwd` must NOT be masked by `/` clamping!)
      const escapingSymlinkTarGz = buildSyntheticTarGz([
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
        {
          name: './share/doc/escape',
          typeflag: '2',
          linkname: '../../../etc/passwd',
        },
      ]);
      await expect(
        extractLimaTarGzToDir(escapingSymlinkTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/escapes Lima installation root/i);

      // 5. Symlink pointing to extraction root itself (`share/doc/root -> ../..`)
      const rootSymlinkTarGz = buildSyntheticTarGz([
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
        { name: './share/doc/root', typeflag: '2', linkname: '../..' },
      ]);
      await expect(
        extractLimaTarGzToDir(rootSymlinkTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/points to extraction root/i);

      // 6. Two-step symlink directory write blocked
      const twoStepSymlinkTarGz = buildSyntheticTarGz([
        { name: './share/real', typeflag: '5' },
        { name: './alias', typeflag: '2', linkname: 'share/real' },
        { name: './alias/payload.txt', typeflag: '0', data: Buffer.from('nope', 'utf8') },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(twoStepSymlinkTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/symbolic link/i);

      // 6b. Chained relative symlink escape (`a/d -> ../z` + `a/b/e/c -> ../../d/../../outside`) MUST be rejected!
      const chainedSymlinkEscapeTarGz = buildSyntheticTarGz([
        { name: './z/', typeflag: '5' },
        { name: './a/d', typeflag: '2', linkname: '../z' },
        { name: './a/b/e/c', typeflag: '2', linkname: '../../d/../../outside' },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(chainedSymlinkEscapeTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/Security violation.*chained symlink.*escapes/i);
      expect(fs.existsSync(workDir)).toBe(false);

      // Chained symlink escape in reverse archive order (and without pre-existing `z` directory) MUST also be rejected!
      const reverseChainedSymlinkEscapeTarGz = buildSyntheticTarGz([
        { name: './a/b/e/c', typeflag: '2', linkname: '../../d/../../outside' },
        { name: './a/d', typeflag: '2', linkname: '../z' },
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
      ]);
      await expect(
        extractLimaTarGzToDir(reverseChainedSymlinkEscapeTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/Security violation.*chained symlink.*escapes/i);
      expect(fs.existsSync(workDir)).toBe(false);

      // 7. Forbidden hardlink ('1'), char device ('3'), block device ('4'), FIFO ('6')
      for (const badType of ['1', '3', '4', '6'] as const) {
        const specialTarGz = buildSyntheticTarGz([
          { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
          { name: './special', typeflag: badType, linkname: 'bin/limactl' },
        ]);
        await expect(
          extractLimaTarGzToDir(specialTarGz, workDir, { platform: 'darwin' }),
        ).rejects.toThrow(/forbidden/i);
      }

      // 8. Entry count ceiling
      const tooManyTarGz = buildSyntheticTarGz([
        { name: './bin/limactl', typeflag: '0', mode: 0o755, data: validLimactl },
        { name: './f1', typeflag: '0', data: Buffer.from('1') },
        { name: './f2', typeflag: '0', data: Buffer.from('2') },
      ]);
      await expect(
        extractLimaTarGzToDir(tooManyTarGz, workDir, {
          platform: 'darwin',
          maxTarEntries: 2,
        }),
      ).rejects.toThrow(/maximum allowed entry count/i);

      // 9. Streaming gzip bomb exceeding ceiling
      const bombGz = zlib.gzipSync(Buffer.alloc(2 * 1024 * 1024, 0));
      await expect(
        extractLimaTarGzToDir(bombGz, workDir, {
          platform: 'darwin',
          maxDecompressedBytes: 512 * 1024,
        }),
      ).rejects.toThrow(/exceeded maximum allowed decompressed size/i);
      expect(MAX_LIMA_DECOMPRESSED_BYTES).toBe(256 * 1024 * 1024);

      // 10. Wrong binary magic (ELF on darwin, shell script on linux)
      expect(isValidLimaExecutableMagic(validLimactl, 'darwin')).toBe(true);
      expect(isValidLimaExecutableMagic(validLimactl, 'linux')).toBe(false);
      expect(isValidLimaExecutableMagic(makeElfMockBinary(), 'linux')).toBe(true);
      expect(isValidLimaExecutableMagic(makeElfMockBinary(), 'darwin')).toBe(false);

      const wrongMagicTarGz = buildSyntheticTarGz([
        {
          name: './bin/limactl',
          typeflag: '0',
          mode: 0o755,
          data: Buffer.from('#!/bin/sh\necho fake\n', 'utf8'),
        },
      ]);
      await expect(
        extractLimaTarGzToDir(wrongMagicTarGz, workDir, { platform: 'darwin' }),
      ).rejects.toThrow(/magic-byte verification/i);
    });

    it('atomically swaps workDir on upgrade and restores backup if stageDir -> workDir rename fails', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-swap-');
      const workDir = path.join(baseTemp, 'lima');

      // Seed existing installation
      const v1Bytes = makeMachO64MockBinary('limactl-v2.2.0-old');
      const v2Bytes = makeMachO64MockBinary('limactl-v2.3.0-new');
      await extractLimaTarGzToDir(
        buildSyntheticTarGz([{ name: './bin/limactl', mode: 0o755, data: v1Bytes }]),
        workDir,
        { platform: 'darwin' },
      );
      expect((await fsp.readFile(path.join(workDir, 'bin', 'limactl'))).equals(v1Bytes)).toBe(
        true,
      );

      // Simulate swap failure on second rename (stageDir -> workDir): existing v1 MUST be restored!
      let renameCall = 0;
      await expect(
        extractLimaTarGzToDir(
          buildSyntheticTarGz([{ name: './bin/limactl', mode: 0o755, data: v2Bytes }]),
          workDir,
          {
            platform: 'darwin',
            renameImpl: async (from, to) => {
              renameCall += 1;
              if (renameCall === 2) {
                throw new Error('Simulated atomic rename failure');
              }
              await fsp.rename(from, to);
            },
          },
        ),
      ).rejects.toThrow(/Simulated atomic rename failure/);

      expect((await fsp.readFile(path.join(workDir, 'bin', 'limactl'))).equals(v1Bytes)).toBe(
        true,
      );
      expect(await fsp.readdir(baseTemp)).toEqual(['lima']);

      // Normal atomic upgrade to v2 succeeds and cleans up .bak-*
      await extractLimaTarGzToDir(
        buildSyntheticTarGz([{ name: './bin/limactl', mode: 0o755, data: v2Bytes }]),
        workDir,
        { platform: 'darwin' },
      );
      expect((await fsp.readFile(path.join(workDir, 'bin', 'limactl'))).equals(v2Bytes)).toBe(
        true,
      );
      expect(await fsp.readdir(baseTemp)).toEqual(['lima']);
    });
  });

  describe('installLimaBinary end-to-end & fail-closed digest policy', () => {
    it('enforces fail-closed SHA-256 / usePinnedOfficialRelease guards and verifies SHA-256 BEFORE decompressing', async () => {
      const baseTemp = await makeTempDir('claudedeck-lima-install-e2e-');
      const workDir = path.join(baseTemp, 'lima');

      // 1. Fails closed without expectedSha256 or usePinnedOfficialRelease
      await expect(
        installLimaBinary({
          workDir,
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).rejects.toThrow(/expectedSha256.*usePinnedOfficialRelease/i);

      // 2. Rejects usePinnedOfficialRelease + custom downloadUrl without expectedSha256
      await expect(
        installLimaBinary({
          workDir,
          usePinnedOfficialRelease: true,
          downloadUrl:
            'https://github.com/lima-vm/lima/releases/download/v2.2.0/lima-2.2.0-Darwin-arm64.tar.gz',
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).rejects.toThrow(/Cannot combine usePinnedOfficialRelease with a custom downloadUrl/i);

      // 3. Rejects pinnedDownloadUrlOverride unless allowInsecureTestUrl === true
      await expect(
        installLimaBinary({
          workDir,
          usePinnedOfficialRelease: true,
          pinnedDownloadUrlOverride: 'http://127.0.0.1:9999/lima.tar.gz',
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).rejects.toThrow(/pinnedDownloadUrlOverride is only permitted/i);

      // 4. Rejects unsupported win32 managed installation fail-closed
      await expect(
        installLimaBinary({
          workDir,
          usePinnedOfficialRelease: true,
          platform: 'win32',
          arch: 'x64',
        }),
      ).rejects.toThrow(/only supported on macOS \(darwin\) and Linux/i);

      const elfLimactl = makeElfMockBinary();
      const validLinuxTarGz = buildSyntheticTarGz([
        { name: './bin/limactl', mode: 0o755, data: elfLimactl },
        {
          name: './share/lima/templates/default.yaml',
          mode: 0o644,
          data: Buffer.from('os: Linux\n', 'utf8'),
        },
        {
          name: './share/doc/lima/templates',
          typeflag: '2',
          linkname: '../../lima/templates',
        },
      ]);
      const validSha = sha256Hex(validLinuxTarGz);
      const nonGzipGarbage = Buffer.from('NOT_EVEN_GZIP_PAYLOAD', 'utf8');

      const server = http.createServer((req, res) => {
        if (req.url === '/releases/v2.3.0') {
          res.writeHead(302, { Location: '/cdn/lima-2.3.0-Linux-x86_64.tar.gz' });
          res.end();
          return;
        }
        if (req.url === '/cdn/lima-2.3.0-Linux-x86_64.tar.gz') {
          res.writeHead(200, { 'Content-Type': 'application/gzip' });
          res.end(validLinuxTarGz);
          return;
        }
        if (req.url === '/tampered.tar.gz') {
          res.writeHead(200, { 'Content-Type': 'application/gzip' });
          res.end(nonGzipGarbage);
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(server);
      const port = await listenOnRandomLocalPort(server);

      // 5. SHA-256 mismatch is caught BEFORE gzip decompression (even when payload is not valid gzip!)
      await expect(
        installLimaBinary({
          workDir,
          usePinnedOfficialRelease: true,
          pinnedDownloadUrlOverride: `http://127.0.0.1:${port}/tampered.tar.gz`,
          allowInsecureTestUrl: true,
          platform: 'linux',
          arch: 'x64',
        }),
      ).rejects.toThrow(/SHA-256 verification failed/i);
      expect(fs.existsSync(workDir)).toBe(false);

      // 6. Full E2E install via redirect hop -> SHA-256 match -> extract -> schema-valid result
      const installRes = await installLimaBinary({
        workDir,
        usePinnedOfficialRelease: true,
        pinnedDownloadUrlOverride: `http://127.0.0.1:${port}/releases/v2.3.0`,
        expectedSha256: validSha.toUpperCase(),
        allowInsecureTestUrl: true,
        platform: 'linux',
        arch: 'x64',
      });

      expect(installRes.installed).toBe(true);
      expect(installRes.binaryPath).toBe(path.join(workDir, 'bin', 'limactl'));
      expect(installRes.installRootDir).toBe(workDir);
      expect(installRes.version).toBe('v2.3.0');
      expect(installRes.sha256).toBe(validSha);
      expect(installRes.bytesWritten).toBe(elfLimactl.length + Buffer.byteLength('os: Linux\n'));

      const postInfo = getLimaInstallInfo({
        workDir,
        platform: 'linux',
        arch: 'x64',
        baseVmStatus: 'not-created',
      });
      expect(postInfo.installed).toBe(true);
      expect(postInfo.binaryPath).toBe(installRes.binaryPath);
    });
  });
});
