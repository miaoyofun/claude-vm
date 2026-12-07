import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import {
  LimaInstallInfoSchema,
  LimaInstallResultSchema,
  type BaseVmStatus,
  type LimaInstallInfo,
  type LimaInstallResult,
} from '@claudedeck/shared';

export const PINNED_LIMA_VERSION = 'v2.3.0';
export const LIMA_RELEASES_URL = 'https://github.com/lima-vm/lima/releases/latest';

export const ALLOWED_LIMA_DOWNLOAD_HOSTS = [
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
] as const;

export const MAX_LIMA_DOWNLOAD_BYTES = 120 * 1024 * 1024; // 120 MiB
export const MAX_LIMA_DECOMPRESSED_BYTES = 256 * 1024 * 1024; // 256 MiB
export const MAX_LIMA_TAR_ENTRIES = 512;
export const MAX_LIMA_REDIRECTS = 5;

const DEFAULT_LIMA_DOWNLOAD_TIMEOUT_MS = 120_000;
const ALLOWED_INITIAL_GITHUB_HOST = 'github.com';
const ALLOWED_INITIAL_GITHUB_PATH_PREFIX = '/lima-vm/lima/releases/';
const ALLOWED_REDIRECT_CDN_HOSTS: ReadonlySet<string> = new Set([
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);
const LOOPBACK_TEST_HOSTS: ReadonlySet<string> = new Set([
  '127.0.0.1',
  'localhost',
  '::1',
  '[::1]',
]);
const MACHO_MAGIC_NUMBERS: ReadonlySet<number> = new Set([
  0xfeedfacf, // MH_MAGIC_64
  0xcffaedfe, // MH_CIGAM_64
  0xcafebabe, // FAT_MAGIC
  0xbebafeca, // FAT_CIGAM
  0xfeedface, // MH_MAGIC
  0xcefaedfe, // MH_CIGAM
]);
const SHA256_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const RELEASE_DOWNLOAD_TAG_REGEX =
  /\/releases\/download\/(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z._-]+)?)\//;

export interface PinnedLimaReleaseSpec {
  version: typeof PINNED_LIMA_VERSION;
  platform: NodeJS.Platform;
  arch: string;
  assetName: string;
  downloadUrl: string;
  sha256: string;
}

export interface GetLimaInstallInfoOptions {
  workDir: string;
  binaryPath?: string | null;
  platform?: NodeJS.Platform;
  arch?: string;
  baseVmName?: string;
  baseVmStatus?: BaseVmStatus;
}

export interface ExtractLimaTarGzOptions {
  platform?: NodeJS.Platform;
  maxDecompressedBytes?: number;
  maxTarEntries?: number;
  /** Optional rename hook for deterministic atomic-swap rollback testing. */
  renameImpl?: (oldPath: fs.PathLike, newPath: fs.PathLike) => Promise<void>;
}

export interface ExtractLimaTarGzResult {
  binaryPath: string;
  bytesWritten: number;
  entriesExtracted: number;
}

export interface InstallLimaBinaryOptions {
  workDir: string;
  downloadUrl?: string;
  expectedSha256?: string;
  usePinnedOfficialRelease?: boolean;
  platform?: NodeJS.Platform;
  arch?: string;
  timeoutMs?: number;
  /** Test-only override allowing loopback 127.0.0.1 / localhost / ::1 HTTP(S) fixture URLs; MUST default to false. */
  allowInsecureTestUrl?: boolean;
  /** Test-only override for the pinned official release URL; ONLY permitted when allowInsecureTestUrl === true. */
  pinnedDownloadUrlOverride?: string;
}

/**
 * Resolves the supply-chain-pinned Lima v2.3.0 official release archive and SHA-256 digest
 * for supported macOS (`darwin`) and Linux (`linux`) architectures. Returns `null` on
 * unsupported platforms/architectures (including `win32`).
 */
export function resolvePinnedLimaReleaseSpec(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PinnedLimaReleaseSpec | null {
  const normalizedArch = arch.trim().toLowerCase();

  if (platform === 'darwin') {
    if (normalizedArch === 'arm64') {
      return {
        version: PINNED_LIMA_VERSION,
        platform,
        arch,
        assetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
        sha256: 'b7af444bd8f91d3c307477e562f2cf3bd7595d62b9429185e4fa841563578cfc',
      };
    }
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return {
        version: PINNED_LIMA_VERSION,
        platform,
        arch,
        assetName: 'lima-2.3.0-Darwin-x86_64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-x86_64.tar.gz',
        sha256: 'd58bc7d6b8158d638720d8c8fdb17eb58527dfead6a29a5b60f48a35ee4a65a6',
      };
    }
    return null;
  }

  if (platform === 'linux') {
    if (normalizedArch === 'arm64') {
      return {
        version: PINNED_LIMA_VERSION,
        platform,
        arch,
        assetName: 'lima-2.3.0-Linux-aarch64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-aarch64.tar.gz',
        sha256: '7e295d243d9b9439fa05628500daff4371a6861cc7e995ac4af4a0781f736cc6',
      };
    }
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return {
        version: PINNED_LIMA_VERSION,
        platform,
        arch,
        assetName: 'lima-2.3.0-Linux-x86_64.tar.gz',
        downloadUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-x86_64.tar.gz',
        sha256: 'cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9',
      };
    }
    return null;
  }

  return null;
}

function isSafeManagedInstallDir(dirPath: string, targetPlatform: NodeJS.Platform): boolean {
  if (targetPlatform === 'win32' || process.platform === 'win32') {
    return true;
  }
  try {
    const stat = fs.statSync(dirPath);
    if (!stat.isDirectory()) return false;
    return (stat.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

function isExecutableBinarySync(candidatePath: string, platform: NodeJS.Platform): boolean {
  try {
    const stat = fs.statSync(candidatePath);
    if (!stat.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(candidatePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

export function getLimaInstallInfo(options: GetLimaInstallInfoOptions): LimaInstallInfo {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const pinnedSpec = resolvePinnedLimaReleaseSpec(platform, arch);
  const targetInstallDir = path.resolve(options.workDir);
  const managedBinaryPath = path.join(
    targetInstallDir,
    'bin',
    platform === 'win32' ? 'limactl.exe' : 'limactl',
  );

  let resolvedBinaryPath: string | null = null;
  if (typeof options.binaryPath === 'string' && options.binaryPath.trim().length > 0) {
    resolvedBinaryPath = options.binaryPath.trim();
  } else if (
    isSafeManagedInstallDir(targetInstallDir, platform) &&
    isSafeManagedInstallDir(path.join(targetInstallDir, 'bin'), platform) &&
    isExecutableBinarySync(managedBinaryPath, platform)
  ) {
    resolvedBinaryPath = managedBinaryPath;
  }

  const normalizedArch = arch.trim().toLowerCase();
  const recommendedAssetName =
    pinnedSpec?.assetName ??
    (platform === 'win32'
      ? normalizedArch === 'arm64'
        ? 'lima-2.3.0-Windows-ARM64.zip'
        : 'lima-2.3.0-Windows-AMD64.zip'
      : `lima-2.3.0-${platform}-${arch}.tar.gz`);

  const recommendedReleaseUrl = pinnedSpec?.downloadUrl ?? LIMA_RELEASES_URL;
  const brewCommand =
    platform === 'darwin' || platform === 'linux' ? 'brew install lima' : null;
  const baseVmName =
    options.baseVmName && options.baseVmName.trim().length > 0
      ? options.baseVmName.trim()
      : 'claudedeck-base';
  const baseVmStatus = options.baseVmStatus ?? 'unavailable';

  return LimaInstallInfoSchema.parse({
    installed: resolvedBinaryPath !== null,
    binaryPath: resolvedBinaryPath,
    managedInstallSupported: pinnedSpec !== null,
    platform,
    arch,
    pinnedVersion: PINNED_LIMA_VERSION,
    recommendedAssetName,
    recommendedReleaseUrl,
    targetInstallDir,
    brewCommand,
    baseVmName,
    baseVmStatus,
  });
}

function segmentIsTraversal(segment: string): boolean {
  if (segment === '.' || segment === '..' || segment.includes('\\')) {
    return true;
  }
  let decoded = segment;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    return true;
  }
  return (
    decoded === '.' ||
    decoded === '..' ||
    decoded.includes('/') ||
    decoded.includes('\\')
  );
}

function hasDotPathSegment(pathname: string, rawUrl?: string): boolean {
  if (pathname.includes('\\')) {
    return true;
  }
  for (const segment of pathname.split('/')) {
    if (segment.length > 0 && segmentIsTraversal(segment)) {
      return true;
    }
  }

  if (rawUrl) {
    let rawPath: string | null = null;
    const schemeMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*(\/[^?#]*)?/.exec(rawUrl);
    if (schemeMatch) {
      rawPath = schemeMatch[1] ?? '';
    } else {
      rawPath = rawUrl.split(/[?#]/, 1)[0] ?? '';
    }
    if (rawPath.includes('\\')) {
      return true;
    }
    for (const segment of rawPath.split('/')) {
      if (segment.length > 0 && segmentIsTraversal(segment)) {
        return true;
      }
    }
  }

  return false;
}

export function assertAllowedLimaDownloadUrl(
  url: URL,
  allowInsecureTestUrl = false,
  isRedirectHop = false,
  rawUrl?: string,
): void {
  if (url.username || url.password) {
    throw new Error('Lima download URL must not contain embedded credentials.');
  }

  const host = url.hostname.toLowerCase();

  if (allowInsecureTestUrl && LOOPBACK_TEST_HOSTS.has(host)) {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new Error(`Unsupported Lima download protocol "${url.protocol}".`);
    }
    if (hasDotPathSegment(url.pathname, rawUrl)) {
      throw new Error(
        `Blocked Lima download URL containing dot path segments in "${url.pathname}".`,
      );
    }
    return;
  }

  if (url.protocol !== 'https:') {
    throw new Error(
      `Blocked insecure Lima download protocol "${url.protocol}". Only HTTPS GitHub release URLs are permitted.`,
    );
  }
  if (url.port && url.port !== '443') {
    throw new Error(
      `Blocked non-standard Lima download port "${url.port}". Only default HTTPS port 443 is permitted.`,
    );
  }

  if (!isRedirectHop) {
    if (host !== ALLOWED_INITIAL_GITHUB_HOST) {
      throw new Error(
        `Blocked Lima download host "${host}". Initial download URL must use https://github.com/lima-vm/lima/releases/... (CDN hosts are only permitted on redirect hops).`,
      );
    }
    if (hasDotPathSegment(url.pathname, rawUrl)) {
      throw new Error(
        `Blocked Lima download URL containing dot path segments in "${url.pathname}".`,
      );
    }
    if (
      !url.pathname.startsWith(ALLOWED_INITIAL_GITHUB_PATH_PREFIX) ||
      url.pathname.length <= ALLOWED_INITIAL_GITHUB_PATH_PREFIX.length
    ) {
      throw new Error(
        `Blocked Lima download path "${url.pathname}". Initial URL must start with https://github.com${ALLOWED_INITIAL_GITHUB_PATH_PREFIX}`,
      );
    }
    return;
  }

  if (host === ALLOWED_INITIAL_GITHUB_HOST) {
    if (hasDotPathSegment(url.pathname, rawUrl)) {
      throw new Error(
        `Blocked Lima redirect URL containing dot path segments in "${url.pathname}".`,
      );
    }
    if (
      !url.pathname.startsWith(ALLOWED_INITIAL_GITHUB_PATH_PREFIX) ||
      url.pathname.length <= ALLOWED_INITIAL_GITHUB_PATH_PREFIX.length
    ) {
      throw new Error(
        `Blocked Lima redirect path "${url.pathname}". Redirects on github.com must stay under ${ALLOWED_INITIAL_GITHUB_PATH_PREFIX}`,
      );
    }
    return;
  }

  if (ALLOWED_REDIRECT_CDN_HOSTS.has(host)) {
    if (hasDotPathSegment(url.pathname, rawUrl)) {
      throw new Error(
        `Blocked Lima redirect URL containing dot path segments in "${url.pathname}".`,
      );
    }
    return;
  }

  throw new Error(
    `Blocked Lima download host "${host}". Only official GitHub release hosts (${ALLOWED_LIMA_DOWNLOAD_HOSTS.join(', ')}) are permitted.`,
  );
}

export function isValidLimaExecutableMagic(buf: Buffer, platform: NodeJS.Platform): boolean {
  if (platform === 'darwin') {
    return buf.length >= 4 && MACHO_MAGIC_NUMBERS.has(buf.readUInt32BE(0));
  }
  if (platform === 'linux') {
    return (
      buf.length >= 4 &&
      buf[0] === 0x7f &&
      buf[1] === 0x45 &&
      buf[2] === 0x4c &&
      buf[3] === 0x46
    );
  }
  return false;
}

interface SingleFetchOutcome {
  kind: 'redirect' | 'payload';
  statusCode: number;
  location?: string;
  payload?: Buffer;
}

function fetchSingleUrlWithCap(
  url: URL,
  remainingTimeoutMs: number,
  maxBytes: number,
  totalTimeoutMs: number,
): Promise<SingleFetchOutcome> {
  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    let settled = false;

    const finish = (err: Error | null, outcome?: SingleFetchOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else if (outcome) resolve(outcome);
    };

    const req = client.request(
      url,
      {
        method: 'GET',
        agent: false,
        headers: {
          'User-Agent': 'ClaudeDeck-Lima-Installer/0.1',
          Accept: 'application/octet-stream, */*',
          Connection: 'close',
        },
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;

        if (
          statusCode === 301 ||
          statusCode === 302 ||
          statusCode === 303 ||
          statusCode === 307 ||
          statusCode === 308
        ) {
          const location =
            typeof res.headers.location === 'string' ? res.headers.location.trim() : '';
          res.resume();
          if (!location) {
            finish(
              new Error(
                `Lima download received HTTP ${statusCode} redirect without Location header.`,
              ),
            );
            return;
          }
          finish(null, { kind: 'redirect', statusCode, location });
          return;
        }

        if (statusCode < 200 || statusCode >= 300) {
          res.resume();
          finish(
            new Error(
              `Lima download failed with HTTP ${statusCode} from ${url.origin}${url.pathname}.`,
            ),
          );
          return;
        }

        const rawContentLength = res.headers['content-length'];
        if (typeof rawContentLength === 'string') {
          const declaredBytes = Number.parseInt(rawContentLength, 10);
          if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
            const err = new Error(
              `Lima download Content-Length (${declaredBytes} bytes) exceeds maximum allowed size of ${maxBytes} bytes.`,
            );
            req.destroy(err);
            finish(err);
            return;
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            const err = new Error(
              `Lima download exceeded maximum allowed size of ${maxBytes} bytes.`,
            );
            req.destroy(err);
            finish(err);
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (!res.complete) {
            finish(new Error('Lima download stream ended prematurely before completion.'));
            return;
          }
          finish(null, {
            kind: 'payload',
            statusCode,
            payload: Buffer.concat(chunks),
          });
        });

        res.on('aborted', () => {
          finish(new Error('Lima download was aborted by the remote server.'));
        });

        res.on('close', () => {
          if (!settled && !res.complete) {
            finish(new Error('Lima download stream closed prematurely before completion.'));
          }
        });

        res.on('error', (err) => {
          finish(err instanceof Error ? err : new Error(String(err)));
        });
      },
    );

    const effectiveTimeoutMs = Math.max(1, remainingTimeoutMs);
    const timer = setTimeout(() => {
      const err = new Error(`Lima download timed out after ${totalTimeoutMs}ms.`);
      req.destroy(err);
      finish(err);
    }, effectiveTimeoutMs);

    req.on('error', (err) => {
      finish(err instanceof Error ? err : new Error(String(err)));
    });

    req.end();
  });
}

async function downloadLimaPayloadWithRedirects(
  initialUrl: URL,
  allowInsecureTestUrl: boolean,
  timeoutMs: number,
  initialRawUrl?: string,
): Promise<{ payload: Buffer; finalUrl: URL }> {
  const deadlineMs = Date.now() + timeoutMs;
  let currentUrl = initialUrl;
  let currentRawUrl: string | undefined = initialRawUrl;

  for (let redirectCount = 0; redirectCount <= MAX_LIMA_REDIRECTS; redirectCount++) {
    const isRedirectHop = redirectCount > 0;
    assertAllowedLimaDownloadUrl(currentUrl, allowInsecureTestUrl, isRedirectHop, currentRawUrl);

    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Lima download timed out after ${timeoutMs}ms.`);
    }

    const outcome = await fetchSingleUrlWithCap(
      currentUrl,
      remainingMs,
      MAX_LIMA_DOWNLOAD_BYTES,
      timeoutMs,
    );

    if (outcome.kind === 'redirect') {
      if (redirectCount >= MAX_LIMA_REDIRECTS) {
        throw new Error(
          `Lima download exceeded maximum redirect limit (${MAX_LIMA_REDIRECTS}).`,
        );
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(outcome.location ?? '', currentUrl);
      } catch {
        throw new Error(
          `Lima download received malformed redirect URL "${outcome.location ?? ''}".`,
        );
      }
      if (currentUrl.protocol === 'https:' && nextUrl.protocol === 'http:') {
        throw new Error(
          `Blocked insecure HTTPS to HTTP redirect downgrade from ${currentUrl.origin} to ${nextUrl.origin}.`,
        );
      }
      assertAllowedLimaDownloadUrl(nextUrl, allowInsecureTestUrl, true, outcome.location);
      currentUrl = nextUrl;
      currentRawUrl = outcome.location;
      continue;
    }

    const payload = outcome.payload;
    if (!payload || payload.length === 0) {
      throw new Error('Downloaded Lima archive is empty.');
    }
    return { payload, finalUrl: currentUrl };
  }

  throw new Error(`Lima download exceeded maximum redirect limit (${MAX_LIMA_REDIRECTS}).`);
}

function isGzipMagic(buf: Buffer): boolean {
  return buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
}

function gunzipWithStreamingCeiling(
  gzBuf: Buffer,
  maxDecompressedBytes: number,
): Promise<Buffer> {
  if (!isGzipMagic(gzBuf)) {
    return Promise.reject(
      new Error('Invalid Lima .tar.gz archive: missing gzip magic bytes.'),
    );
  }

  return new Promise((resolve, reject) => {
    const gunzip = zlib.createGunzip();
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      gunzip.destroy();
      reject(err);
    };

    gunzip.on('data', (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxDecompressedBytes) {
        fail(
          new Error(
            `Lima .tar.gz archive exceeded maximum allowed decompressed size of ${maxDecompressedBytes} bytes.`,
          ),
        );
        return;
      }
      chunks.push(chunk);
    });

    gunzip.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, totalBytes));
    });

    gunzip.on('error', (err) => {
      fail(
        new Error(
          `Failed to decompress Lima .tar.gz archive: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    });

    gunzip.end(gzBuf);
  });
}

function isAllZeroBlock(block: Buffer): boolean {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function readTarFixedString(field: Buffer): string {
  const nulIdx = field.indexOf(0x00);
  const end = nulIdx === -1 ? field.length : nulIdx;
  return field.subarray(0, end).toString('utf8');
}

function decodeGnuLongField(payload: Buffer): string {
  let end = payload.length;
  if (end > 0 && payload[end - 1] === 0x00) {
    end -= 1;
  }
  return payload.subarray(0, end).toString('utf8');
}

function parseTarNumericField(field: Buffer, label: string, maxValue: number): number {
  if (field.length > 0 && (field[0]! & 0x80) !== 0) {
    // POSIX/GNU base-256 big-endian integer (negative values have bit 6 set -> forbidden)
    if ((field[0]! & 0x40) !== 0) {
      throw new Error(`Invalid negative binary ${label} in Lima tar header.`);
    }
    let val = field[0]! & 0x3f;
    for (let i = 1; i < field.length; i++) {
      val = val * 256 + field[i]!;
      if (!Number.isSafeInteger(val) || val > maxValue) {
        throw new Error(`Tar header ${label} exceeds maximum allowed bound (${maxValue}).`);
      }
    }
    return val;
  }

  const raw = field.toString('ascii').replace(/^[\0 ]+|[\0 ]+$/g, '');
  if (raw.length === 0) {
    return 0;
  }
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Malformed octal ${label} "${raw}" in Lima tar header.`);
  }
  const parsed = Number.parseInt(raw, 8);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > maxValue) {
    throw new Error(`Tar header ${label} (${parsed}) exceeds allowed bound (${maxValue}).`);
  }
  return parsed;
}

function verifyTarHeaderChecksum(header: Buffer): void {
  const chksumField = header.subarray(148, 156);
  const rawChksum = chksumField.toString('ascii').replace(/^[\0 ]+|[\0 ]+$/g, '');
  if (!rawChksum || !/^[0-7]+$/.test(rawChksum)) {
    throw new Error('Corrupted Lima tar archive: invalid header checksum field.');
  }
  const expected = Number.parseInt(rawChksum, 8);

  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i++) {
    const byte = i >= 148 && i < 156 ? 0x20 : header[i]!;
    unsignedSum += byte;
    signedSum += byte > 127 ? byte - 256 : byte;
  }
  if (expected !== unsignedSum && expected !== signedSum) {
    throw new Error(
      `Corrupted Lima tar archive: header checksum mismatch (expected ${expected}, computed ${unsignedSum}).`,
    );
  }
}

function parsePaxExtendedHeader(payload: Buffer): Record<string, string> {
  const records: Record<string, string> = {};
  let offset = 0;

  while (offset < payload.length) {
    if (payload[offset] === 0x00) {
      break;
    }
    const spaceIdx = payload.indexOf(0x20, offset);
    if (spaceIdx === -1) {
      throw new Error('Malformed PAX extended header in Lima archive: missing space delimiter.');
    }
    const lenStr = payload.subarray(offset, spaceIdx).toString('ascii');
    if (!/^[0-9]+$/.test(lenStr)) {
      throw new Error(`Malformed PAX extended header record length "${lenStr}".`);
    }
    const recordLen = Number.parseInt(lenStr, 10);
    if (recordLen <= spaceIdx - offset + 2 || offset + recordLen > payload.length) {
      throw new Error('Malformed PAX extended header in Lima archive: record length out of bounds.');
    }
    const recordEnd = offset + recordLen;
    if (payload[recordEnd - 1] !== 0x0a) {
      throw new Error('Malformed PAX extended header in Lima archive: missing trailing newline.');
    }
    const kvSlice = payload.subarray(spaceIdx + 1, recordEnd - 1);
    const eqIdx = kvSlice.indexOf(0x3d);
    if (eqIdx === -1) {
      throw new Error('Malformed PAX extended header in Lima archive: missing "=" separator.');
    }
    const key = kvSlice.subarray(0, eqIdx).toString('utf8');
    const value = kvSlice.subarray(eqIdx + 1).toString('utf8');
    records[key] = value;
    offset = recordEnd;
  }

  return records;
}

function normalizeAndValidateTarEntryPath(
  rawPath: string,
  typeflag: string,
): { skipRoot: boolean; isDirectory: boolean; relPath: string; segments: string[] } {
  if (rawPath.length === 0) {
    throw new Error('Security violation: empty entry path in Lima tar archive.');
  }
  if (rawPath.includes('\0')) {
    throw new Error('Security violation: NUL byte in Lima tar entry path.');
  }
  if (rawPath.includes('\\')) {
    throw new Error(`Security violation: backslash in Lima tar entry path "${rawPath}".`);
  }
  if (rawPath.startsWith('/')) {
    throw new Error(`Security violation: absolute path "${rawPath}" is forbidden in Lima tar archive.`);
  }
  if (/^[A-Za-z]:/.test(rawPath)) {
    throw new Error(
      `Security violation: Windows drive prefix in Lima tar entry path "${rawPath}".`,
    );
  }

  if (rawPath === '.' || /^(?:\.\/)+(\.)?$/.test(rawPath)) {
    if (typeflag === '5' || rawPath === '.' || rawPath.endsWith('/')) {
      return { skipRoot: true, isDirectory: true, relPath: '', segments: [] };
    }
    throw new Error(`Security violation: invalid root file entry "${rawPath}" in Lima tar archive.`);
  }

  const stripped = rawPath.replace(/^(?:\.\/)+/, '');
  if (stripped.length === 0) {
    if (typeflag === '5' || rawPath.endsWith('/')) {
      return { skipRoot: true, isDirectory: true, relPath: '', segments: [] };
    }
    throw new Error(`Security violation: invalid empty entry "${rawPath}" in Lima tar archive.`);
  }

  if (typeflag === '2' && stripped.endsWith('/')) {
    throw new Error(`Security violation: symlink entry "${rawPath}" must not end with "/".`);
  }

  const isDirectory = typeflag === '5' || stripped.endsWith('/');
  const relPath = isDirectory ? stripped.replace(/\/+$/, '') : stripped;
  if (relPath.length === 0) {
    return { skipRoot: true, isDirectory: true, relPath: '', segments: [] };
  }

  const segments = relPath.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..' || /^[A-Za-z]:/.test(seg)) {
      throw new Error(
        `Security violation: unsafe or traversal path segment in Lima tar entry "${rawPath}".`,
      );
    }
  }

  return { skipRoot: false, isDirectory, relPath, segments };
}

function validateSafeTarSymlinkTarget(relPath: string, linkname: string): void {
  if (!linkname || linkname.length === 0) {
    throw new Error(`Security violation: symlink "${relPath}" has an empty target.`);
  }
  if (linkname.includes('\0')) {
    throw new Error(`Security violation: NUL byte in symlink target for "${relPath}".`);
  }
  if (linkname.includes('\\')) {
    throw new Error(
      `Security violation: backslash in symlink target "${linkname}" for "${relPath}".`,
    );
  }
  if (linkname.startsWith('/')) {
    throw new Error(
      `Security violation: absolute symlink target "${linkname}" is forbidden for "${relPath}".`,
    );
  }
  if (/^[A-Za-z]:/.test(linkname)) {
    throw new Error(
      `Security violation: Windows drive prefix in symlink target "${linkname}" for "${relPath}".`,
    );
  }

  // 1. Unclamped segment stack walk so `..` above root is caught immediately before POSIX `/` clamping
  const parentDir = path.posix.dirname(relPath);
  const stack: string[] =
    parentDir === '.' ? [] : parentDir.split('/').filter((seg) => seg.length > 0);
  for (const part of linkname.split('/')) {
    if (!part || part === '.') {
      continue;
    }
    if (part === '..') {
      if (stack.length === 0) {
        throw new Error(
          `Security violation: symlink "${relPath}" -> "${linkname}" escapes Lima installation root.`,
        );
      }
      stack.pop();
    } else if (/^[A-Za-z]:/.test(part)) {
      throw new Error(
        `Security violation: unsafe segment in symlink target "${linkname}" for "${relPath}".`,
      );
    } else {
      stack.push(part);
    }
  }
  if (stack.length === 0) {
    throw new Error(
      `Security violation: symlink "${relPath}" -> "${linkname}" points to extraction root.`,
    );
  }

  // 2. Explicit POSIX resolve check against root sentinel
  const resolved = path.posix.resolve('/', parentDir, linkname);
  const relFromRoot = path.posix.relative('/', resolved);
  if (resolved === '/' || !relFromRoot || relFromRoot.startsWith('..')) {
    throw new Error(
      `Security violation: symlink "${relPath}" -> "${linkname}" resolves outside extraction root.`,
    );
  }
}

async function assertNoSymlinkAncestorsInStage(
  stageDir: string,
  targetPath: string,
  extractedSymlinkRelPaths?: ReadonlySet<string>,
): Promise<void> {
  const rel = path.relative(stageDir, targetPath);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Security violation: target path "${targetPath}" escaped staging directory.`);
  }
  const segments = rel.split(path.sep).filter((s) => s.length > 0);
  let current = stageDir;
  // Check every ancestor directory (excluding final leaf) to block two-step symlink directory writes
  for (let i = 0; i < segments.length - 1; i++) {
    const ancestorRelPosix = segments.slice(0, i + 1).join('/');
    if (extractedSymlinkRelPaths?.has(ancestorRelPosix)) {
      throw new Error(
        `Security violation: refusing to traverse through symbolic link or non-directory "${ancestorRelPosix}" during Lima archive extraction.`,
      );
    }
    current = path.join(current, segments[i]!);
    try {
      const st = await fs.promises.lstat(current);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(
          `Security violation: refusing to traverse through symbolic link or non-directory "${ancestorRelPosix}" during Lima archive extraction.`,
        );
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENOENT') {
        break;
      }
      throw err;
    }
  }
}

const MAX_STAGE_SYMLINK_CHAIN_DEPTH = 32;

function isPathWithinOrEqual(rootPath: string, candidatePath: string, allowEqual: boolean): boolean {
  const rel = path.relative(rootPath, candidatePath);
  if (rel === '') {
    return allowEqual;
  }
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

async function resolveStageSymlinkTargetSegments(
  realStageDir: string,
  startRelSegments: readonly string[],
  rawLinkTarget: string,
  extractedSymlinks: ReadonlyMap<string, string>,
  symlinkDisplayPath: string,
  depth: number,
): Promise<string[]> {
  if (depth > MAX_STAGE_SYMLINK_CHAIN_DEPTH) {
    throw new Error(
      `Security violation: symbolic link loop or excessive chain depth detected at "${symlinkDisplayPath}" in Lima archive.`,
    );
  }
  const normalizedTarget = rawLinkTarget.replace(/\\/g, '/');
  if (
    !normalizedTarget ||
    normalizedTarget.startsWith('/') ||
    /^[A-Za-z]:/.test(normalizedTarget)
  ) {
    throw new Error(
      `Security violation: invalid or absolute symbolic link target "${rawLinkTarget}" for "${symlinkDisplayPath}".`,
    );
  }

  let currentSegments = [...startRelSegments];
  for (const part of normalizedTarget.split('/')) {
    if (!part || part === '.') {
      continue;
    }
    if (part === '..') {
      if (currentSegments.length === 0) {
        throw new Error(
          `Security violation: chained symlink "${symlinkDisplayPath}" -> "${rawLinkTarget}" escapes Lima installation root.`,
        );
      }
      currentSegments.pop();
      continue;
    }
    if (/^[A-Za-z]:/.test(part)) {
      throw new Error(
        `Security violation: unsafe segment in symlink target "${rawLinkTarget}" for "${symlinkDisplayPath}".`,
      );
    }

    currentSegments.push(part);
    const currentRelPosix = currentSegments.join('/');
    const candidateDiskPath = path.join(realStageDir, ...currentSegments);

    let diskSymlinkTarget: string | null = null;
    try {
      const st = await fs.promises.lstat(candidateDiskPath);
      if (st.isSymbolicLink()) {
        diskSymlinkTarget = await fs.promises.readlink(candidateDiskPath);
      } else {
        const realCandidate = await fs.promises.realpath(candidateDiskPath);
        if (!isPathWithinOrEqual(realStageDir, realCandidate, false)) {
          throw new Error(
            `Security violation: symlink "${symlinkDisplayPath}" resolved outside Lima staging directory.`,
          );
        }
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ENOENT') {
        throw err;
      }
    }

    const effectiveNestedLink = diskSymlinkTarget ?? extractedSymlinks.get(currentRelPosix) ?? null;
    if (effectiveNestedLink !== null) {
      currentSegments = await resolveStageSymlinkTargetSegments(
        realStageDir,
        currentSegments.slice(0, -1),
        effectiveNestedLink,
        extractedSymlinks,
        symlinkDisplayPath,
        depth + 1,
      );
    }
  }

  if (currentSegments.length === 0) {
    throw new Error(
      `Security violation: chained symlink "${symlinkDisplayPath}" -> "${rawLinkTarget}" resolves to Lima installation root.`,
    );
  }

  return currentSegments;
}

async function assertAllStageSymlinksContained(
  stageDir: string,
  extractedSymlinks: ReadonlyMap<string, string>,
): Promise<void> {
  const realStageDir = await fs.promises.realpath(stageDir);
  const symlinksToVerify = new Map<string, string>(extractedSymlinks);

  // Also walk stageDir on disk to inspect every created OS symlink directly
  const dirStack: string[] = [realStageDir];
  while (dirStack.length > 0) {
    const currentDir = dirStack.pop()!;
    const entries = await fs.promises.readdir(currentDir);
    for (const entryName of entries) {
      const fullPath = path.join(currentDir, entryName);
      const st = await fs.promises.lstat(fullPath);
      if (st.isSymbolicLink()) {
        const realParent = await fs.promises.realpath(path.dirname(fullPath));
        if (!isPathWithinOrEqual(realStageDir, realParent, true)) {
          throw new Error(
            `Security violation: symlink parent "${fullPath}" escaped Lima staging directory.`,
          );
        }
        const relPosix = path
          .relative(realStageDir, path.join(realParent, entryName))
          .split(path.sep)
          .join('/');
        const linkTarget = await fs.promises.readlink(fullPath);
        symlinksToVerify.set(relPosix, linkTarget);
      } else if (st.isDirectory()) {
        dirStack.push(fullPath);
      }
    }
  }

  for (const [relPosix, rawTarget] of symlinksToVerify.entries()) {
    const parentPosix = path.posix.dirname(relPosix);
    const startSegments =
      parentPosix === '.' ? [] : parentPosix.split('/').filter((s) => s.length > 0);
    const resolvedSegments = await resolveStageSymlinkTargetSegments(
      realStageDir,
      startSegments,
      rawTarget,
      symlinksToVerify,
      relPosix,
      0,
    );

    // Physical realpath check on deepest existing ancestor + remaining basename segments
    let probePath = path.join(realStageDir, ...resolvedSegments);
    const trailingMissing: string[] = [];
    while (probePath !== realStageDir) {
      try {
        await fs.promises.lstat(probePath);
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code !== 'ENOENT') {
          throw err;
        }
        trailingMissing.unshift(path.basename(probePath));
        const nextParent = path.dirname(probePath);
        if (nextParent === probePath) {
          break;
        }
        probePath = nextParent;
      }
    }
    const realExistingBase = await fs.promises.realpath(probePath);
    if (!isPathWithinOrEqual(realStageDir, realExistingBase, true)) {
      throw new Error(
        `Security violation: symlink "${relPosix}" target escaped Lima staging directory.`,
      );
    }
    const finalResolvedTarget = path.join(realExistingBase, ...trailingMissing);
    if (!isPathWithinOrEqual(realStageDir, finalResolvedTarget, false)) {
      throw new Error(
        `Security violation: symlink "${relPosix}" target "${finalResolvedTarget}" escaped Lima staging directory.`,
      );
    }
  }
}

/**
 * Pure-Node `.tar.gz` extractor for official Lima distributions (zero external `tar` binary).
 * Enforces streaming gunzip ceiling, UStar/PAX/GNU LongLink parsing, Tar-Slip & symlink-escape
 * prevention, native binary magic verification on `bin/limactl`, and atomic `workDir` replacement.
 */
export async function extractLimaTarGzToDir(
  tarGzBuf: Buffer,
  workDir: string,
  options: ExtractLimaTarGzOptions = {},
): Promise<ExtractLimaTarGzResult> {
  if (!workDir || workDir.trim().length === 0) {
    throw new Error('extractLimaTarGzToDir requires a non-empty workDir.');
  }

  const platform = options.platform ?? process.platform;
  const maxDecompressedBytes = options.maxDecompressedBytes ?? MAX_LIMA_DECOMPRESSED_BYTES;
  const maxTarEntries = options.maxTarEntries ?? MAX_LIMA_TAR_ENTRIES;
  const renameFn = options.renameImpl ?? fs.promises.rename;

  const resolvedWorkDir = path.resolve(workDir);
  const parsedWorkDir = path.parse(resolvedWorkDir);
  if (resolvedWorkDir === parsedWorkDir.root) {
    throw new Error(`Refusing to extract Lima archive into filesystem root "${resolvedWorkDir}".`);
  }

  const tarBuf = await gunzipWithStreamingCeiling(tarGzBuf, maxDecompressedBytes);
  if (tarBuf.length < 512 || tarBuf.length % 512 !== 0) {
    throw new Error(
      `Corrupted Lima tar archive: invalid uncompressed length (${tarBuf.length} bytes).`,
    );
  }

  const parentDir = path.dirname(resolvedWorkDir);
  await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o700 });

  const swapId = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = `${resolvedWorkDir}.stage-${swapId}`;
  const backupDir = `${resolvedWorkDir}.bak-${swapId}`;

  await fs.promises.mkdir(stageDir, { recursive: false, mode: 0o700 });
  if (process.platform !== 'win32') {
    await fs.promises.chmod(stageDir, 0o700);
  }

  let bytesWritten = 0;
  let entryCount = 0;
  const extractedSymlinkRelPaths = new Set<string>();
  const extractedSymlinks = new Map<string, string>();

  try {
    const globalPax: Record<string, string> = {};
    let nextPax: Record<string, string> | null = null;
    let nextGnuLongPath: string | null = null;
    let nextGnuLongLink: string | null = null;
    let rawHeaderBlocks = 0;
    const maxRawHeaderBlocks = maxTarEntries * 4 + 16;

    let offset = 0;
    while (offset + 512 <= tarBuf.length) {
      const header = tarBuf.subarray(offset, offset + 512);
      offset += 512;

      if (isAllZeroBlock(header)) {
        break;
      }

      rawHeaderBlocks += 1;
      if (rawHeaderBlocks > maxRawHeaderBlocks) {
        throw new Error(
          `Security violation: Lima tar archive exceeded maximum header block limit (${maxRawHeaderBlocks}).`,
        );
      }

      verifyTarHeaderChecksum(header);

      const ustarName = readTarFixedString(header.subarray(0, 100));
      const mode = parseTarNumericField(header.subarray(100, 108), 'mode', 0o7777777);
      let entrySize = parseTarNumericField(
        header.subarray(124, 136),
        'size',
        maxDecompressedBytes,
      );
      const typeByte = header[156]!;
      const typeflag = typeByte === 0 ? '\0' : String.fromCharCode(typeByte);
      const ustarLinkname = readTarFixedString(header.subarray(157, 257));
      const magicAscii = header.subarray(257, 262).toString('ascii');
      const isPosixUstar = magicAscii === 'ustar' && header[262] === 0x00;
      const ustarPrefix = isPosixUstar ? readTarFixedString(header.subarray(345, 500)) : '';
      const ustarPath =
        ustarPrefix.length > 0 ? `${ustarPrefix}/${ustarName}` : ustarName;

      // PAX size override applies only to the target entry (not to the 'x' header itself)
      if (
        typeflag !== 'x' &&
        typeflag !== 'g' &&
        typeflag !== 'L' &&
        typeflag !== 'K' &&
        nextPax?.size !== undefined
      ) {
        const paxSizeStr = nextPax.size.trim();
        if (!/^[0-9]+$/.test(paxSizeStr)) {
          throw new Error(`Malformed PAX size override "${nextPax.size}" in Lima tar archive.`);
        }
        const paxSize = Number.parseInt(paxSizeStr, 10);
        if (!Number.isSafeInteger(paxSize) || paxSize < 0 || paxSize > maxDecompressedBytes) {
          throw new Error(
            `PAX entry size (${paxSize}) exceeds allowed limit (${maxDecompressedBytes}).`,
          );
        }
        entrySize = paxSize;
      }

      const paddedPayloadBytes = Math.ceil(entrySize / 512) * 512;
      if (offset + paddedPayloadBytes > tarBuf.length) {
        throw new Error('Corrupted Lima tar archive: unexpected EOF inside entry payload.');
      }
      const payload = tarBuf.subarray(offset, offset + entrySize);
      offset += paddedPayloadBytes;

      if (typeflag === 'x') {
        nextPax = parsePaxExtendedHeader(payload);
        continue;
      }
      if (typeflag === 'g') {
        Object.assign(globalPax, parsePaxExtendedHeader(payload));
        continue;
      }
      if (typeflag === 'L') {
        nextGnuLongPath = decodeGnuLongField(payload);
        continue;
      }
      if (typeflag === 'K') {
        nextGnuLongLink = decodeGnuLongField(payload);
        continue;
      }

      const effectivePax = nextPax;
      const effectiveGnuPath = nextGnuLongPath;
      const effectiveGnuLink = nextGnuLongLink;
      nextPax = null;
      nextGnuLongPath = null;
      nextGnuLongLink = null;

      entryCount += 1;
      if (entryCount > maxTarEntries) {
        throw new Error(
          `Security violation: Lima tar archive exceeds maximum allowed entry count (${maxTarEntries}).`,
        );
      }

      const rawPath = effectivePax?.path ?? effectiveGnuPath ?? globalPax.path ?? ustarPath;
      const rawLinkname =
        effectivePax?.linkpath ?? effectiveGnuLink ?? globalPax.linkpath ?? ustarLinkname;

      if (typeflag === '1') {
        throw new Error(
          `Security violation: hardlink entry "${rawPath}" is forbidden in Lima tar archive.`,
        );
      }
      if (typeflag === '3' || typeflag === '4') {
        throw new Error(
          `Security violation: character/block device entry "${rawPath}" is forbidden in Lima tar archive.`,
        );
      }
      if (typeflag === '6') {
        throw new Error(
          `Security violation: FIFO pipe entry "${rawPath}" is forbidden in Lima tar archive.`,
        );
      }
      if (typeflag !== '0' && typeflag !== '\0' && typeflag !== '2' && typeflag !== '5') {
        throw new Error(
          `Security violation: unsupported tar entry type "${typeflag}" for "${rawPath}".`,
        );
      }

      const { skipRoot, isDirectory, relPath, segments } = normalizeAndValidateTarEntryPath(
        rawPath,
        typeflag,
      );
      if (skipRoot) {
        continue;
      }

      const destPath = path.resolve(stageDir, ...segments);
      await assertNoSymlinkAncestorsInStage(stageDir, destPath, extractedSymlinkRelPaths);

      if (isDirectory) {
        if (entrySize !== 0) {
          throw new Error(
            `Corrupted Lima tar archive: directory entry "${relPath}" has non-zero payload (${entrySize} bytes).`,
          );
        }
        if (extractedSymlinkRelPaths.has(relPath)) {
          throw new Error(
            `Security violation: cannot create directory over non-directory "${relPath}".`,
          );
        }
        try {
          const existing = await fs.promises.lstat(destPath);
          if (existing.isSymbolicLink() || !existing.isDirectory()) {
            throw new Error(
              `Security violation: cannot create directory over non-directory "${relPath}".`,
            );
          }
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code;
          if (code !== 'ENOENT') {
            throw err;
          }
        }
        await fs.promises.mkdir(destPath, { recursive: true, mode: 0o755 });
        await assertNoSymlinkAncestorsInStage(stageDir, destPath, extractedSymlinkRelPaths);
        continue;
      }

      const destParent = path.dirname(destPath);
      await fs.promises.mkdir(destParent, { recursive: true, mode: 0o755 });
      await assertNoSymlinkAncestorsInStage(stageDir, destPath, extractedSymlinkRelPaths);

      if (extractedSymlinkRelPaths.has(relPath)) {
        throw new Error(
          `Security violation: duplicate or colliding tar entry path "${relPath}" in Lima archive.`,
        );
      }
      try {
        const existingLeaf = await fs.promises.lstat(destPath);
        if (existingLeaf) {
          throw new Error(
            `Security violation: duplicate or colliding tar entry path "${relPath}" in Lima archive.`,
          );
        }
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code !== 'ENOENT') {
          throw err;
        }
      }

      if (typeflag === '2') {
        if (entrySize !== 0) {
          throw new Error(
            `Corrupted Lima tar archive: symlink entry "${relPath}" has unexpected payload.`,
          );
        }
        validateSafeTarSymlinkTarget(relPath, rawLinkname);
        extractedSymlinkRelPaths.add(relPath);
        extractedSymlinks.set(relPath, rawLinkname);

        let symlinkType: 'dir' | 'file' | undefined;
        if (process.platform === 'win32') {
          const candidateTarget = path.resolve(path.dirname(destPath), ...rawLinkname.split('/'));
          let isTargetDir = false;
          if (isPathWithinOrEqual(stageDir, candidateTarget, false)) {
            try {
              isTargetDir = (await fs.promises.stat(candidateTarget)).isDirectory();
            } catch {
              isTargetDir = false;
            }
          }
          symlinkType = isTargetDir ? 'dir' : 'file';
        }

        try {
          const osLinkTarget =
            process.platform === 'win32' ? rawLinkname.replace(/\//g, path.sep) : rawLinkname;
          await fs.promises.symlink(osLinkTarget, destPath, symlinkType);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code;
          if (process.platform === 'win32' && (code === 'EPERM' || code === 'ENOSYS')) {
            // Ignore only on Windows hosts lacking unprivileged symlink creation
          } else {
            throw err;
          }
        }
        continue;
      }

      // Regular file ('0' or '\0')
      const isExecutable =
        (mode & 0o111) !== 0 ||
        relPath.startsWith('bin/') ||
        relPath.startsWith('libexec/');
      const fileMode = isExecutable ? 0o755 : 0o644;

      await fs.promises.writeFile(destPath, payload, { mode: fileMode, flag: 'wx' });
      if (process.platform !== 'win32') {
        await fs.promises.chmod(destPath, fileMode);
      }
      bytesWritten += payload.length;
    }

    await assertAllStageSymlinksContained(stageDir, extractedSymlinks);

    // Verify extracted <stageDir>/bin/limactl exists, is a regular file, size > 0, and has valid native binary magic bytes
    const stagedBinDir = path.join(stageDir, 'bin');
    const stagedLimactlPath = path.join(stagedBinDir, 'limactl');
    await assertNoSymlinkAncestorsInStage(stageDir, stagedLimactlPath, extractedSymlinkRelPaths);
    if (extractedSymlinkRelPaths.has('bin/limactl')) {
      throw new Error(
        'Security violation: extracted "bin/limactl" must be a regular file (not a symlink or directory).',
      );
    }

    let limactlStat: fs.Stats;
    try {
      limactlStat = await fs.promises.lstat(stagedLimactlPath);
    } catch {
      throw new Error(
        'Invalid Lima .tar.gz archive: expected executable "bin/limactl" was not found after extraction.',
      );
    }
    if (limactlStat.isSymbolicLink() || !limactlStat.isFile()) {
      throw new Error(
        'Security violation: extracted "bin/limactl" must be a regular file (not a symlink or directory).',
      );
    }
    if (limactlStat.size <= 0) {
      throw new Error('Invalid Lima .tar.gz archive: extracted "bin/limactl" is empty.');
    }

    const fd = await fs.promises.open(stagedLimactlPath, 'r');
    const magicBuf = Buffer.alloc(Math.min(8, limactlStat.size));
    try {
      await fd.read(magicBuf, 0, magicBuf.length, 0);
    } finally {
      await fd.close();
    }
    if (!isValidLimaExecutableMagic(magicBuf, platform)) {
      throw new Error(
        `Extracted Lima "bin/limactl" failed native executable magic-byte verification for platform "${platform}".`,
      );
    }
    if (process.platform !== 'win32') {
      await fs.promises.chmod(stagedBinDir, 0o755);
      await fs.promises.chmod(stagedLimactlPath, 0o755);
    }
  } catch (err) {
    await fs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => undefined);
    throw err;
  }

  // Atomically replace workDir (workDir -> workDir.bak-<id>, stageDir -> workDir, delete bak; restore bak on swap failure)
  let hadExistingWorkDir = false;
  try {
    await fs.promises.lstat(resolvedWorkDir);
    hadExistingWorkDir = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== 'ENOENT') {
      await fs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => undefined);
      throw err;
    }
  }

  if (hadExistingWorkDir) {
    try {
      await renameFn(resolvedWorkDir, backupDir);
    } catch (err) {
      await fs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => undefined);
      throw err;
    }
  }

  try {
    await renameFn(stageDir, resolvedWorkDir);
  } catch (swapErr) {
    if (hadExistingWorkDir) {
      await fs.promises.rename(backupDir, resolvedWorkDir).catch(() => undefined);
    }
    await fs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => undefined);
    throw swapErr;
  }

  if (hadExistingWorkDir) {
    await fs.promises.rm(backupDir, { recursive: true, force: true }).catch(() => undefined);
  }

  return {
    binaryPath: path.join(resolvedWorkDir, 'bin', 'limactl'),
    bytesWritten,
    entriesExtracted: entryCount,
  };
}

/**
 * Downloads, verifies SHA-256 (constant-time comparison BEFORE decompression/extraction),
 * extracts `.tar.gz` in pure Node.js, and atomically installs Lima into `workDir`.
 */
export async function installLimaBinary(
  options: InstallLimaBinaryOptions,
): Promise<LimaInstallResult> {
  if (!options.workDir || options.workDir.trim().length === 0) {
    throw new Error('installLimaBinary requires a non-empty workDir.');
  }

  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const allowInsecureTestUrl = options.allowInsecureTestUrl === true;
  const usePinnedOfficialRelease = options.usePinnedOfficialRelease === true;
  const timeoutMs = options.timeoutMs ?? DEFAULT_LIMA_DOWNLOAD_TIMEOUT_MS;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`Invalid timeoutMs "${String(timeoutMs)}"; must be a positive number.`);
  }

  if (options.pinnedDownloadUrlOverride !== undefined) {
    if (!allowInsecureTestUrl) {
      throw new Error(
        'Security violation: pinnedDownloadUrlOverride is only permitted when allowInsecureTestUrl is true.',
      );
    }
    if (options.pinnedDownloadUrlOverride.trim().length === 0) {
      throw new Error('pinnedDownloadUrlOverride cannot be empty.');
    }
  }

  let explicitSha256Lower: string | null = null;
  if (options.expectedSha256 !== undefined) {
    const trimmedSha = options.expectedSha256.trim();
    if (!SHA256_HEX_REGEX.test(trimmedSha)) {
      throw new Error(
        'Invalid expectedSha256: must be a 64-character hexadecimal SHA-256 digest.',
      );
    }
    explicitSha256Lower = trimmedSha.toLowerCase();
  }

  if (options.downloadUrl !== undefined && options.downloadUrl.trim().length === 0) {
    throw new Error('downloadUrl cannot be empty.');
  }
  const hasCustomDownloadUrl =
    options.downloadUrl !== undefined && options.downloadUrl.trim().length > 0;

  if (usePinnedOfficialRelease && hasCustomDownloadUrl && explicitSha256Lower === null) {
    throw new Error(
      'Cannot combine usePinnedOfficialRelease with a custom downloadUrl unless expectedSha256 is explicitly supplied.',
    );
  }

  if (!usePinnedOfficialRelease && explicitSha256Lower === null) {
    throw new Error(
      'Lima binary installation requires either a 64-character hexadecimal expectedSha256 digest or usePinnedOfficialRelease: true (fail-closed).',
    );
  }

  if (platform !== 'darwin' && platform !== 'linux') {
    throw new Error(
      `Managed Lima installation is only supported on macOS (darwin) and Linux; got "${platform}".`,
    );
  }

  const pinnedSpec = resolvePinnedLimaReleaseSpec(platform, arch);
  let rawUrl: string;
  let effectiveSha256Lower: string;

  if (hasCustomDownloadUrl) {
    rawUrl = options.downloadUrl!.trim();
    effectiveSha256Lower = explicitSha256Lower!;
  } else {
    if (!pinnedSpec) {
      throw new Error(
        `Managed Lima installation is not supported on platform "${platform}" (${arch}).`,
      );
    }
    rawUrl = options.pinnedDownloadUrlOverride?.trim() ?? pinnedSpec.downloadUrl;
    effectiveSha256Lower = explicitSha256Lower ?? pinnedSpec.sha256.toLowerCase();
  }

  const expectedDigestBuf = Buffer.from(effectiveSha256Lower, 'hex');

  let initialUrl: URL;
  try {
    initialUrl = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid Lima download URL "${rawUrl}".`);
  }

  assertAllowedLimaDownloadUrl(initialUrl, allowInsecureTestUrl, false, rawUrl);

  const { payload } = await downloadLimaPayloadWithRedirects(
    initialUrl,
    allowInsecureTestUrl,
    timeoutMs,
    rawUrl,
  );

  // Verify SHA-256 of downloaded .tar.gz BEFORE decompressing or extracting
  const actualDigestBuf = crypto.createHash('sha256').update(payload).digest();
  const actualSha256Hex = actualDigestBuf.toString('hex');

  if (
    actualDigestBuf.length !== expectedDigestBuf.length ||
    !crypto.timingSafeEqual(actualDigestBuf, expectedDigestBuf)
  ) {
    throw new Error(
      `Lima SHA-256 verification failed: expected ${effectiveSha256Lower}, got ${actualSha256Hex}. Aborting installation before extraction.`,
    );
  }

  const resolvedWorkDir = path.resolve(options.workDir);
  const extracted = await extractLimaTarGzToDir(payload, resolvedWorkDir, {
    platform,
  });

  const matchedTag = hasCustomDownloadUrl
    ? RELEASE_DOWNLOAD_TAG_REGEX.exec(initialUrl.pathname)?.[1]
    : undefined;
  const resolvedVersion = matchedTag ?? PINNED_LIMA_VERSION;

  return LimaInstallResultSchema.parse({
    installed: true,
    binaryPath: extracted.binaryPath,
    installRootDir: resolvedWorkDir,
    version: resolvedVersion,
    sha256: actualSha256Hex,
    bytesWritten: extracted.bytesWritten,
    installedAt: new Date().toISOString(),
  });
}
