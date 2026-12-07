import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as zlib from 'node:zlib';
import {
  MihomoInstallInfoSchema,
  MihomoInstallResultSchema,
  type MihomoInstallInfo,
  type MihomoInstallResult,
} from '@claudedeck/shared';

const gunzipAsync = promisify(zlib.gunzip);

export const MIHOMO_RELEASES_URL = 'https://github.com/MetaCubeX/mihomo/releases/latest';
export const FALLBACK_MIHOMO_VERSION = 'v1.19.10';
export const PINNED_MIHOMO_VERSION = 'v1.19.10';
export const MAX_MIHOMO_ZIP_ENTRIES = 4;

export interface PinnedMihomoReleaseSpec {
  version: string;
  platform: string;
  arch: string;
  assetName: string;
  downloadUrl: string;
  sha256: string;
}

interface PinnedReleaseTargetEntry {
  assetName: string;
  downloadUrl: string;
  sha256: string;
}

const PINNED_MIHOMO_RELEASE_TARGETS: Record<string, PinnedReleaseTargetEntry> = {
  'darwin:arm64': {
    assetName: 'mihomo-darwin-arm64-v1.19.10.gz',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-darwin-arm64-v1.19.10.gz',
    sha256: '3d4533130f2357f49cdb01e1b49f392cda2e2fe2e50b60bc72471e0ecf442259',
  },
  'darwin:x64': {
    assetName: 'mihomo-darwin-amd64-compatible-v1.19.10.gz',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-darwin-amd64-compatible-v1.19.10.gz',
    sha256: '8821b830a0ff533b170d7fff53df642f30844c60fba29bbbf695c85b0db3d271',
  },
  'linux:arm64': {
    assetName: 'mihomo-linux-arm64-v1.19.10.gz',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-linux-arm64-v1.19.10.gz',
    sha256: 'e6b0c36d1cef82eb75f7d4434c44383d8772814c06f4b786e84a02fa6cd2c40e',
  },
  'linux:x64': {
    assetName: 'mihomo-linux-amd64-compatible-v1.19.10.gz',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-linux-amd64-compatible-v1.19.10.gz',
    sha256: '5f974a790a40b64684a1e71a3a354aed2552a4c3f7fa32f9c9ee9d35e9f6afa3',
  },
  'win32:x64': {
    assetName: 'mihomo-windows-amd64-compatible-v1.19.10.zip',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-windows-amd64-compatible-v1.19.10.zip',
    sha256: '6ae922b2ced2b5845098eac03877804e8d2a65f24fa77331af5cc54de85d97d6',
  },
  'win32:arm64': {
    assetName: 'mihomo-windows-arm64-v1.19.10.zip',
    downloadUrl:
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-windows-arm64-v1.19.10.zip',
    sha256: 'd58e9edcab3d7e066f76a991ce524a778d0f4ebfbd48c66ed2c09031c8af36ed',
  },
};

export function resolvePinnedMihomoReleaseSpec(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PinnedMihomoReleaseSpec | null {
  const normalizedArch = arch.trim().toLowerCase();
  const canonicalArch =
    normalizedArch === 'x64' || normalizedArch === 'amd64'
      ? 'x64'
      : normalizedArch === 'arm64'
        ? 'arm64'
        : null;

  if (!canonicalArch) {
    return null;
  }

  const entry = PINNED_MIHOMO_RELEASE_TARGETS[`${platform}:${canonicalArch}`];
  if (!entry) {
    return null;
  }

  return {
    version: PINNED_MIHOMO_VERSION,
    platform,
    arch: normalizedArch,
    assetName: entry.assetName,
    downloadUrl: entry.downloadUrl,
    sha256: entry.sha256,
  };
}

export const ALLOWED_MIHOMO_DOWNLOAD_HOSTS: readonly string[] = [
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
];

const ALLOWED_INITIAL_GITHUB_HOST = 'github.com';
const ALLOWED_INITIAL_GITHUB_PATH_PREFIX = '/MetaCubeX/mihomo/releases/';
const ALLOWED_REDIRECT_CDN_HOSTS: ReadonlySet<string> = new Set([
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);
const ALLOWED_GITHUB_HOST_SET: ReadonlySet<string> = new Set(ALLOWED_MIHOMO_DOWNLOAD_HOSTS);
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
  0xfeedface, // MH_MAGIC
  0xcefaedfe, // MH_CIGAM
  0xbebafeca, // FAT_CIGAM
]);

export const MAX_MIHOMO_DOWNLOAD_BYTES = 80 * 1024 * 1024; // 80 MiB
export const MAX_MIHOMO_DECOMPRESSED_BYTES = 128 * 1024 * 1024; // 128 MiB
export const MAX_MIHOMO_REDIRECTS = 5;

const DEFAULT_DOWNLOAD_TIMEOUT_MS = 60_000;
const SHA256_HEX_REGEX = /^[0-9a-fA-F]{64}$/;

export interface GetMihomoInstallInfoOptions {
  workDir: string;
  binaryPath?: string | null;
  platform?: NodeJS.Platform;
  arch?: string;
}

export interface InstallMihomoBinaryOptions {
  workDir: string;
  downloadUrl?: string;
  /** Optional override for the GitHub latest-release redirect endpoint when downloadUrl is omitted. */
  releasesLatestUrl?: string;
  expectedSha256?: string; // 64-hex SHA-256 of the downloaded archive or binary
  usePinnedOfficialRelease?: boolean;
  platform?: NodeJS.Platform;
  arch?: string;
  timeoutMs?: number;
  /** Test-only override allowing local 127.0.0.1 HTTP fixture URL in unit tests; MUST default to false! */
  allowInsecureTestUrl?: boolean;
  /** Test-only override for the pinned official release download URL; honored ONLY when allowInsecureTestUrl === true. */
  pinnedDownloadUrlOverride?: string;
  /** Test-only override for the pinned official release SHA-256; honored ONLY when allowInsecureTestUrl === true. */
  pinnedSha256Override?: string;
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

function resolveRecommendedAssetName(platform: NodeJS.Platform, arch: string): string {
  const normalizedArch = arch.trim().toLowerCase();

  if (platform === 'darwin') {
    if (normalizedArch === 'arm64') return 'mihomo-darwin-arm64.gz';
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-darwin-amd64-compatible.gz';
    }
    return `mihomo-darwin-${normalizedArch}.gz`;
  }

  if (platform === 'linux') {
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-linux-amd64-compatible.gz';
    }
    if (normalizedArch === 'arm64') return 'mihomo-linux-arm64.gz';
    return `mihomo-linux-${normalizedArch}.gz`;
  }

  if (platform === 'win32') {
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-windows-amd64-compatible.zip';
    }
    if (normalizedArch === 'arm64') return 'mihomo-windows-arm64.zip';
    return `mihomo-windows-${normalizedArch}.zip`;
  }

  const mappedArch = normalizedArch === 'x64' ? 'amd64' : normalizedArch;
  return `mihomo-${platform}-${mappedArch}.gz`;
}

export function getMihomoInstallInfo(
  options: GetMihomoInstallInfoOptions,
): MihomoInstallInfo {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const targetInstallPath = path.join(
    options.workDir,
    'bin',
    platform === 'win32' ? 'mihomo.exe' : 'mihomo',
  );

  let resolvedBinaryPath: string | null = null;
  if (options.binaryPath !== undefined) {
    resolvedBinaryPath =
      typeof options.binaryPath === 'string' && options.binaryPath.trim().length > 0
        ? options.binaryPath.trim()
        : null;
  } else if (isExecutableBinarySync(targetInstallPath, platform)) {
    resolvedBinaryPath = targetInstallPath;
  }

  return MihomoInstallInfoSchema.parse({
    installed: resolvedBinaryPath !== null,
    binaryPath: resolvedBinaryPath,
    platform,
    arch,
    recommendedAssetName: resolveRecommendedAssetName(platform, arch),
    recommendedReleaseUrl: MIHOMO_RELEASES_URL,
    targetInstallPath,
    brewCommand: platform === 'darwin' ? 'brew install mihomo' : null,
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

function assertNotZipUrl(url: URL, platform: NodeJS.Platform): void {
  if (platform !== 'win32' && url.pathname.toLowerCase().endsWith('.zip')) {
    throw new Error(
      `ZIP archives are not supported on platform "${platform}"; supply a .gz archive or raw mihomo executable URL.`,
    );
  }
}

const RELEASE_TAG_LOCATION_RE =
  /\/releases\/tag\/(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z._-]+)?)(?:[/?#]|$)/;
const SAFE_RELEASE_TAG_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z._-]+)?$/;

export function buildVersionedMihomoAssetName(
  unversionedAssetName: string,
  tag: string,
): string {
  const cleanTag = tag.trim();
  if (!SAFE_RELEASE_TAG_RE.test(cleanTag) || segmentIsTraversal(cleanTag)) {
    throw new Error(`Invalid Mihomo release tag "${tag}".`);
  }
  const lower = unversionedAssetName.toLowerCase();
  for (const ext of ['.gz', '.zip', '.exe']) {
    if (lower.endsWith(ext)) {
      const stem = unversionedAssetName.slice(0, -ext.length);
      if (stem.endsWith(`-${cleanTag}`)) {
        return unversionedAssetName;
      }
      return `${stem}-${cleanTag}${unversionedAssetName.slice(-ext.length)}`;
    }
  }
  if (unversionedAssetName.endsWith(`-${cleanTag}`)) {
    return unversionedAssetName;
  }
  return `${unversionedAssetName}-${cleanTag}`;
}

export function resolveLatestMihomoReleaseTag(options?: {
  releasesUrl?: string;
  timeoutMs?: number;
  allowInsecureTestUrl?: boolean;
}): Promise<string> {
  const rawReleasesUrl = options?.releasesUrl?.trim() || MIHOMO_RELEASES_URL;
  const allowInsecureTestUrl = options?.allowInsecureTestUrl === true;
  const timeoutMs = options?.timeoutMs ?? 5_000;

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawReleasesUrl);
    assertAllowedMihomoDownloadUrl(parsedUrl, allowInsecureTestUrl, false, rawReleasesUrl);
  } catch {
    return Promise.resolve(FALLBACK_MIHOMO_VERSION);
  }

  return new Promise((resolve) => {
    const client = parsedUrl.protocol === 'https:' ? https : http;
    let settled = false;

    const finish = (tag: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(tag);
    };

    const req = client.request(
      parsedUrl,
      {
        method: 'HEAD',
        agent: false,
        headers: {
          'User-Agent': 'ClaudeDeck-Mihomo-Installer/0.1',
          Accept: '*/*',
          Connection: 'close',
        },
      },
      (res) => {
        res.resume();
        const statusCode = res.statusCode ?? 0;
        const location =
          typeof res.headers.location === 'string' ? res.headers.location.trim() : '';
        if (
          (statusCode === 301 ||
            statusCode === 302 ||
            statusCode === 303 ||
            statusCode === 307 ||
            statusCode === 308) &&
          location
        ) {
          const match = RELEASE_TAG_LOCATION_RE.exec(location);
          const candidateTag = match?.[1] ?? '';
          if (
            candidateTag &&
            SAFE_RELEASE_TAG_RE.test(candidateTag) &&
            !segmentIsTraversal(candidateTag)
          ) {
            finish(candidateTag);
            return;
          }
        }
        finish(FALLBACK_MIHOMO_VERSION);
      },
    );

    const timer = setTimeout(() => {
      req.destroy();
      finish(FALLBACK_MIHOMO_VERSION);
    }, Math.max(1, timeoutMs));

    req.on('error', () => {
      finish(FALLBACK_MIHOMO_VERSION);
    });

    req.end();
  });
}

export function assertAllowedMihomoDownloadUrl(
  url: URL,
  allowInsecureTestUrl: boolean,
  isRedirectHop: boolean,
  rawUrl?: string,
): void {
  if (url.username || url.password) {
    throw new Error('Mihomo download URL must not contain embedded credentials.');
  }

  const host = url.hostname.toLowerCase();

  if (!allowInsecureTestUrl) {
    if (url.protocol !== 'https:') {
      throw new Error(
        `Blocked insecure Mihomo download protocol "${url.protocol}". Only HTTPS GitHub release URLs are permitted.`,
      );
    }
    if (url.port && url.port !== '443') {
      throw new Error(
        `Blocked non-standard Mihomo download port "${url.port}". Only default HTTPS port 443 is permitted.`,
      );
    }

    if (!isRedirectHop) {
      if (host !== ALLOWED_INITIAL_GITHUB_HOST) {
        throw new Error(
          `Blocked Mihomo download host "${host}". Initial download URL must use https://github.com/MetaCubeX/mihomo/releases/... (CDN hosts are only permitted on redirect hops).`,
        );
      }
      if (hasDotPathSegment(url.pathname, rawUrl)) {
        throw new Error(
          `Blocked Mihomo download URL containing dot path segments in "${url.pathname}".`,
        );
      }
      if (
        !url.pathname.startsWith(ALLOWED_INITIAL_GITHUB_PATH_PREFIX) ||
        url.pathname.length <= ALLOWED_INITIAL_GITHUB_PATH_PREFIX.length
      ) {
        throw new Error(
          `Blocked Mihomo download path "${url.pathname}". Initial URL must start with https://github.com${ALLOWED_INITIAL_GITHUB_PATH_PREFIX}`,
        );
      }
      return;
    }

    if (host === ALLOWED_INITIAL_GITHUB_HOST) {
      if (hasDotPathSegment(url.pathname, rawUrl)) {
        throw new Error(
          `Blocked Mihomo redirect URL containing dot path segments in "${url.pathname}".`,
        );
      }
      if (
        !url.pathname.startsWith(ALLOWED_INITIAL_GITHUB_PATH_PREFIX) ||
        url.pathname.length <= ALLOWED_INITIAL_GITHUB_PATH_PREFIX.length
      ) {
        throw new Error(
          `Blocked Mihomo redirect path "${url.pathname}". Redirects on github.com must stay under ${ALLOWED_INITIAL_GITHUB_PATH_PREFIX}`,
        );
      }
      return;
    }

    if (ALLOWED_REDIRECT_CDN_HOSTS.has(host)) {
      if (hasDotPathSegment(url.pathname, rawUrl)) {
        throw new Error(
          `Blocked Mihomo redirect URL containing dot path segments in "${url.pathname}".`,
        );
      }
      return;
    }

    throw new Error(
      `Blocked Mihomo download host "${host}". Only official GitHub release hosts (${ALLOWED_MIHOMO_DOWNLOAD_HOSTS.join(', ')}) are permitted.`,
    );
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(`Unsupported Mihomo download protocol "${url.protocol}".`);
  }

  const isAllowedGitHub = url.protocol === 'https:' && ALLOWED_GITHUB_HOST_SET.has(host);
  const isLoopbackFixture = LOOPBACK_TEST_HOSTS.has(host);
  if (!isAllowedGitHub && !isLoopbackFixture) {
    throw new Error(
      `Blocked Mihomo download host "${host}" even in test mode. Only loopback test fixtures or official GitHub hosts are permitted.`,
    );
  }
}

export function isValidNativeExecutableMagic(
  buf: Buffer,
  platform: NodeJS.Platform,
): boolean {
  if (platform === 'win32') {
    return buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a;
  }
  if (platform === 'darwin') {
    return buf.length >= 4 && MACHO_MAGIC_NUMBERS.has(buf.readUInt32BE(0));
  }
  // Linux and other ELF-based Unix platforms
  return (
    buf.length >= 4 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46
  );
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
          'User-Agent': 'ClaudeDeck-Mihomo-Installer/0.1',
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
                `Mihomo download received HTTP ${statusCode} redirect without Location header.`,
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
              `Mihomo download failed with HTTP ${statusCode} from ${url.origin}${url.pathname}.`,
            ),
          );
          return;
        }

        const rawContentLength = res.headers['content-length'];
        if (typeof rawContentLength === 'string') {
          const declaredBytes = Number.parseInt(rawContentLength, 10);
          if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
            const err = new Error(
              `Mihomo download Content-Length (${declaredBytes} bytes) exceeds maximum allowed size of ${maxBytes} bytes.`,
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
              `Mihomo download exceeded maximum allowed size of ${maxBytes} bytes.`,
            );
            req.destroy(err);
            finish(err);
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (!res.complete) {
            finish(new Error('Mihomo download stream ended prematurely before completion.'));
            return;
          }
          finish(null, {
            kind: 'payload',
            statusCode,
            payload: Buffer.concat(chunks),
          });
        });

        res.on('aborted', () => {
          finish(new Error('Mihomo download was aborted by the remote server.'));
        });

        res.on('close', () => {
          if (!settled && !res.complete) {
            finish(new Error('Mihomo download stream closed prematurely before completion.'));
          }
        });

        res.on('error', (err) => {
          finish(err instanceof Error ? err : new Error(String(err)));
        });
      },
    );

    const effectiveTimeoutMs = Math.max(1, remainingTimeoutMs);
    const timer = setTimeout(() => {
      const err = new Error(`Mihomo download timed out after ${totalTimeoutMs}ms.`);
      req.destroy(err);
      finish(err);
    }, effectiveTimeoutMs);

    req.on('error', (err) => {
      finish(err instanceof Error ? err : new Error(String(err)));
    });

    req.end();
  });
}

async function downloadPayloadWithRedirects(
  initialUrl: URL,
  allowInsecureTestUrl: boolean,
  timeoutMs: number,
  platform: NodeJS.Platform,
  initialRawUrl?: string,
): Promise<{ payload: Buffer; finalUrl: URL }> {
  const deadlineMs = Date.now() + timeoutMs;
  let currentUrl = initialUrl;
  let currentRawUrl: string | undefined = initialRawUrl;

  for (let redirectCount = 0; redirectCount <= MAX_MIHOMO_REDIRECTS; redirectCount++) {
    const isRedirectHop = redirectCount > 0;
    assertAllowedMihomoDownloadUrl(currentUrl, allowInsecureTestUrl, isRedirectHop, currentRawUrl);
    assertNotZipUrl(currentUrl, platform);

    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Mihomo download timed out after ${timeoutMs}ms.`);
    }

    const outcome = await fetchSingleUrlWithCap(
      currentUrl,
      remainingMs,
      MAX_MIHOMO_DOWNLOAD_BYTES,
      timeoutMs,
    );

    if (outcome.kind === 'redirect') {
      if (redirectCount >= MAX_MIHOMO_REDIRECTS) {
        throw new Error(
          `Mihomo download exceeded maximum redirect limit (${MAX_MIHOMO_REDIRECTS}).`,
        );
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(outcome.location ?? '', currentUrl);
      } catch {
        throw new Error(`Mihomo download received malformed redirect URL "${outcome.location ?? ''}".`);
      }
      if (currentUrl.protocol === 'https:' && nextUrl.protocol === 'http:') {
        throw new Error(
          `Blocked insecure HTTPS to HTTP redirect downgrade from ${currentUrl.origin} to ${nextUrl.origin}.`,
        );
      }
      // Re-validate strict redirect-hop allowlist and reject .zip on non-win32 before following
      assertAllowedMihomoDownloadUrl(nextUrl, allowInsecureTestUrl, true, outcome.location);
      assertNotZipUrl(nextUrl, platform);
      currentUrl = nextUrl;
      currentRawUrl = outcome.location;
      continue;
    }

    const payload = outcome.payload;
    if (!payload || payload.length === 0) {
      throw new Error('Downloaded Mihomo archive or binary is empty.');
    }
    return { payload, finalUrl: currentUrl };
  }

  throw new Error(`Mihomo download exceeded maximum redirect limit (${MAX_MIHOMO_REDIRECTS}).`);
}

function isGzipMagic(buf: Buffer): boolean {
  return buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
}

function isZipMagic(buf: Buffer): boolean {
  return (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06))
  );
}

const CRC32_TABLE: Uint32Array = (() => {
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

function computeCrc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i]!;
    crc = CRC32_TABLE[(crc ^ byte) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function isAllowedCompanionZipEntry(baseName: string): boolean {
  const lower = baseName.toLowerCase();
  return (
    lower === 'license' ||
    lower.startsWith('license.') ||
    lower === 'readme' ||
    lower.startsWith('readme.') ||
    lower === 'copying' ||
    lower.startsWith('copying.') ||
    lower === 'notice' ||
    lower.startsWith('notice.')
  );
}

function validateSafeZipEntryPath(entryName: string): { isDirectory: boolean; baseName: string } {
  if (!entryName || entryName.length > 255 || entryName.includes('\0')) {
    throw new Error('Invalid or empty entry filename in Mihomo .zip archive.');
  }
  for (let i = 0; i < entryName.length; i++) {
    const code = entryName.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`Unsafe control character in Mihomo .zip entry "${entryName}".`);
    }
  }
  if (
    entryName.startsWith('/') ||
    entryName.includes('\\') ||
    entryName.includes(':')
  ) {
    throw new Error(`Blocked unsafe path in Mihomo .zip entry "${entryName}".`);
  }

  const isDirectory = entryName.endsWith('/');
  const trimmed = isDirectory ? entryName.slice(0, -1) : entryName;
  if (!trimmed) {
    throw new Error(`Invalid directory entry "${entryName}" in Mihomo .zip archive.`);
  }
  const segments = trimmed.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Blocked path traversal in Mihomo .zip entry "${entryName}".`);
    }
  }
  return {
    isDirectory,
    baseName: segments[segments.length - 1]!,
  };
}

interface ZipCentralDirectoryEntry {
  fileName: string;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

export function extractExecutableFromZipBuffer(zipBuf: Buffer): Buffer {
  const ZIP_EOCD_SIG = 0x06054b50;
  const ZIP_CD_SIG = 0x02014b50;
  const ZIP_LOCAL_SIG = 0x04034b50;

  if (zipBuf.length < 22) {
    throw new Error('Failed to extract Mihomo .zip archive: archive is truncated (< 22 bytes).');
  }

  const minEocdOffset = Math.max(0, zipBuf.length - 22 - 0xffff);
  let eocdOffset = -1;
  for (let pos = zipBuf.length - 22; pos >= minEocdOffset; pos--) {
    if (zipBuf.readUInt32LE(pos) === ZIP_EOCD_SIG) {
      const commentLen = zipBuf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === zipBuf.length) {
        eocdOffset = pos;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: End of Central Directory (EOCD) record not found.',
    );
  }

  const diskNumber = zipBuf.readUInt16LE(eocdOffset + 4);
  const cdStartDisk = zipBuf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = zipBuf.readUInt16LE(eocdOffset + 8);
  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  if (diskNumber !== 0 || cdStartDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new Error('Failed to extract Mihomo .zip archive: multi-disk archives are not supported.');
  }
  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new Error('Failed to extract Mihomo .zip archive: ZIP64 archives are not supported.');
  }
  if (totalEntries === 0 || totalEntries > MAX_MIHOMO_ZIP_ENTRIES) {
    throw new Error(
      `Failed to extract Mihomo .zip archive: archive contains ${totalEntries} entries (expected 1..${MAX_MIHOMO_ZIP_ENTRIES}).`,
    );
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: Central Directory bounds exceed archive size.',
    );
  }

  const exeEntries: ZipCentralDirectoryEntry[] = [];
  let cursor = cdOffset;
  const cdEnd = cdOffset + cdSize;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdEnd || zipBuf.readUInt32LE(cursor) !== ZIP_CD_SIG) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: corrupted Central Directory file header.',
      );
    }

    const versionMadeBy = zipBuf.readUInt16LE(cursor + 4);
    const flags = zipBuf.readUInt16LE(cursor + 8);
    const compressionMethod = zipBuf.readUInt16LE(cursor + 10);
    const crc32 = zipBuf.readUInt32LE(cursor + 16);
    const compressedSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuf.readUInt32LE(cursor + 24);
    const fileNameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraFieldLen = zipBuf.readUInt16LE(cursor + 30);
    const fileCommentLen = zipBuf.readUInt16LE(cursor + 32);
    const diskNumStart = zipBuf.readUInt16LE(cursor + 34);
    const externalAttrs = zipBuf.readUInt32LE(cursor + 38);
    const localHeaderOffset = zipBuf.readUInt32LE(cursor + 42);

    const nextCursor = cursor + 46 + fileNameLen + extraFieldLen + fileCommentLen;
    if (nextCursor > cdEnd) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: Central Directory entry exceeds directory size.',
      );
    }
    if (diskNumStart !== 0) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: multi-disk entry is not supported.',
      );
    }
    // Bit 0: traditional encryption; Bit 6: strong encryption
    if ((flags & 0x0001) !== 0 || (flags & 0x0040) !== 0) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: encrypted ZIP entries are not supported.',
      );
    }
    if (compressionMethod !== 0 && compressionMethod !== 8) {
      throw new Error(
        `Failed to extract Mihomo .zip archive: unsupported compression method ${compressionMethod}.`,
      );
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff) {
      throw new Error('Failed to extract Mihomo .zip archive: ZIP64 entry sizes are not supported.');
    }
    if (uncompressedSize > MAX_MIHOMO_DECOMPRESSED_BYTES) {
      throw new Error(
        `Failed to extract Mihomo .zip archive: declared uncompressed size (${uncompressedSize} bytes) exceeds maximum allowed ${MAX_MIHOMO_DECOMPRESSED_BYTES} bytes.`,
      );
    }

    // Reject POSIX symbolic links (S_IFLNK = 0o120000) and Windows reparse points (0x0400)
    const unixModeType = (externalAttrs >>> 16) & 0o170000;
    const creatorHostOs = (versionMadeBy >>> 8) & 0xff;
    if (unixModeType === 0o120000) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: symbolic link entries are forbidden.',
      );
    }
    if ((creatorHostOs === 0 || creatorHostOs === 10) && (externalAttrs & 0x0400) !== 0) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: Windows reparse-point/symlink entries are forbidden.',
      );
    }

    const fileName = zipBuf.subarray(cursor + 46, cursor + 46 + fileNameLen).toString('utf8');
    const { isDirectory, baseName } = validateSafeZipEntryPath(fileName);

    if (isDirectory) {
      if (uncompressedSize !== 0) {
        throw new Error(
          `Failed to extract Mihomo .zip archive: directory entry "${fileName}" has non-zero payload.`,
        );
      }
    } else if (baseName.toLowerCase().endsWith('.exe')) {
      exeEntries.push({
        fileName,
        compressionMethod,
        crc32,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
      });
    } else if (!isAllowedCompanionZipEntry(baseName)) {
      throw new Error(
        `Failed to extract Mihomo .zip archive: unexpected non-executable entry "${fileName}".`,
      );
    }

    cursor = nextCursor;
  }

  if (cursor !== cdEnd) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: Central Directory length mismatch.',
    );
  }
  if (exeEntries.length !== 1) {
    throw new Error(
      `Failed to extract Mihomo .zip archive: expected exactly 1 .exe entry, found ${exeEntries.length}.`,
    );
  }

  const targetEntry = exeEntries[0]!;
  if (
    targetEntry.localHeaderOffset + 30 > cdOffset ||
    zipBuf.readUInt32LE(targetEntry.localHeaderOffset) !== ZIP_LOCAL_SIG
  ) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: invalid Local File Header signature or offset.',
    );
  }

  const localFlags = zipBuf.readUInt16LE(targetEntry.localHeaderOffset + 6);
  const localMethod = zipBuf.readUInt16LE(targetEntry.localHeaderOffset + 8);
  const localNameLen = zipBuf.readUInt16LE(targetEntry.localHeaderOffset + 26);
  const localExtraLen = zipBuf.readUInt16LE(targetEntry.localHeaderOffset + 28);

  if ((localFlags & 0x0001) !== 0 || (localFlags & 0x0040) !== 0) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: Local File Header marks entry as encrypted.',
    );
  }
  if (localMethod !== targetEntry.compressionMethod) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: Local File Header compression method mismatch.',
    );
  }

  const localFileName = zipBuf
    .subarray(
      targetEntry.localHeaderOffset + 30,
      targetEntry.localHeaderOffset + 30 + localNameLen,
    )
    .toString('utf8');
  validateSafeZipEntryPath(localFileName);

  const dataStart = targetEntry.localHeaderOffset + 30 + localNameLen + localExtraLen;
  const dataEnd = dataStart + targetEntry.compressedSize;
  if (dataStart > dataEnd || dataEnd > cdOffset) {
    throw new Error(
      'Failed to extract Mihomo .zip archive: compressed entry data exceeds archive bounds.',
    );
  }

  const compressedSlice = zipBuf.subarray(dataStart, dataEnd);
  let extracted: Buffer;

  if (targetEntry.compressionMethod === 0) {
    if (targetEntry.compressedSize !== targetEntry.uncompressedSize) {
      throw new Error(
        'Failed to extract Mihomo .zip archive: stored entry compressed/uncompressed size mismatch.',
      );
    }
    if (compressedSlice.length > MAX_MIHOMO_DECOMPRESSED_BYTES) {
      throw new Error(
        `Failed to extract Mihomo .zip archive: stored entry exceeds ${MAX_MIHOMO_DECOMPRESSED_BYTES} bytes.`,
      );
    }
    extracted = Buffer.from(compressedSlice);
  } else {
    try {
      extracted = zlib.inflateRawSync(compressedSlice, {
        maxOutputLength: MAX_MIHOMO_DECOMPRESSED_BYTES,
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to decompress Mihomo .zip deflate stream: ${detail}`);
    }
  }

  if (extracted.length > MAX_MIHOMO_DECOMPRESSED_BYTES) {
    throw new Error(
      `Failed to extract Mihomo .zip archive: inflated binary exceeds ${MAX_MIHOMO_DECOMPRESSED_BYTES} bytes.`,
    );
  }
  if (extracted.length !== targetEntry.uncompressedSize) {
    throw new Error(
      `Failed to extract Mihomo .zip archive: inflated size (${extracted.length}) did not match declared size (${targetEntry.uncompressedSize}).`,
    );
  }
  const actualCrc32 = computeCrc32(extracted);
  if (actualCrc32 !== targetEntry.crc32) {
    throw new Error(
      `Failed to extract Mihomo .zip archive: CRC-32 mismatch (expected 0x${targetEntry.crc32.toString(16)}, got 0x${actualCrc32.toString(16)}).`,
    );
  }

  return extracted;
}

/**
 * Downloads, verifies (SHA-256 via timing-safe comparison), optionally decompresses (`.gz` with
 * 128 MiB bomb protection), and atomically installs the Mihomo binary to `<workDir>/bin/mihomo`
 * (or `mihomo.exe` on win32) with executable permissions (`0o755`).
 */
export async function installMihomoBinary(
  options: InstallMihomoBinaryOptions,
): Promise<MihomoInstallResult> {
  if (!options.workDir || options.workDir.trim() === '') {
    throw new Error('installMihomoBinary requires a non-empty workDir.');
  }

  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const allowInsecureTestUrl = options.allowInsecureTestUrl === true;
  const usePinnedOfficialRelease = options.usePinnedOfficialRelease === true;
  const timeoutMs = options.timeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`Invalid timeoutMs "${String(timeoutMs)}"; must be a positive number.`);
  }

  if (!allowInsecureTestUrl) {
    if (options.pinnedDownloadUrlOverride !== undefined) {
      throw new Error(
        'pinnedDownloadUrlOverride is only permitted when allowInsecureTestUrl is true.',
      );
    }
    if (options.pinnedSha256Override !== undefined) {
      throw new Error(
        'pinnedSha256Override is only permitted when allowInsecureTestUrl is true.',
      );
    }
  }

  const hasCustomDownloadUrl = options.downloadUrl !== undefined;
  if (
    usePinnedOfficialRelease &&
    hasCustomDownloadUrl &&
    options.downloadUrl!.trim().length > 0 &&
    (options.expectedSha256 === undefined || options.expectedSha256.trim().length === 0)
  ) {
    throw new Error(
      'Cannot combine custom downloadUrl with usePinnedOfficialRelease without an explicit expectedSha256.',
    );
  }

  let expectedDigestBuf: Buffer | null = null;
  let expectedSha256Lower: string | null = null;
  if (options.expectedSha256 !== undefined) {
    const trimmedSha = options.expectedSha256.trim();
    if (!SHA256_HEX_REGEX.test(trimmedSha)) {
      throw new Error(
        'Invalid expectedSha256: must be a 64-character hexadecimal SHA-256 digest.',
      );
    }
    expectedSha256Lower = trimmedSha.toLowerCase();
    expectedDigestBuf = Buffer.from(expectedSha256Lower, 'hex');
  }

  const overallDeadlineMs = Date.now() + timeoutMs;
  let rawUrl: string;
  if (hasCustomDownloadUrl) {
    rawUrl = options.downloadUrl!.trim();
    if (!rawUrl) {
      throw new Error('downloadUrl cannot be empty.');
    }
  } else if (usePinnedOfficialRelease) {
    const pinned = resolvePinnedMihomoReleaseSpec(platform, arch);
    if (pinned === null) {
      throw new Error(
        `No pinned official Mihomo release is configured for platform "${platform}" and arch "${arch}".`,
      );
    }
    if (allowInsecureTestUrl && options.pinnedDownloadUrlOverride !== undefined) {
      const trimmedOverride = options.pinnedDownloadUrlOverride.trim();
      if (!trimmedOverride) {
        throw new Error('pinnedDownloadUrlOverride cannot be empty.');
      }
      rawUrl = trimmedOverride;
    } else {
      rawUrl = pinned.downloadUrl;
    }

    if (expectedDigestBuf === null) {
      let pinnedShaHex = pinned.sha256;
      if (allowInsecureTestUrl && options.pinnedSha256Override !== undefined) {
        const trimmedShaOverride = options.pinnedSha256Override.trim();
        if (!SHA256_HEX_REGEX.test(trimmedShaOverride)) {
          throw new Error(
            'Invalid pinnedSha256Override: must be a 64-character hexadecimal SHA-256 digest.',
          );
        }
        pinnedShaHex = trimmedShaOverride;
      }
      expectedSha256Lower = pinnedShaHex.toLowerCase();
      expectedDigestBuf = Buffer.from(expectedSha256Lower, 'hex');
    }
  } else {
    if (!allowInsecureTestUrl && expectedDigestBuf === null) {
      throw new Error(
        'Mihomo binary installation requires a non-empty 64-character hexadecimal expectedSha256 digest.',
      );
    }
    const releasesLatestUrl = options.releasesLatestUrl?.trim() || MIHOMO_RELEASES_URL;
    let parsedReleasesUrl: URL;
    try {
      parsedReleasesUrl = new URL(releasesLatestUrl);
    } catch {
      throw new Error(`Invalid Mihomo releasesLatestUrl "${releasesLatestUrl}".`);
    }
    assertAllowedMihomoDownloadUrl(
      parsedReleasesUrl,
      allowInsecureTestUrl,
      false,
      releasesLatestUrl,
    );

    const tagLookupBudgetMs = Math.max(1, Math.min(5_000, Math.floor(timeoutMs / 2) || timeoutMs));
    const resolvedTag = await resolveLatestMihomoReleaseTag({
      releasesUrl: releasesLatestUrl,
      timeoutMs: tagLookupBudgetMs,
      allowInsecureTestUrl,
    });
    const unversionedAssetName = resolveRecommendedAssetName(platform, arch);
    const versionedAssetName = buildVersionedMihomoAssetName(unversionedAssetName, resolvedTag);
    const releasesPathMarker = '/releases/';
    const markerIdx = parsedReleasesUrl.pathname.indexOf(releasesPathMarker);
    const releasesBaseUrl =
      markerIdx !== -1
        ? `${parsedReleasesUrl.origin}${parsedReleasesUrl.pathname.slice(0, markerIdx + '/releases'.length)}`
        : releasesLatestUrl.replace(/\/+$/, '');
    rawUrl = `${releasesBaseUrl}/download/${resolvedTag}/${versionedAssetName}`;
  }

  let initialUrl: URL;
  try {
    initialUrl = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid Mihomo download URL "${rawUrl}".`);
  }

  assertAllowedMihomoDownloadUrl(initialUrl, allowInsecureTestUrl, false, rawUrl);
  assertNotZipUrl(initialUrl, platform);

  if (!allowInsecureTestUrl && expectedDigestBuf === null) {
    throw new Error(
      'Mihomo binary installation requires a non-empty 64-character hexadecimal expectedSha256 digest.',
    );
  }

  const remainingDownloadTimeoutMs = Math.max(1, overallDeadlineMs - Date.now());
  const { payload, finalUrl } = await downloadPayloadWithRedirects(
    initialUrl,
    allowInsecureTestUrl,
    remainingDownloadTimeoutMs,
    platform,
    rawUrl,
  );

  // Verify SHA-256 of downloaded payload using constant-time comparison before touching disk
  const actualDigestBuf = crypto.createHash('sha256').update(payload).digest();
  const actualSha256Hex = actualDigestBuf.toString('hex');

  if (expectedDigestBuf !== null && expectedSha256Lower !== null) {
    if (
      actualDigestBuf.length !== expectedDigestBuf.length ||
      !crypto.timingSafeEqual(actualDigestBuf, expectedDigestBuf)
    ) {
      throw new Error(
        `Mihomo SHA-256 verification failed: expected ${expectedSha256Lower}, got ${actualSha256Hex}. Aborting installation without modifying target binary.`,
      );
    }
  }

  const initialPathLower = initialUrl.pathname.toLowerCase();
  const finalPathLower = finalUrl.pathname.toLowerCase();
  const looksLikeZip =
    initialPathLower.endsWith('.zip') || finalPathLower.endsWith('.zip') || isZipMagic(payload);
  if (looksLikeZip && platform !== 'win32') {
    throw new Error(
      `ZIP archives are not supported on platform "${platform}"; supply a .gz archive or raw mihomo executable URL.`,
    );
  }

  const looksLikeGzip =
    !looksLikeZip &&
    (initialPathLower.endsWith('.gz') || finalPathLower.endsWith('.gz') || isGzipMagic(payload));

  let binaryBytes: Buffer;
  if (looksLikeZip) {
    binaryBytes = extractExecutableFromZipBuffer(payload);
  } else if (looksLikeGzip) {
    try {
      binaryBytes = await gunzipAsync(payload, {
        maxOutputLength: MAX_MIHOMO_DECOMPRESSED_BYTES,
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to decompress Mihomo .gz archive: ${detail}`);
    }
  } else {
    binaryBytes = payload;
  }

  if (binaryBytes.length === 0) {
    throw new Error('Decompressed Mihomo binary is empty.');
  }

  if (!isValidNativeExecutableMagic(binaryBytes, platform)) {
    throw new Error(
      `Downloaded Mihomo payload failed native executable magic-byte verification for platform "${platform}".`,
    );
  }

  const resolvedWorkDir = path.resolve(options.workDir);
  const binDir = path.join(resolvedWorkDir, 'bin');
  const targetInstallPath = path.join(binDir, platform === 'win32' ? 'mihomo.exe' : 'mihomo');

  await fs.promises.mkdir(binDir, { recursive: true, mode: 0o700 });

  const tmpFileName = `.mihomo.tmp-${crypto.randomBytes(8).toString('hex')}`;
  const tmpPath = path.join(binDir, tmpFileName);

  try {
    await fs.promises.writeFile(tmpPath, binaryBytes, { mode: 0o755, flag: 'wx' });
    if (platform !== 'win32') {
      await fs.promises.chmod(tmpPath, 0o755);
    }
    await fs.promises.rename(tmpPath, targetInstallPath);
  } catch (err) {
    try {
      await fs.promises.rm(tmpPath, { force: true });
    } catch {
      // ignore cleanup error
    }
    throw err;
  }

  return MihomoInstallResultSchema.parse({
    installed: true,
    binaryPath: targetInstallPath,
    sha256: actualSha256Hex,
    bytesWritten: binaryBytes.length,
    installedAt: new Date().toISOString(),
  });
}
