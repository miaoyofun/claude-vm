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
  expectedSha256?: string; // 64-hex SHA-256 of the downloaded archive or binary
  platform?: NodeJS.Platform;
  arch?: string;
  timeoutMs?: number;
  /** Test-only override allowing local 127.0.0.1 HTTP fixture URL in unit tests; MUST default to false! */
  allowInsecureTestUrl?: boolean;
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

function assertNotZipUrl(url: URL): void {
  if (url.pathname.toLowerCase().endsWith('.zip')) {
    throw new Error(
      'ZIP archives are not supported by installMihomoBinary; supply a .gz archive or raw mihomo executable URL.',
    );
  }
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
  initialRawUrl?: string,
): Promise<{ payload: Buffer; finalUrl: URL }> {
  const deadlineMs = Date.now() + timeoutMs;
  let currentUrl = initialUrl;
  let currentRawUrl: string | undefined = initialRawUrl;

  for (let redirectCount = 0; redirectCount <= MAX_MIHOMO_REDIRECTS; redirectCount++) {
    const isRedirectHop = redirectCount > 0;
    assertAllowedMihomoDownloadUrl(currentUrl, allowInsecureTestUrl, isRedirectHop, currentRawUrl);
    assertNotZipUrl(currentUrl);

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
      // Re-validate strict redirect-hop allowlist and reject .zip before following
      assertAllowedMihomoDownloadUrl(nextUrl, allowInsecureTestUrl, true, outcome.location);
      assertNotZipUrl(nextUrl);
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
    buf[2] === 0x03 &&
    buf[3] === 0x04
  );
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
  const timeoutMs = options.timeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`Invalid timeoutMs "${String(timeoutMs)}"; must be a positive number.`);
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

  const hasCustomDownloadUrl = options.downloadUrl !== undefined;
  let rawUrl: string;
  if (hasCustomDownloadUrl) {
    rawUrl = options.downloadUrl!.trim();
    if (!rawUrl) {
      throw new Error('downloadUrl cannot be empty.');
    }
  } else {
    const assetName = resolveRecommendedAssetName(platform, arch);
    rawUrl = `${MIHOMO_RELEASES_URL}/download/${assetName}`;
  }

  let initialUrl: URL;
  try {
    initialUrl = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid Mihomo download URL "${rawUrl}".`);
  }

  assertAllowedMihomoDownloadUrl(initialUrl, allowInsecureTestUrl, false, rawUrl);
  assertNotZipUrl(initialUrl);

  if (!allowInsecureTestUrl && expectedDigestBuf === null) {
    throw new Error(
      'Mihomo binary installation requires a non-empty 64-character hexadecimal expectedSha256 digest.',
    );
  }

  const { payload, finalUrl } = await downloadPayloadWithRedirects(
    initialUrl,
    allowInsecureTestUrl,
    timeoutMs,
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
  if (looksLikeZip) {
    throw new Error(
      'ZIP archives are not supported by installMihomoBinary; supply a .gz archive or raw mihomo executable URL.',
    );
  }

  const looksLikeGzip =
    initialPathLower.endsWith('.gz') || finalPathLower.endsWith('.gz') || isGzipMagic(payload);

  let binaryBytes: Buffer;
  if (looksLikeGzip) {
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
