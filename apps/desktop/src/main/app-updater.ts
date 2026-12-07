import { execFile as nodeExecFile, spawn as nodeSpawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AppUpdateStatus, InstallAppUpdateResult } from '@claudedeck/shared';

export const GITHUB_LATEST_RELEASE_API =
  'https://api.github.com/repos/miaoyofun/claude-vm/releases/latest';

export const ALLOWED_UPDATE_HOSTS: ReadonlySet<string> = new Set([
  'api.github.com',
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

export const MAX_UPDATE_REDIRECTS = 5;
export const MAX_UPDATE_DOWNLOAD_BYTES = 300 * 1024 * 1024; // 300 MiB
export const UPDATE_CHECK_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const METADATA_FETCH_TIMEOUT_MS = 30_000;
export const BINARY_DOWNLOAD_TIMEOUT_MS = 300_000;
export const DEFAULT_MACOS_APP_BUNDLE_PATH = '/Applications/Claude-VM.app';
const SHA256_SUMS_ASSET_NAME = 'SHA256SUMS.txt';
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;
const SAFE_VERSION_RE = /^[0-9A-Za-z._-]+$/;

export interface UpdaterCommandResult {
  stdout: string;
  stderr: string;
}

export type UpdaterCommandRunner = (
  file: string,
  args: readonly string[],
  options?: { timeoutMs?: number; env?: NodeJS.ProcessEnv },
) => Promise<UpdaterCommandResult>;

export type DetachedInstallerSpawner = (
  executablePath: string,
  args: readonly string[],
) => Promise<void> | void;

export interface AppUpdaterServiceOptions {
  currentVersion: string;
  platform?: NodeJS.Platform;
  arch?: string;
  env?: NodeJS.ProcessEnv;
  darwinAppPath?: string;
  stagingParentDir?: string;
  cacheTtlMs?: number;
  now?: () => number;
  fetchImpl?: typeof fetch;
  execCommand?: UpdaterCommandRunner;
  spawnDetached?: DetachedInstallerSpawner;
  onScheduleRelaunch?: () => void;
  checkPathWritable?: (targetPath: string) => boolean;
}

interface GithubReleaseAssetPayload {
  name?: unknown;
  browser_download_url?: unknown;
}

interface GithubReleasePayload {
  tag_name?: unknown;
  body?: unknown;
  html_url?: unknown;
  draft?: unknown;
  assets?: unknown;
}

function parseSemverTriplet(raw: string): [number, number, number] | null {
  const cleaned = raw.trim().replace(/^[vV]/, '');
  const core = cleaned.split('+')[0]!.split('-')[0]!;
  const match = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(core);
  if (!match) {
    return null;
  }
  const major = Number.parseInt(match[1]!, 10);
  const minor = match[2] !== undefined ? Number.parseInt(match[2], 10) : 0;
  const patch = match[3] !== undefined ? Number.parseInt(match[3], 10) : 0;
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  return [major, minor, patch];
}

/**
 * Numeric major.minor.patch comparison ignoring leading `v` and pre-release/build suffixes.
 * Returns `-1` when `current < latest`, `0` when equal (or unparseable), and `1` when `current > latest`.
 */
export function compareSemver(current: string, latest: string): number {
  const cur = parseSemverTriplet(current);
  const lat = parseSemverTriplet(latest);
  if (!cur || !lat) {
    return 0;
  }
  for (let i = 0; i < 3; i += 1) {
    if (cur[i]! < lat[i]!) return -1;
    if (cur[i]! > lat[i]!) return 1;
  }
  return 0;
}

export function normalizeReleaseVersion(rawTag: string): string | null {
  const normalized = rawTag.trim().replace(/^[vV]/, '');
  if (!normalized || !SAFE_VERSION_RE.test(normalized) || !parseSemverTriplet(normalized)) {
    return null;
  }
  return normalized;
}

export function resolveExpectedReleaseAssetName(
  version: string,
  platform: NodeJS.Platform,
  arch: string,
): string | null {
  const ver = normalizeReleaseVersion(version);
  if (!ver) {
    return null;
  }
  if (platform === 'darwin') {
    if (arch === 'arm64') return `Claude-VM-${ver}-macOS-arm64.dmg`;
    if (arch === 'x64') return `Claude-VM-${ver}-macOS-x64.dmg`;
    return null;
  }
  if (platform === 'win32') {
    if (arch === 'x64') return `Claude-VM-${ver}-Windows-x64-Setup.exe`;
    return null;
  }
  if (platform === 'linux') {
    if (arch === 'x64') return `Claude-VM-${ver}-Linux-x64.AppImage`;
    if (arch === 'arm64') return `Claude-VM-${ver}-Linux-arm64.AppImage`;
    return null;
  }
  return null;
}

export function resolveCandidateReleaseAssetNames(
  version: string,
  platform: NodeJS.Platform,
  arch: string,
): string[] {
  const primary = resolveExpectedReleaseAssetName(version, platform, arch);
  if (!primary) {
    return [];
  }
  const ver = normalizeReleaseVersion(version)!;
  if (platform === 'linux' && (arch === 'x64' || arch === 'arm64')) {
    return [
      primary,
      `Claude-VM-${ver}-Linux-${arch}.deb`,
      `Claude-VM-${ver}-Linux-${arch}.tar.gz`,
    ];
  }
  return [primary];
}

export function parseSha256SumsText(content: string): Map<string, string> {
  const map = new Map<string, string>();
  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?([^\r\n]+)$/.exec(line);
    if (!match) {
      continue;
    }
    const digest = match[1]!.toLowerCase();
    const rawName = match[2]!.trim().replace(/^\.\//, '');
    if (
      !rawName ||
      rawName.includes('/') ||
      rawName.includes('\\') ||
      rawName.includes('..') ||
      rawName.includes('\0')
    ) {
      continue;
    }
    map.set(rawName, digest);
  }
  return map;
}

export function assertAllowedUpdateUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid update URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Update URL must use HTTPS (got ${parsed.protocol}).`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Update URL must not embed credentials.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_UPDATE_HOSTS.has(host)) {
    throw new Error(`Update host "${host}" is not in the strict GitHub release allowlist.`);
  }
  return parsed;
}

function defaultExecCommand(
  file: string,
  args: readonly string[],
  options?: { timeoutMs?: number; env?: NodeJS.ProcessEnv },
): Promise<UpdaterCommandResult> {
  return new Promise((resolve, reject) => {
    nodeExecFile(
      file,
      [...args],
      {
        timeout: options?.timeoutMs ?? 120_000,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
        env: options?.env ?? {
          PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
          LANG: 'en_US.UTF-8',
          LC_ALL: 'en_US.UTF-8',
        },
      },
      (error, stdout, stderr) => {
        if (error) {
          const detail = (stderr || stdout || error.message).trim();
          reject(new Error(`${file} failed: ${detail}`));
          return;
        }
        resolve({ stdout, stderr });
      },
    );
  });
}

function defaultSpawnDetached(executablePath: string, args: readonly string[]): void {
  const child = nodeSpawn(executablePath, [...args], {
    detached: true,
    stdio: 'ignore',
    windowsHide: false,
  });
  child.unref();
}

function defaultCheckPathWritable(targetPath: string): boolean {
  try {
    fs.accessSync(targetPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function readFilePrefixBytes(filePath: string, byteCount: number): Buffer {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(byteCount);
    const bytesRead = fs.readSync(fd, buf, 0, byteCount, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  return crypto.timingSafeEqual(bufA, bufB);
}

export class AppUpdaterService {
  private readonly currentVersion: string;
  private readonly platform: NodeJS.Platform;
  private readonly arch: string;
  private readonly env: NodeJS.ProcessEnv;
  private readonly darwinAppPath: string;
  private readonly stagingParentDir: string;
  private readonly cacheTtlMs: number;
  private readonly nowFn: () => number;
  private readonly fetchImpl: typeof fetch;
  private readonly execCommand: UpdaterCommandRunner;
  private readonly spawnDetached: DetachedInstallerSpawner;
  private readonly onScheduleRelaunch?: () => void;
  private readonly checkPathWritable: (targetPath: string) => boolean;

  private cachedStatus: { status: AppUpdateStatus; cachedAtMs: number } | null = null;
  private lastCompletedInstall: InstallAppUpdateResult | null = null;
  private installInFlight = false;

  constructor(options: AppUpdaterServiceOptions) {
    this.currentVersion = options.currentVersion;
    this.platform = options.platform ?? process.platform;
    this.arch = options.arch ?? process.arch;
    this.env = options.env ?? process.env;
    this.darwinAppPath = options.darwinAppPath ?? DEFAULT_MACOS_APP_BUNDLE_PATH;
    this.stagingParentDir = options.stagingParentDir ?? os.tmpdir();
    this.cacheTtlMs = options.cacheTtlMs ?? UPDATE_CHECK_CACHE_TTL_MS;
    this.nowFn = options.now ?? (() => Date.now());
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.execCommand = options.execCommand ?? defaultExecCommand;
    this.spawnDetached = options.spawnDetached ?? defaultSpawnDetached;
    this.onScheduleRelaunch = options.onScheduleRelaunch;
    this.checkPathWritable = options.checkPathWritable ?? defaultCheckPathWritable;
  }

  public computeCanAutoInstall(): boolean {
    if (this.platform === 'darwin') {
      const parentDir = path.dirname(this.darwinAppPath);
      if (!this.checkPathWritable(parentDir)) {
        return false;
      }
      if (fs.existsSync(this.darwinAppPath) && !this.checkPathWritable(this.darwinAppPath)) {
        return false;
      }
      return true;
    }
    if (this.platform === 'win32') {
      return true;
    }
    if (this.platform === 'linux') {
      const appImage = this.env.APPIMAGE?.trim();
      if (!appImage || !path.isAbsolute(appImage)) {
        return false;
      }
      const parentDir = path.dirname(appImage);
      if (!this.checkPathWritable(parentDir)) {
        return false;
      }
      if (fs.existsSync(appImage) && !this.checkPathWritable(appImage)) {
        return false;
      }
      return true;
    }
    return false;
  }

  private async fetchAllowlisted(
    initialUrl: string,
    acceptHeader = 'application/octet-stream',
    timeoutMs = METADATA_FETCH_TIMEOUT_MS,
    existingSignal?: AbortSignal,
  ): Promise<Response> {
    let currentUrl = assertAllowedUpdateUrl(initialUrl);
    const signal = existingSignal ?? AbortSignal.timeout(timeoutMs);
    for (let redirects = 0; redirects <= MAX_UPDATE_REDIRECTS; redirects += 1) {
      const response = await this.fetchImpl(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal,
        headers: {
          Accept: acceptHeader,
          'User-Agent': `Claude-VM-Updater/${this.currentVersion}`,
        },
      });

      if (
        response.status === 301 ||
        response.status === 302 ||
        response.status === 303 ||
        response.status === 307 ||
        response.status === 308
      ) {
        if (redirects === MAX_UPDATE_REDIRECTS) {
          throw new Error(`Update download exceeded maximum redirect limit (${MAX_UPDATE_REDIRECTS}).`);
        }
        const location = response.headers.get('location');
        if (!location) {
          throw new Error(`Redirect response (${response.status}) missing Location header.`);
        }
        const resolved = new URL(location, currentUrl).toString();
        currentUrl = assertAllowedUpdateUrl(resolved);
        continue;
      }

      if (!response.ok) {
        throw new Error(`Update request failed (${response.status} ${response.statusText || ''}).`.trim());
      }

      return response;
    }
    throw new Error(`Update download exceeded maximum redirect limit (${MAX_UPDATE_REDIRECTS}).`);
  }

  public async checkForUpdates(options?: { forceRefresh?: boolean }): Promise<AppUpdateStatus> {
    const nowMs = this.nowFn();
    if (
      !options?.forceRefresh &&
      this.cachedStatus !== null &&
      nowMs - this.cachedStatus.cachedAtMs < this.cacheTtlMs
    ) {
      return { ...this.cachedStatus.status };
    }

    const checkedAt = new Date(nowMs).toISOString();
    const canAutoInstall = this.computeCanAutoInstall();

    try {
      const releaseRes = await this.fetchAllowlisted(
        GITHUB_LATEST_RELEASE_API,
        'application/vnd.github+json',
        METADATA_FETCH_TIMEOUT_MS,
      );
      const payload = (await releaseRes.json()) as GithubReleasePayload;
      if (payload.draft === true) {
        throw new Error('Latest release is marked as draft.');
      }

      const rawTag = typeof payload.tag_name === 'string' ? payload.tag_name : '';
      const latestVersion = normalizeReleaseVersion(rawTag);
      if (!latestVersion) {
        throw new Error(`Invalid release tag_name from GitHub API: ${JSON.stringify(rawTag)}`);
      }

      const releaseHtmlUrl =
        typeof payload.html_url === 'string' && payload.html_url.length > 0
          ? assertAllowedUpdateUrl(payload.html_url).toString()
          : null;
      const releaseNotes = typeof payload.body === 'string' ? payload.body : null;
      const candidateAssetNames = resolveCandidateReleaseAssetNames(
        latestVersion,
        this.platform,
        this.arch,
      );

      const assets = Array.isArray(payload.assets)
        ? (payload.assets as GithubReleaseAssetPayload[])
        : [];

      const assetUrlByName = new Map<string, string>();
      let sumsDownloadUrl: string | null = null;

      for (const asset of assets) {
        const name = typeof asset?.name === 'string' ? asset.name : '';
        const url =
          typeof asset?.browser_download_url === 'string' ? asset.browser_download_url : '';
        if (!name || !url) continue;
        if (name === SHA256_SUMS_ASSET_NAME) {
          sumsDownloadUrl = assertAllowedUpdateUrl(url).toString();
        } else if (candidateAssetNames.includes(name)) {
          assetUrlByName.set(name, assertAllowedUpdateUrl(url).toString());
        }
      }

      const expectedAssetName =
        candidateAssetNames.find((name) => assetUrlByName.has(name)) ??
        candidateAssetNames[0] ??
        null;
      const assetDownloadUrl = expectedAssetName
        ? (assetUrlByName.get(expectedAssetName) ?? null)
        : null;

      let expectedSha256: string | null = null;
      if (expectedAssetName && sumsDownloadUrl) {
        const sumsRes = await this.fetchAllowlisted(
          sumsDownloadUrl,
          'text/plain',
          METADATA_FETCH_TIMEOUT_MS,
        );
        const sumsText = await sumsRes.text();
        const sumsMap = parseSha256SumsText(sumsText);
        expectedSha256 = sumsMap.get(expectedAssetName) ?? null;
      }

      const isNewer = compareSemver(this.currentVersion, latestVersion) < 0;
      const hasVerifiedAsset =
        expectedAssetName !== null && assetDownloadUrl !== null && expectedSha256 !== null;
      const isStagedLinuxArchive =
        this.platform === 'linux' &&
        expectedAssetName !== null &&
        (expectedAssetName.endsWith('.deb') || expectedAssetName.endsWith('.tar.gz'));

      const status: AppUpdateStatus = {
        currentVersion: this.currentVersion,
        latestVersion,
        updateAvailable: isNewer && hasVerifiedAsset,
        platform: this.platform,
        arch: this.arch,
        assetName: expectedAssetName,
        assetDownloadUrl,
        expectedSha256,
        releaseNotes,
        releaseHtmlUrl,
        canAutoInstall: isStagedLinuxArchive ? false : canAutoInstall,
        checkedAt,
        error:
          isNewer && !hasVerifiedAsset
            ? expectedAssetName === null
              ? `No release artifact naming rule for ${this.platform}/${this.arch}.`
              : assetDownloadUrl === null
                ? `Release ${latestVersion} is missing platform artifact ${expectedAssetName}.`
                : `Release ${latestVersion} is missing a SHA256SUMS.txt entry for ${expectedAssetName}.`
            : null,
      };

      if (status.error === null) {
        this.cachedStatus = { status, cachedAtMs: nowMs };
      }
      return { ...status };
    } catch (err) {
      return {
        currentVersion: this.currentVersion,
        latestVersion: null,
        updateAvailable: false,
        platform: this.platform,
        arch: this.arch,
        assetName: null,
        assetDownloadUrl: null,
        expectedSha256: null,
        releaseNotes: null,
        releaseHtmlUrl: null,
        canAutoInstall,
        checkedAt,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async streamAndVerifyDownload(
    downloadUrl: string,
    destinationPath: string,
    expectedSha256: string,
  ): Promise<{ sha256: string; bytesDownloaded: number }> {
    const downloadSignal = AbortSignal.timeout(BINARY_DOWNLOAD_TIMEOUT_MS);
    const res = await this.fetchAllowlisted(
      downloadUrl,
      'application/octet-stream',
      BINARY_DOWNLOAD_TIMEOUT_MS,
      downloadSignal,
    );
    const contentLengthHeader = res.headers.get('content-length');
    if (contentLengthHeader !== null) {
      const declaredBytes = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declaredBytes) && declaredBytes > MAX_UPDATE_DOWNLOAD_BYTES) {
        throw new Error(
          `Update artifact Content-Length (${declaredBytes} bytes) exceeds 300 MiB cap.`,
        );
      }
    }

    const hasher = crypto.createHash('sha256');
    let bytesDownloaded = 0;
    const fd = fs.openSync(destinationPath, 'wx', 0o600);

    try {
      if (res.body) {
        const reader = res.body.getReader();
        try {
          while (true) {
            downloadSignal.throwIfAborted();
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            bytesDownloaded += value.byteLength;
            if (bytesDownloaded > MAX_UPDATE_DOWNLOAD_BYTES) {
              await reader.cancel().catch(() => undefined);
              throw new Error(
                `Update download exceeded 300 MiB safety cap (${MAX_UPDATE_DOWNLOAD_BYTES} bytes).`,
              );
            }
            hasher.update(value);
            fs.writeSync(fd, value);
          }
        } finally {
          reader.releaseLock();
        }
      } else {
        const ab = await res.arrayBuffer();
        const bytes = new Uint8Array(ab);
        bytesDownloaded = bytes.byteLength;
        if (bytesDownloaded > MAX_UPDATE_DOWNLOAD_BYTES) {
          throw new Error(
            `Update download exceeded 300 MiB safety cap (${MAX_UPDATE_DOWNLOAD_BYTES} bytes).`,
          );
        }
        hasher.update(bytes);
        fs.writeSync(fd, bytes);
      }
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
      fs.rmSync(destinationPath, { force: true });
      throw err;
    }

    fs.closeSync(fd);

    const actualSha256 = hasher.digest('hex').toLowerCase();
    if (!timingSafeEqualHex(actualSha256, expectedSha256.toLowerCase())) {
      fs.rmSync(destinationPath, { force: true });
      throw new Error(
        `SHA-256 verification failed: expected ${expectedSha256.toLowerCase()}, got ${actualSha256}.`,
      );
    }

    return { sha256: actualSha256, bytesDownloaded };
  }

  public async downloadAndInstallUpdate(options?: {
    expectedVersion?: string;
    relaunchAfterInstall?: boolean;
  }): Promise<InstallAppUpdateResult> {
    if (this.installInFlight) {
      throw new Error('An update installation is already in progress.');
    }
    this.installInFlight = true;
    try {
      if (options?.relaunchAfterInstall === true && this.lastCompletedInstall?.ok) {
      const targetVersion =
        options.expectedVersion !== undefined
          ? normalizeReleaseVersion(options.expectedVersion)
          : this.lastCompletedInstall.installedVersion;
      if (targetVersion !== null && targetVersion === this.lastCompletedInstall.installedVersion) {
        const relaunchScheduled =
          this.platform !== 'win32' &&
          this.lastCompletedInstall.installMethod !== 'staged-download';
        if (relaunchScheduled) {
          this.onScheduleRelaunch?.();
        }
        const cachedResult: InstallAppUpdateResult = {
          ...this.lastCompletedInstall,
          relaunchScheduled,
        };
        this.lastCompletedInstall = cachedResult;
        return { ...cachedResult };
      }
    }

    let status = await this.checkForUpdates({ forceRefresh: false });
    if (
      options?.expectedVersion &&
      status.latestVersion !== normalizeReleaseVersion(options.expectedVersion)
    ) {
      status = await this.checkForUpdates({ forceRefresh: true });
    }

    if (!status.latestVersion) {
      throw new Error(status.error ?? 'Unable to resolve latest release metadata.');
    }

    if (options?.expectedVersion) {
      const normalizedExpected = normalizeReleaseVersion(options.expectedVersion);
      if (!normalizedExpected || status.latestVersion !== normalizedExpected) {
        throw new Error(
          `Expected update version ${options.expectedVersion} does not match latest release ${status.latestVersion}.`,
        );
      }
    }

    if (compareSemver(this.currentVersion, status.latestVersion) >= 0) {
      throw new Error(
        `Refusing to install non-newer release ${status.latestVersion} (current version is ${this.currentVersion}).`,
      );
    }

    // Fail-closed: refuse to install any release missing from SHA256SUMS.txt!
    if (!status.expectedSha256 || !HEX_SHA256_RE.test(status.expectedSha256)) {
      throw new Error(
        `Refusing to install ${status.latestVersion}: missing valid 64-hex digest in SHA256SUMS.txt.`,
      );
    }

    if (!status.assetName || !status.assetDownloadUrl) {
      throw new Error(
        `Release ${status.latestVersion} does not provide a downloadable artifact for ${this.platform}/${this.arch}.`,
      );
    }

    if (!status.updateAvailable) {
      throw new Error(
        status.error ?? `Refusing to install non-newer release ${status.latestVersion}.`,
      );
    }

    fs.mkdirSync(this.stagingParentDir, { recursive: true });
    const stageDir = fs.mkdtempSync(path.join(this.stagingParentDir, 'claude-vm-upd-'));
    fs.chmodSync(stageDir, 0o700);
    const downloadedAssetPath = path.join(stageDir, status.assetName);

    let cleanupStageDir = true;
    try {
      const { sha256, bytesDownloaded } = await this.streamAndVerifyDownload(
        status.assetDownloadUrl,
        downloadedAssetPath,
        status.expectedSha256,
      );

      let installMethod: InstallAppUpdateResult['installMethod'];
      let detail: string;

      if (this.platform === 'darwin') {
        const result = await this.installDarwinDmg(downloadedAssetPath, stageDir);
        installMethod = result.installMethod;
        detail = result.detail;
      } else if (this.platform === 'linux') {
        if (
          status.assetName.endsWith('.deb') ||
          status.assetName.endsWith('.tar.gz')
        ) {
          installMethod = 'staged-download';
          detail = `Verified SHA-256 and staged Linux package at ${downloadedAssetPath}.`;
          cleanupStageDir = false;
        } else {
          const result = this.installLinuxAppImage(downloadedAssetPath);
          installMethod = result.installMethod;
          detail = result.detail;
          if (installMethod === 'staged-download') {
            cleanupStageDir = false;
          }
        }
      } else if (this.platform === 'win32') {
        const result = await this.installWindowsExe(downloadedAssetPath);
        installMethod = result.installMethod;
        detail = result.detail;
        // Keep staged installer file on disk so the detached NSIS child process can read it
        cleanupStageDir = false;
      } else {
        cleanupStageDir = false;
        installMethod = 'staged-download';
        detail = `Verified update artifact staged at ${downloadedAssetPath}.`;
      }

      let relaunchScheduled = false;
      if (
        options?.relaunchAfterInstall &&
        this.platform !== 'win32' &&
        installMethod !== 'staged-download' &&
        installMethod !== 'windows-installer-launch'
      ) {
        relaunchScheduled = true;
        this.onScheduleRelaunch?.();
      }

      const completedResult: InstallAppUpdateResult = {
        ok: true,
        installedVersion: status.latestVersion,
        assetName: status.assetName,
        sha256,
        bytesDownloaded,
        installMethod,
        relaunchScheduled,
        detail,
        installedAt: new Date(this.nowFn()).toISOString(),
      };
      this.lastCompletedInstall = completedResult;
      return { ...completedResult };
    } catch (err) {
      cleanupStageDir = true;
      throw err;
    } finally {
      if (cleanupStageDir) {
        fs.rmSync(stageDir, { recursive: true, force: true });
      }
    }
    } finally {
      this.installInFlight = false;
    }
  }

  private async installDarwinDmg(
    dmgPath: string,
    stageDir: string,
  ): Promise<{ installMethod: 'macos-dmg-app-swap'; detail: string }> {
    const appsDir = path.dirname(this.darwinAppPath);
    const appsDirStat = fs.lstatSync(appsDir, { throwIfNoEntry: false });
    if (!appsDirStat || appsDirStat.isSymbolicLink() || !appsDirStat.isDirectory()) {
      throw new Error(
        `Target applications directory "${appsDir}" must be a real directory (symlinks forbidden).`,
      );
    }
    if (!this.checkPathWritable(appsDir)) {
      throw new Error(`Target applications directory "${appsDir}" is not writable.`);
    }
    const preTargetStat = fs.lstatSync(this.darwinAppPath, { throwIfNoEntry: false });
    if (preTargetStat?.isSymbolicLink()) {
      throw new Error(
        `Refusing to update "${this.darwinAppPath}": target app bundle path must not be a symlink.`,
      );
    }

    const mountPoint = path.join(stageDir, 'mnt');
    fs.mkdirSync(mountPoint, { mode: 0o700 });

    const token = crypto.randomUUID();
    const stagedAppPath = path.join(appsDir, `.Claude-VM-stage-${token}.app`);
    const backupAppPath = path.join(appsDir, `.Claude-VM-backup-${token}.app`);

    const cleanEnv: NodeJS.ProcessEnv = {
      HOME: stageDir,
      TMPDIR: stageDir,
      PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
      LANG: 'en_US.UTF-8',
      LC_ALL: 'en_US.UTF-8',
    };

    let attached = false;
    let swapped = false;
    try {
      await this.execCommand(
        'hdiutil',
        ['attach', '-nobrowse', '-readonly', '-mountpoint', mountPoint, dmgPath],
        { env: cleanEnv },
      );
      attached = true;

      const mountedAppPath = path.join(mountPoint, 'Claude-VM.app');
      const appStat = fs.lstatSync(mountedAppPath, { throwIfNoEntry: false });
      if (!appStat || appStat.isSymbolicLink() || !appStat.isDirectory()) {
        throw new Error(
          'Invalid mounted macOS DMG payload: Claude-VM.app must be a real directory bundle (symlinks forbidden).',
        );
      }
      await this.execCommand('ditto', [mountedAppPath, stagedAppPath], { env: cleanEnv });
      await this.execCommand('codesign', ['--verify', '--deep', '--strict', stagedAppPath], {
        env: cleanEnv,
      });
      await this.execCommand('xattr', ['-cr', stagedAppPath], { env: cleanEnv });

      const liveAppsDirStat = fs.lstatSync(appsDir, { throwIfNoEntry: false });
      if (!liveAppsDirStat || liveAppsDirStat.isSymbolicLink() || !liveAppsDirStat.isDirectory()) {
        throw new Error(
          `Target applications directory "${appsDir}" must be a real directory (symlinks forbidden).`,
        );
      }
      const targetStat = fs.lstatSync(this.darwinAppPath, { throwIfNoEntry: false });
      if (targetStat?.isSymbolicLink()) {
        throw new Error(
          `Refusing to update "${this.darwinAppPath}": target app bundle path must not be a symlink.`,
        );
      }
      const hadExistingTarget = Boolean(targetStat);
      if (hadExistingTarget) {
        fs.renameSync(this.darwinAppPath, backupAppPath);
      }

      try {
        fs.renameSync(stagedAppPath, this.darwinAppPath);
        swapped = true;
      } catch (swapErr) {
        if (hadExistingTarget && fs.existsSync(backupAppPath) && !fs.existsSync(this.darwinAppPath)) {
          try {
            fs.renameSync(backupAppPath, this.darwinAppPath);
          } catch {
            // Preserve backupAppPath on disk if rollback also failed
          }
        }
        throw swapErr;
      }

      if (hadExistingTarget) {
        fs.rmSync(backupAppPath, { recursive: true, force: true });
      }

      return {
        installMethod: 'macos-dmg-app-swap',
        detail: `Verified DMG signature, cleared quarantine attributes, and atomically updated ${this.darwinAppPath}.`,
      };
    } finally {
      if (!swapped) {
        fs.rmSync(stagedAppPath, { recursive: true, force: true });
      }
      if (attached) {
        await this.execCommand('hdiutil', ['detach', mountPoint, '-force'], {
          env: cleanEnv,
        }).catch(() => undefined);
      }
    }
  }

  private installLinuxAppImage(downloadedPath: string): {
    installMethod: 'linux-appimage-swap' | 'staged-download';
    detail: string;
  } {
    const magic = readFilePrefixBytes(downloadedPath, 4);
    if (
      magic.length < 4 ||
      magic[0] !== 0x7f ||
      magic[1] !== 0x45 ||
      magic[2] !== 0x4c ||
      magic[3] !== 0x46
    ) {
      throw new Error('Invalid Linux AppImage payload: missing \\x7fELF magic header.');
    }

    const appImageTarget = this.env.APPIMAGE?.trim();
    if (appImageTarget && path.isAbsolute(appImageTarget)) {
      const parentDir = path.dirname(appImageTarget);
      const parentStat = fs.lstatSync(parentDir, { throwIfNoEntry: false });
      if (parentStat && (parentStat.isSymbolicLink() || !parentStat.isDirectory())) {
        throw new Error(
          `Refusing to update Linux AppImage: parent directory "${parentDir}" must be a real directory (symlinks forbidden).`,
        );
      }
      const targetStat = fs.lstatSync(appImageTarget, { throwIfNoEntry: false });
      if (targetStat) {
        if (targetStat.isSymbolicLink() || !targetStat.isFile()) {
          throw new Error(
            `Refusing to update Linux AppImage "${appImageTarget}": target must be a regular file (symlinks forbidden).`,
          );
        }
        if (typeof process.getuid === 'function' && targetStat.uid !== process.getuid()) {
          throw new Error(
            `Refusing to update Linux AppImage "${appImageTarget}": target file UID (${targetStat.uid}) does not match current UID (${process.getuid()}).`,
          );
        }
      }
      if (
        parentStat &&
        this.checkPathWritable(parentDir) &&
        (!targetStat || this.checkPathWritable(appImageTarget))
      ) {
        const stagedSibling = path.join(
          parentDir,
          `.Claude-VM-stage-${crypto.randomUUID()}.AppImage`,
        );
        try {
          fs.copyFileSync(downloadedPath, stagedSibling);
          fs.chmodSync(stagedSibling, 0o755);
          fs.renameSync(stagedSibling, appImageTarget);
        } catch (err) {
          fs.rmSync(stagedSibling, { force: true });
          throw err;
        }
        return {
          installMethod: 'linux-appimage-swap',
          detail: `Verified ELF header + SHA-256 and atomically replaced ${appImageTarget}.`,
        };
      }
    }

    fs.chmodSync(downloadedPath, 0o755);
    return {
      installMethod: 'staged-download',
      detail: `Verified AppImage downloaded to ${downloadedPath} (chmod 0755).`,
    };
  }

  private async installWindowsExe(downloadedPath: string): Promise<{
    installMethod: 'windows-installer-launch';
    detail: string;
  }> {
    const magic = readFilePrefixBytes(downloadedPath, 2);
    if (magic.length < 2 || magic[0] !== 0x4d || magic[1] !== 0x5a) {
      throw new Error('Invalid Windows Setup executable: missing MZ PE magic header.');
    }

    await this.spawnDetached(downloadedPath, []);
    return {
      installMethod: 'windows-installer-launch',
      detail: `Verified PE header + SHA-256 and launched installer ${path.basename(downloadedPath)}.`,
    };
  }
}
