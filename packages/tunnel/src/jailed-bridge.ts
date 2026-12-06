import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  MountSecurityError,
  assertZeroHostEnvLeak,
  buildIsolatedHostToolEnv,
  getDefaultLocaleForMode,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  resolveJailedProjectPath,
  toGuestMountPath,
  validateAuthorizedMount,
  type AuthorizedMount,
  type LocaleMode,
} from '@claudedeck/shared';

export const MAX_TUNNEL_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const MAX_TUNNEL_WRITE_BASE64_CHARS = 16 * 1024 * 1024; // 16 MiB base64 char guard before Buffer.from

export const DEFAULT_ALLOWED_EXEC_COMMANDS = [
  'git',
  'rg',
  'node',
  'npm',
  'pnpm',
  'python3',
  'tsc',
  'vitest',
] as const;

const VALID_BARE_COMMAND_NAME = /^[a-zA-Z0-9._-]+$/;
const WINDOWS_DRIVE_PREFIX_REGEX = /^[A-Za-z]:/;
const WINDOWS_UNC_PREFIX_REGEX = /^\\\\/;
const EMBEDDED_WINDOWS_DRIVE_PATH_REGEX = /(^|[=,:;])[A-Za-z]:(?:[\\/]|$)/;
const SHORT_FLAG_WINDOWS_DRIVE_REGEX = /^-+[A-Za-z][A-Za-z]:[\\/]/;
const PATH_LIKE_TOKEN_REGEX = /^[A-Za-z0-9._@+~ -]+([\\/]+[A-Za-z0-9._@+~ -]+)*[\\/]*$/;
const FORBIDDEN_EXEC_LONG_FLAGS = new Set([
  '--eval',
  '--print',
  '--import',
  '--require',
  '--upload-pack',
  '--exec',
  '--pre',
  '--pre-glob',
  '--env-file',
  '--env-file-if-exists',
  '--inspect',
  '--inspect-brk',
  '--inspect-port',
  '--inspect-wait',
  '--loader',
  '--experimental-loader',
]);
const FORBIDDEN_EXEC_SHORT_FLAGS = new Set(['-e', '-p', '-c']);

function isForbiddenExecFlag(command: string, arg: string): boolean {
  if (!arg.startsWith('-') || arg === '-' || arg === '--') {
    return false;
  }
  const cmdLower = command.toLowerCase();
  const isNodeCommand = cmdLower === 'node' || cmdLower === 'node.exe';
  if (arg.startsWith('--')) {
    const eqIdx = arg.indexOf('=');
    const rawFlagName = eqIdx > 0 ? arg.slice(0, eqIdx) : arg;
    const normalizedFlagName = `--${rawFlagName.slice(2).toLowerCase().replace(/_/g, '-')}`;
    if (FORBIDDEN_EXEC_LONG_FLAGS.has(normalizedFlagName)) {
      return true;
    }
    if (isNodeCommand && normalizedFlagName.startsWith('--inspect-')) {
      return true;
    }
    return false;
  }
  const shortPrefix = arg.slice(0, 2);
  if (FORBIDDEN_EXEC_SHORT_FLAGS.has(shortPrefix)) {
    return true;
  }
  if (isNodeCommand && shortPrefix === '-r') {
    return true;
  }
  const eqIdx = arg.indexOf('=');
  const cluster = eqIdx > 0 ? arg.slice(1, eqIdx) : arg.slice(1);
  if (/^[A-Za-z]+$/.test(cluster)) {
    for (const ch of cluster) {
      if (ch === 'e' || ch === 'p' || ch === 'c' || (isNodeCommand && ch === 'r')) {
        return true;
      }
    }
  }
  return false;
}

export interface JailedMountInfo {
  guestAlias: string;
  guestPath: string;
  readOnly: boolean;
}

export interface JailedDirEntry {
  name: string;
  kind: 'file' | 'dir';
  size: number;
}

export interface JailedStatResult {
  kind: 'file' | 'dir';
  size: number;
  mtimeMs: number;
}

export interface JailedReadResult {
  contentBase64: string;
  size: number;
}

export interface JailedExecOptions {
  relativeCwd?: string;
  tz?: string;
  posixLocale?: string;
  timeoutMs?: number;
}

export interface JailedExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface ScratchNodeShimResult {
  extraPathDirs: string[];
  executableToSpawn: string;
}

export interface JailedProjectBridgeOptions {
  authorizedMounts: readonly AuthorizedMount[];
  scratchToolDir: string;
  allowExec?: boolean;
  allowedCommands?: readonly string[];
  alignedTz?: string;
  alignedLocale?: string;
  localeMode?: LocaleMode;
  hostHomeDir?: string;
}

interface PinnedAuthorizedMount {
  mount: AuthorizedMount;
  originalHostPath: string;
  pinnedCanonicalRoot: string;
}

function getHostUsernameSafe(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

function normalizeNoTrailingSep(p: string): string {
  const resolved = path.resolve(p);
  if (resolved === path.parse(resolved).root) {
    return resolved;
  }
  return resolved.replace(/[\\/]+$/, '');
}

function canonicalizeSafe(p: string): string {
  try {
    return normalizeNoTrailingSep(fs.realpathSync(p));
  } catch {
    return normalizeNoTrailingSep(p);
  }
}

function isSameOrSubPath(parentPath: string, childPath: string): boolean {
  const rel = path.relative(parentPath, childPath);
  return (
    rel === '' ||
    (rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !rel.startsWith('../') &&
      !rel.startsWith('..\\') &&
      !WINDOWS_DRIVE_PREFIX_REGEX.test(rel) &&
      !path.isAbsolute(rel))
  );
}

function hasForbiddenExecPathToken(value: string): boolean {
  return (
    value.startsWith('/') ||
    value.startsWith('\\') ||
    WINDOWS_UNC_PREFIX_REGEX.test(value) ||
    WINDOWS_DRIVE_PREFIX_REGEX.test(value) ||
    value.startsWith('~') ||
    value.includes('..') ||
    /^file:/i.test(value)
  );
}

function isPathLikeToken(token: string): boolean {
  if (!token || token.length > 1024 || token.startsWith('-')) {
    return false;
  }
  if (
    WINDOWS_DRIVE_PREFIX_REGEX.test(token) ||
    WINDOWS_UNC_PREFIX_REGEX.test(token) ||
    token.startsWith('\\')
  ) {
    return true;
  }
  if (!PATH_LIKE_TOKEN_REGEX.test(token)) {
    if (!token.includes('\\') || /[\s"';<>|&*?\r\n\0]/.test(token)) {
      return false;
    }
  }
  const segments = token.split(/[\\/]/).filter(Boolean);
  if (segments.length === 0) {
    return false;
  }
  return segments.every((seg) => Buffer.byteLength(seg, 'utf8') <= 255);
}

function assertNoSymlinkEscapeAlongPath(
  canonicalMountRoot: string,
  candidateAbsPath: string,
  guestAlias: string,
): void {
  if (!isSameOrSubPath(canonicalMountRoot, candidateAbsPath)) {
    throw new MountSecurityError(
      `Path traversal outside "${toGuestMountPath(guestAlias)}" is forbidden.`,
    );
  }
  const rel = path.relative(canonicalMountRoot, candidateAbsPath);
  if (!rel) return;

  const segments = rel.split(path.sep).filter(Boolean);
  let cur = canonicalMountRoot;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(cur);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        break;
      }
      throw err;
    }

    if (stat.isSymbolicLink()) {
      let resolvedTarget: string;
      try {
        resolvedTarget = normalizeNoTrailingSep(fs.realpathSync(cur));
      } catch {
        const rawLink = fs.readlinkSync(cur);
        resolvedTarget = normalizeNoTrailingSep(path.resolve(path.dirname(cur), rawLink));
      }
      if (!isSameOrSubPath(canonicalMountRoot, resolvedTarget)) {
        throw new MountSecurityError(
          `Symlink escape outside "${toGuestMountPath(guestAlias)}" is forbidden.`,
        );
      }
      cur = resolvedTarget;
    }
  }
}

function formatGuestDisplayPath(guestAlias: string, relativePath?: string): string {
  const guestRoot = toGuestMountPath(guestAlias);
  if (!relativePath) {
    return guestRoot;
  }
  const trimmed = relativePath.trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (trimmed === '' || trimmed === '.') {
    return guestRoot;
  }
  return path.posix.join(guestRoot, trimmed);
}

function escapeRegExpLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function replaceAllNormalizedHostPath(
  haystack: string,
  needle: string,
  replacement: string,
): string {
  if (!haystack || !needle || needle === '/' || /^[A-Za-z]:[\\/]*$/.test(needle)) {
    return haystack;
  }
  const winDriveMatch = /^([A-Za-z]:)[\\/](.+)$/.exec(needle);
  let prefixPattern: string;
  let segments: string[];
  if (winDriveMatch) {
    prefixPattern = `${escapeRegExpLiteral(winDriveMatch[1]!)}(?:\\\\\\\\|[\\\\/])+`;
    segments = winDriveMatch[2]!.split(/[\\/]+/).filter(Boolean);
  } else if (needle.startsWith('/') || needle.startsWith('\\')) {
    prefixPattern = '(?:\\\\\\\\|[\\\\/])+';
    segments = needle.split(/[\\/]+/).filter(Boolean);
  } else {
    prefixPattern = '';
    segments = needle.split(/[\\/]+/).filter(Boolean);
  }
  if (segments.length === 0) {
    return haystack;
  }

  const rootPattern = `${prefixPattern}${segments.map(escapeRegExpLiteral).join('(?:\\\\\\\\|[\\\\/])+')}`;
  const fullRegex = new RegExp(
    `(${rootPattern})((?:(?:\\\\\\\\|[\\\\/])[A-Za-z0-9._@+~-]+)*)`,
    'gi',
  );

  return haystack.replace(fullRegex, (_full, matchedRoot: string, rawSubpath: string) => {
    if (!rawSubpath) {
      return replacement;
    }
    if (matchedRoot.includes('\\\\')) {
      return `${replacement}${rawSubpath.replace(/\\\\/g, '/').replace(/\\/g, '/')}`;
    }
    return `${replacement}${rawSubpath.replace(/\\/g, '/')}`;
  });
}

export async function ensureScratchNodeShim(params: {
  scratchBin: string;
  command: string;
  allowedCommands: ReadonlySet<string>;
  hostHomeRaw: string;
  osHomeDir?: string;
  hostUsername?: string;
  execPath?: string;
  platform?: NodeJS.Platform;
}): Promise<ScratchNodeShimResult> {
  const {
    scratchBin,
    command,
    allowedCommands,
    hostHomeRaw,
    osHomeDir = os.homedir(),
    hostUsername = getHostUsernameSafe(),
    execPath = process.execPath,
    platform = process.platform,
  } = params;

  const extraPathDirs: string[] = [];
  let executableToSpawn = command;
  const execPathMod = platform === 'win32' ? path.win32 : path;
  const execBaseName = execPathMod.basename(execPath).toLowerCase();

  if (
    allowedCommands.has('node') &&
    (execBaseName === 'node' || execBaseName === 'node.exe')
  ) {
    if (platform === 'win32') {
      const nodeCmdShimPath = path.join(scratchBin, 'node.cmd');
      const expectedCmdShim = `@"${execPath}" %*\r\n`;
      let needsCmdWrite = true;
      try {
        const existingStat = await fs.promises.lstat(nodeCmdShimPath);
        if (existingStat.isSymbolicLink() || existingStat.isDirectory()) {
          await fs.promises.rm(nodeCmdShimPath, { recursive: true, force: true });
        } else if (existingStat.isFile()) {
          const existingContent = await fs.promises.readFile(nodeCmdShimPath, 'utf8');
          if (existingContent === expectedCmdShim) {
            needsCmdWrite = false;
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw err;
        }
      }

      if (needsCmdWrite) {
        await fs.promises.writeFile(nodeCmdShimPath, expectedCmdShim, {
          encoding: 'utf8',
          mode: 0o700,
        });
      }

      const nodeExecDir = execPathMod.dirname(execPath);
      const nodeExecDirLower = nodeExecDir.replace(/\//g, '\\').toLowerCase();
      const normalizedOsHomeLower = osHomeDir
        .replace(/\//g, '\\')
        .replace(/\\+$/, '')
        .toLowerCase();
      const normalizedHostHomeLower = hostHomeRaw
        .replace(/\//g, '\\')
        .replace(/\\+$/, '')
        .toLowerCase();
      const hostUsernameLower = hostUsername?.toLowerCase();

      const underHome = (homeLower: string): boolean =>
        Boolean(
          homeLower &&
            (nodeExecDirLower === homeLower || nodeExecDirLower.startsWith(`${homeLower}\\`)),
        );

      const leaksHostIdentity =
        underHome(normalizedOsHomeLower) ||
        underHome(normalizedHostHomeLower) ||
        Boolean(
          hostUsernameLower &&
            hostUsernameLower.length >= 2 &&
            nodeExecDirLower.includes(hostUsernameLower),
        );

      if (!leaksHostIdentity) {
        extraPathDirs.push(nodeExecDir);
      }
      if (command === 'node') {
        executableToSpawn = execPath;
      }
    } else {
      const nodeShimPath = path.join(scratchBin, 'node');
      let needsSymlink = true;
      try {
        const existingStat = await fs.promises.lstat(nodeShimPath);
        if (existingStat.isSymbolicLink()) {
          const existingTarget = await fs.promises.readlink(nodeShimPath);
          if (existingTarget === execPath) {
            needsSymlink = false;
          } else {
            await fs.promises.unlink(nodeShimPath);
          }
        } else {
          needsSymlink = false;
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw err;
        }
      }

      if (needsSymlink) {
        try {
          await fs.promises.symlink(execPath, nodeShimPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
            throw err;
          }
        }
      }
    }
  }

  extraPathDirs.push(scratchBin);
  return { extraPathDirs, executableToSpawn };
}

/**
 * Enforces strict project-only filesystem and (opt-in) command execution access keyed solely
 * by `guestAlias` + `relativePath`.
 *
 * Security invariants:
 * - Never exposes `hostPath` or `os.homedir()` in `listMounts()`, errors, or command output.
 * - Every path resolution invokes `resolveJailedProjectPath` + lstat walk to defeat `..` traversal
 *   and symlink escapes (including dangling symlinks) out of the canonicalized mount directory.
 * - `writeFile` refuses `readOnly` mounts and opens target descriptors with `O_NOFOLLOW`.
 * - `execInProject` is disabled by default (`allowExec: false`). Even when opted-in, it rejects
 *   `readOnly` mounts, restricts `command` to a bare binary allowlist, blocks `/`, `~`, `..`, and
 *   symlink-escaping arguments, locks `TZ`/`LANG`/`LC_ALL` to aligned profile values, and scrubs
 *   `hostPath` from `stdout`/`stderr`.
 */
export class JailedProjectBridge {
  private readonly mountsByAlias = new Map<string, PinnedAuthorizedMount>();
  private readonly scratchToolDir: string;
  private readonly scratchHomeDir: string;
  private readonly allowExec: boolean;
  private readonly allowedCommands: ReadonlySet<string>;
  private readonly alignedTz: string;
  private readonly alignedLocale: string;
  private readonly hostHomeRaw: string;
  private readonly hostHomeCanonical: string;

  constructor(authorizedMounts: readonly AuthorizedMount[], scratchToolDir: string);
  constructor(options: JailedProjectBridgeOptions);
  constructor(
    mountsOrOptions: readonly AuthorizedMount[] | JailedProjectBridgeOptions,
    maybeScratchToolDir?: string,
  ) {
    let authorizedMounts: readonly AuthorizedMount[];
    let scratchToolDir: string;
    let allowExec = false;
    let allowedCommands: readonly string[] = DEFAULT_ALLOWED_EXEC_COMMANDS;
    let alignedTz = 'UTC';
    let localeMode: LocaleMode = 'en_US';
    let alignedLocale = 'en_US.UTF-8';
    let hostHomeDirOverride: string | undefined;

    if (Array.isArray(mountsOrOptions)) {
      authorizedMounts = mountsOrOptions;
      scratchToolDir = maybeScratchToolDir ?? '';
    } else {
      const opts = mountsOrOptions as JailedProjectBridgeOptions;
      authorizedMounts = opts.authorizedMounts;
      scratchToolDir = opts.scratchToolDir;
      allowExec = Boolean(opts.allowExec ?? false);
      if (opts.allowedCommands !== undefined) {
        allowedCommands = opts.allowedCommands;
      }
      if (opts.alignedTz !== undefined) {
        alignedTz = opts.alignedTz;
      }
      if (opts.localeMode !== undefined) {
        localeMode = opts.localeMode;
      }
      alignedLocale =
        opts.alignedLocale !== undefined
          ? opts.alignedLocale
          : getDefaultLocaleForMode(localeMode).posixLocale;
      hostHomeDirOverride = opts.hostHomeDir;
    }

    if (!scratchToolDir || scratchToolDir.trim() === '' || scratchToolDir.trim() === '/') {
      throw new Error('JailedProjectBridge requires a dedicated non-root scratchToolDir.');
    }

    const osHomeRaw = normalizeNoTrailingSep(os.homedir());
    const osHomeCanonical = canonicalizeSafe(osHomeRaw);
    this.hostHomeRaw = normalizeNoTrailingSep(hostHomeDirOverride ?? osHomeRaw);
    this.hostHomeCanonical = canonicalizeSafe(this.hostHomeRaw);

    const resolvedScratch = normalizeNoTrailingSep(scratchToolDir);
    const canonicalScratch = canonicalizeSafe(resolvedScratch);
    if (
      resolvedScratch === this.hostHomeRaw ||
      canonicalScratch === this.hostHomeCanonical ||
      resolvedScratch === osHomeRaw ||
      canonicalScratch === osHomeCanonical
    ) {
      throw new MountSecurityError(
        'JailedProjectBridge scratchToolDir must not equal the host HOME directory.',
      );
    }

    const rawOsTmp = normalizeNoTrailingSep(os.tmpdir());
    const canonicalOsTmp = canonicalizeSafe(rawOsTmp);
    const isSafeTmpScratch =
      (isSameOrSubPath(rawOsTmp, resolvedScratch) ||
        isSameOrSubPath(canonicalOsTmp, canonicalScratch)) &&
      !isSameOrSubPath(this.hostHomeRaw, resolvedScratch) &&
      !isSameOrSubPath(this.hostHomeCanonical, canonicalScratch) &&
      !isSameOrSubPath(osHomeRaw, resolvedScratch) &&
      !isSameOrSubPath(osHomeCanonical, canonicalScratch);
    const scratchHash = crypto
      .createHash('sha256')
      .update(resolvedScratch)
      .digest('hex')
      .slice(0, 16);
    this.scratchHomeDir = isSafeTmpScratch
      ? resolvedScratch
      : path.join(os.tmpdir(), 'claudedeck-scratch', `jailed-bridge-${scratchHash}`);

    if (!isValidIanaTimezone(alignedTz)) {
      throw new MountSecurityError(`Invalid alignedTz "${alignedTz}" for JailedProjectBridge.`);
    }
    if (!isAllowedPosixLocaleForMode(alignedLocale, localeMode)) {
      throw new MountSecurityError(
        localeMode === 'zh_CN'
          ? `Invalid alignedLocale "${alignedLocale}" for JailedProjectBridge (must be zh_CN.UTF-8 when localeMode is "zh_CN").`
          : `Invalid alignedLocale "${alignedLocale}" for JailedProjectBridge (must match en_XX.UTF-8).`,
      );
    }

    const commandSet = new Set<string>();
    for (const cmd of allowedCommands) {
      if (!VALID_BARE_COMMAND_NAME.test(cmd)) {
        throw new MountSecurityError(
          `Invalid command "${cmd}" in allowedCommands (must be a bare executable name).`,
        );
      }
      commandSet.add(cmd);
    }

    this.scratchToolDir = resolvedScratch;
    this.allowExec = allowExec;
    this.allowedCommands = commandSet;
    this.alignedTz = alignedTz;
    this.alignedLocale = alignedLocale;

    const validatedMounts: AuthorizedMount[] = [];
    const seenAliasesLower = new Set<string>();
    for (const mount of authorizedMounts) {
      toGuestMountPath(mount.guestAlias);
      const aliasLower = mount.guestAlias.toLowerCase();
      if (seenAliasesLower.has(aliasLower)) {
        throw new MountSecurityError(`Duplicate guestAlias "${mount.guestAlias}" in bridge.`);
      }
      const validated = validateAuthorizedMount(
        {
          hostPath: mount.hostPath,
          guestAlias: mount.guestAlias,
          readOnly: mount.readOnly,
        },
        validatedMounts,
        {
          id: mount.id,
          homeDir: this.hostHomeRaw,
        },
      );
      validatedMounts.push(validated);
      seenAliasesLower.add(aliasLower);

      const originalHostPath = normalizeNoTrailingSep(mount.hostPath);
      const pinnedCanonicalRoot = normalizeNoTrailingSep(fs.realpathSync.native(validated.hostPath));
      this.mountsByAlias.set(validated.guestAlias, {
        mount: { ...validated, hostPath: pinnedCanonicalRoot },
        originalHostPath,
        pinnedCanonicalRoot,
      });
    }
  }

  private getAuthorizedMount(guestAlias: string): PinnedAuthorizedMount {
    const entry = this.mountsByAlias.get(guestAlias);
    if (!entry) {
      throw new MountSecurityError(`Unauthorized or unknown project alias "${guestAlias}".`);
    }
    return entry;
  }

  /**
   * Redacts any canonical or raw `mount.hostPath` and `os.homedir()` occurrences from a string,
   * mapping authorized mount roots to `/workspace/projects/<guestAlias>`.
   */
  public redactHostText(
    text: string,
    focusMount?: AuthorizedMount,
    options?: { redactScratchToolDir?: boolean },
  ): string {
    if (!text) return text;

    const replacements: Array<[string, string]> = [];
    const addMountPair = (m: AuthorizedMount, extraOriginalPath?: string) => {
      const guestPath = toGuestMountPath(m.guestAlias);
      replacements.push([canonicalizeSafe(m.hostPath), guestPath]);
      replacements.push([normalizeNoTrailingSep(m.hostPath), guestPath]);
      if (extraOriginalPath) {
        replacements.push([extraOriginalPath, guestPath]);
      }
    };

    if (focusMount) {
      const pinned = this.mountsByAlias.get(focusMount.guestAlias);
      addMountPair(focusMount, pinned?.originalHostPath);
    }
    for (const entry of this.mountsByAlias.values()) {
      if (!focusMount || entry.mount.guestAlias !== focusMount.guestAlias) {
        addMountPair(entry.mount, entry.originalHostPath);
      }
    }

    if (options?.redactScratchToolDir) {
      replacements.push([canonicalizeSafe(this.scratchToolDir), '/tmp/claudedeck-tool-home']);
      replacements.push([this.scratchToolDir, '/tmp/claudedeck-tool-home']);
      replacements.push([canonicalizeSafe(this.scratchHomeDir), '/tmp/claudedeck-tool-home']);
      replacements.push([this.scratchHomeDir, '/tmp/claudedeck-tool-home']);
    }

    const osHomeRaw = normalizeNoTrailingSep(os.homedir());
    const osHomeCanonical = canonicalizeSafe(osHomeRaw);
    replacements.push([this.hostHomeCanonical, '/home/claudedeck']);
    replacements.push([this.hostHomeRaw, '/home/claudedeck']);
    replacements.push([osHomeCanonical, '/home/claudedeck']);
    replacements.push([osHomeRaw, '/home/claudedeck']);

    // Replace longest host paths first so nested paths map cleanly to their deepest guest alias
    replacements.sort((a, b) => b[0].length - a[0].length);

    let out = text;
    for (const [needle, replacement] of replacements) {
      out = replaceAllNormalizedHostPath(out, needle, replacement);
    }
    return out;
  }

  private sanitizeBridgeError(
    err: unknown,
    mount?: AuthorizedMount,
    relativePath?: string,
  ): Error {
    if (err instanceof MountSecurityError) {
      return new MountSecurityError(
        this.redactHostText(err.message, mount, { redactScratchToolDir: true }),
      );
    }

    const errno = err as NodeJS.ErrnoException | undefined;
    if (errno && typeof errno.code === 'string') {
      const guestTarget = mount
        ? formatGuestDisplayPath(mount.guestAlias, relativePath)
        : '/workspace/projects';

      if (errno.code === 'ELOOP' || errno.code === 'EMLINK' || errno.code === 'EFTYPE') {
        return new MountSecurityError(
          `Refusing to access symbolic link at "${guestTarget}".`,
        );
      }

      const sanitized = new Error(
        `Filesystem error (${errno.code}) at ${guestTarget}`,
      ) as NodeJS.ErrnoException;
      sanitized.code = errno.code;
      return sanitized;
    }

    const rawMessage = err instanceof Error ? err.message : String(err);
    return new Error(
      this.redactHostText(rawMessage, mount, { redactScratchToolDir: true }),
    );
  }

  private assertPinnedMountRootIntact(entry: PinnedAuthorizedMount): void {
    const guestRoot = toGuestMountPath(entry.mount.guestAlias);
    let liveFromOriginal: string;
    let liveFromPinned: string;
    let pinnedLstat: fs.Stats;
    try {
      liveFromOriginal = normalizeNoTrailingSep(fs.realpathSync.native(entry.originalHostPath));
      liveFromPinned = normalizeNoTrailingSep(fs.realpathSync.native(entry.pinnedCanonicalRoot));
      pinnedLstat = fs.lstatSync(entry.pinnedCanonicalRoot);
    } catch {
      throw new MountSecurityError(
        `Authorized project root "${guestRoot}" is no longer accessible or was replaced.`,
      );
    }

    if (
      liveFromOriginal !== entry.pinnedCanonicalRoot ||
      liveFromPinned !== entry.pinnedCanonicalRoot ||
      pinnedLstat.isSymbolicLink() ||
      !pinnedLstat.isDirectory()
    ) {
      throw new MountSecurityError(
        `Post-start mount swap detected for "${guestRoot}": canonical root no longer matches pinned directory.`,
      );
    }
  }

  private resolveCheckedPath(entry: PinnedAuthorizedMount, relativeSubpath: string): string {
    this.assertPinnedMountRootIntact(entry);
    const resolved = resolveJailedProjectPath(entry.mount, relativeSubpath);
    assertNoSymlinkEscapeAlongPath(entry.pinnedCanonicalRoot, resolved, entry.mount.guestAlias);
    return resolved;
  }

  public listMounts(): JailedMountInfo[] {
    const list: JailedMountInfo[] = [];
    for (const { mount } of this.mountsByAlias.values()) {
      list.push({
        guestAlias: mount.guestAlias,
        guestPath: toGuestMountPath(mount.guestAlias),
        readOnly: Boolean(mount.readOnly),
      });
    }
    return list;
  }

  public async stat(
    guestAlias: string,
    relativePath = '.',
  ): Promise<JailedStatResult> {
    const entry = this.getAuthorizedMount(guestAlias);
    const normalizedRel = relativePath.trim() === '' ? '.' : relativePath;
    try {
      const targetPath = this.resolveCheckedPath(entry, normalizedRel);
      const st = await fs.promises.stat(targetPath);
      if (!st.isFile() && !st.isDirectory()) {
        throw new MountSecurityError(
          `Target "${formatGuestDisplayPath(guestAlias, normalizedRel)}" is not a regular file or directory.`,
        );
      }
      return {
        kind: st.isDirectory() ? 'dir' : 'file',
        size: st.isDirectory() ? 0 : st.size,
        mtimeMs: st.mtimeMs,
      };
    } catch (err) {
      throw this.sanitizeBridgeError(err, entry.mount, normalizedRel);
    }
  }

  public async listDirectory(
    guestAlias: string,
    relativePath = '.',
  ): Promise<JailedDirEntry[]> {
    const entry = this.getAuthorizedMount(guestAlias);
    const normalizedRel = relativePath.trim() === '' ? '.' : relativePath;

    try {
      const checkedTargetDir = this.resolveCheckedPath(entry, normalizedRel);

      const dirStat = await fs.promises.stat(checkedTargetDir);
      if (!dirStat.isDirectory()) {
        throw new MountSecurityError(
          `Target path "${formatGuestDisplayPath(guestAlias, normalizedRel)}" is not a directory.`,
        );
      }

      const targetDir = normalizeNoTrailingSep(fs.realpathSync.native(checkedTargetDir));
      if (!isSameOrSubPath(entry.pinnedCanonicalRoot, targetDir)) {
        throw new MountSecurityError(
          `Symlink escape outside "${toGuestMountPath(guestAlias)}" is forbidden.`,
        );
      }

      const dirents = await fs.promises.readdir(targetDir, { withFileTypes: true });
      const entries: JailedDirEntry[] = [];

      for (const dirent of dirents) {
        if (
          !dirent.name ||
          dirent.name === '.' ||
          dirent.name === '..' ||
          dirent.name.includes('/') ||
          dirent.name.includes('\\')
        ) {
          continue;
        }

        const childFull = path.join(targetDir, dirent.name);
        let childStat: fs.Stats;
        try {
          childStat = fs.lstatSync(childFull);
        } catch {
          // Broken entry or transient file disappearance
          continue;
        }

        if (childStat.isSymbolicLink()) {
          let resolvedChild: string;
          try {
            resolvedChild = normalizeNoTrailingSep(fs.realpathSync.native(childFull));
          } catch {
            // Broken or circular symlink
            continue;
          }

          if (!isSameOrSubPath(entry.pinnedCanonicalRoot, resolvedChild)) {
            // Omit entries whose symlinks escape outside the jailed project root
            continue;
          }

          try {
            childStat = fs.statSync(resolvedChild);
          } catch {
            // Broken symlink target or transient file disappearance
            continue;
          }
        }

        if (!childStat.isFile() && !childStat.isDirectory()) {
          continue;
        }

        entries.push({
          name: dirent.name,
          kind: childStat.isDirectory() ? 'dir' : 'file',
          size: childStat.isDirectory() ? 0 : childStat.size,
        });
      }

      entries.sort((a, b) => a.name.localeCompare(b.name));
      return entries;
    } catch (err) {
      throw this.sanitizeBridgeError(err, entry.mount, normalizedRel);
    }
  }

  public async readFile(
    guestAlias: string,
    relativePath: string,
  ): Promise<JailedReadResult> {
    const entry = this.getAuthorizedMount(guestAlias);
    if (!relativePath || relativePath.trim() === '') {
      throw new MountSecurityError('File relativePath must not be empty.');
    }

    try {
      const targetFile = this.resolveCheckedPath(entry, relativePath);
      if (fs.constants.O_NOFOLLOW === undefined) {
        const lst = await fs.promises.lstat(targetFile);
        if (lst.isSymbolicLink()) {
          throw new MountSecurityError(
            `Refusing to access symbolic link at "${formatGuestDisplayPath(guestAlias, relativePath)}".`,
          );
        }
      }

      const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
      let fh: fs.promises.FileHandle;
      try {
        fh = await fs.promises.open(targetFile, openFlags);
      } catch (openErr) {
        if ((openErr as NodeJS.ErrnoException).code === 'EISDIR') {
          throw new MountSecurityError(
            `Target "${formatGuestDisplayPath(guestAlias, relativePath)}" is not a regular file.`,
          );
        }
        throw openErr;
      }

      try {
        const stat = await fh.stat();
        if (!stat.isFile()) {
          throw new MountSecurityError(
            `Target "${formatGuestDisplayPath(guestAlias, relativePath)}" is not a regular file.`,
          );
        }
        if (stat.size > MAX_TUNNEL_FILE_BYTES) {
          throw new Error(
            `File "${formatGuestDisplayPath(guestAlias, relativePath)}" exceeds maximum tunnel transfer size (${MAX_TUNNEL_FILE_BYTES} bytes).`,
          );
        }

        const limitPlusOne = MAX_TUNNEL_FILE_BYTES + 1;
        const chunks: Buffer[] = [];
        let totalRead = 0;
        const chunkSize = 64 * 1024;

        while (totalRead < limitPlusOne) {
          const toRead = Math.min(chunkSize, limitPlusOne - totalRead);
          const buf = Buffer.allocUnsafe(toRead);
          const { bytesRead } = await fh.read(buf, 0, toRead, null);
          if (bytesRead === 0) {
            break;
          }
          chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
          totalRead += bytesRead;
        }

        if (totalRead > MAX_TUNNEL_FILE_BYTES) {
          throw new Error(
            `File "${formatGuestDisplayPath(guestAlias, relativePath)}" exceeds maximum tunnel transfer size (${MAX_TUNNEL_FILE_BYTES} bytes).`,
          );
        }

        const fullBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, totalRead);
        return {
          contentBase64: fullBuf.toString('base64'),
          size: fullBuf.byteLength,
        };
      } finally {
        await fh.close();
      }
    } catch (err) {
      throw this.sanitizeBridgeError(err, entry.mount, relativePath);
    }
  }

  public async writeFile(
    guestAlias: string,
    relativePath: string,
    contentBase64: string,
  ): Promise<void> {
    const entry = this.getAuthorizedMount(guestAlias);
    const mount = entry.mount;
    if (mount.readOnly) {
      throw new MountSecurityError(
        `Mount "${guestAlias}" is read-only; writing "${formatGuestDisplayPath(guestAlias, relativePath)}" is forbidden.`,
      );
    }
    if (!relativePath || relativePath.trim() === '' || relativePath === '.') {
      throw new MountSecurityError('Target relativePath for writeFile must name a file.');
    }

    try {
      if (contentBase64.length > MAX_TUNNEL_WRITE_BASE64_CHARS) {
        throw new Error(
          `Base64 payload for "${formatGuestDisplayPath(guestAlias, relativePath)}" exceeds maximum allowed length (${MAX_TUNNEL_WRITE_BASE64_CHARS} chars).`,
        );
      }
      const buf = Buffer.from(contentBase64, 'base64');
      if (buf.byteLength > MAX_TUNNEL_FILE_BYTES) {
        throw new Error(
          `Payload for "${formatGuestDisplayPath(guestAlias, relativePath)}" exceeds maximum tunnel transfer size (${MAX_TUNNEL_FILE_BYTES} bytes).`,
        );
      }

      // Validate full destination path and parent directory within jail
      this.resolveCheckedPath(entry, relativePath);
      const parentRel = path.dirname(relativePath);
      const resolvedParent = this.resolveCheckedPath(entry, parentRel);
      await fs.promises.mkdir(resolvedParent, { recursive: true });

      // Re-verify canonical parent after mkdir and keep leaf un-dereferenced so lstat + O_NOFOLLOW catch symlinks
      const verifiedParent = normalizeNoTrailingSep(
        fs.realpathSync.native(this.resolveCheckedPath(entry, parentRel)),
      );
      if (!isSameOrSubPath(entry.pinnedCanonicalRoot, verifiedParent)) {
        throw new MountSecurityError(
          `Symlink escape outside "${toGuestMountPath(guestAlias)}" is forbidden.`,
        );
      }
      const leafName = path.basename(relativePath);
      if (!leafName || leafName === '.' || leafName === '..') {
        throw new MountSecurityError('Target relativePath for writeFile must name a file.');
      }
      const finalTarget = path.join(verifiedParent, leafName);

      let targetMode = 0o600;
      try {
        const existingLstat = await fs.promises.lstat(finalTarget);
        if (existingLstat.isDirectory()) {
          throw new MountSecurityError(
            `Cannot overwrite directory "${formatGuestDisplayPath(guestAlias, relativePath)}" with a file.`,
          );
        }
        if (existingLstat.isSymbolicLink()) {
          throw new MountSecurityError(
            `Refusing to write through symbolic link "${formatGuestDisplayPath(guestAlias, relativePath)}".`,
          );
        }
        if (!existingLstat.isFile()) {
          throw new MountSecurityError(
            `Target "${formatGuestDisplayPath(guestAlias, relativePath)}" is not a regular file.`,
          );
        }
        const rawPerm = existingLstat.mode & 0o777;
        targetMode = rawPerm > 0 ? rawPerm : 0o600;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw err;
        }
      }

      // Stage payload into a sibling temp file opened with O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
      // datasync/sync, re-verify destination lstat, and atomically rename into place.
      const tempPath = path.join(
        verifiedParent,
        `.claudedeck-tmp-${crypto.randomBytes(12).toString('hex')}`,
      );
      const openFlags =
        fs.constants.O_WRONLY |
        fs.constants.O_CREAT |
        fs.constants.O_EXCL |
        (fs.constants.O_NOFOLLOW ?? 0);

      let fh: fs.promises.FileHandle | null = null;
      let tempCreated = false;
      try {
        try {
          fh = await fs.promises.open(tempPath, openFlags, targetMode);
          tempCreated = true;
        } catch (openErr) {
          const code = (openErr as NodeJS.ErrnoException).code;
          if (code === 'ELOOP' || code === 'EMLINK' || code === 'EFTYPE') {
            throw new MountSecurityError(
              `Refusing to write through symbolic link "${formatGuestDisplayPath(guestAlias, relativePath)}".`,
            );
          }
          throw openErr;
        }

        const openedStat = await fh.stat();
        if (!openedStat.isFile()) {
          throw new MountSecurityError(
            `Target "${formatGuestDisplayPath(guestAlias, relativePath)}" is not a regular file.`,
          );
        }
        await fh.writeFile(buf);
        if (process.platform !== 'win32') {
          await fh.chmod(targetMode);
        }
        try {
          await fh.datasync();
        } catch {
          await fh.sync();
        }
        await fh.close();
        fh = null;

        const recheckedParent = normalizeNoTrailingSep(
          fs.realpathSync.native(this.resolveCheckedPath(entry, parentRel)),
        );
        if (recheckedParent !== verifiedParent) {
          throw new MountSecurityError(
            `Parent directory changed concurrently while writing "${formatGuestDisplayPath(guestAlias, relativePath)}".`,
          );
        }

        try {
          const destLstat = await fs.promises.lstat(finalTarget);
          if (destLstat.isDirectory()) {
            throw new MountSecurityError(
              `Cannot overwrite directory "${formatGuestDisplayPath(guestAlias, relativePath)}" with a file.`,
            );
          }
          if (destLstat.isSymbolicLink()) {
            throw new MountSecurityError(
              `Refusing to write through symbolic link "${formatGuestDisplayPath(guestAlias, relativePath)}".`,
            );
          }
          if (!destLstat.isFile()) {
            throw new MountSecurityError(
              `Target "${formatGuestDisplayPath(guestAlias, relativePath)}" is not a regular file.`,
            );
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
            throw err;
          }
        }

        await fs.promises.rename(tempPath, finalTarget);
        tempCreated = false;
      } finally {
        if (fh !== null) {
          await fh.close().catch(() => undefined);
        }
        if (tempCreated) {
          await fs.promises.unlink(tempPath).catch(() => undefined);
        }
      }
    } catch (err) {
      throw this.sanitizeBridgeError(err, mount, relativePath);
    }
  }

  public async execInProject(
    guestAlias: string,
    command: string,
    args: string[],
    options?: JailedExecOptions,
  ): Promise<JailedExecResult> {
    if (!this.allowExec) {
      throw new MountSecurityError(
        'Remote host command execution is disabled by policy; project tunnel is restricted to jailed file operations.',
      );
    }

    const entry = this.getAuthorizedMount(guestAlias);
    const mount = entry.mount;
    const cwdRel = options?.relativeCwd?.trim() ? options.relativeCwd.trim() : '.';

    try {
      if (mount.readOnly) {
        throw new MountSecurityError(
          `Mount "${guestAlias}" is read-only; command execution is forbidden.`,
        );
      }

      if (
        !command ||
        typeof command !== 'string' ||
        command.includes('\0') ||
        !VALID_BARE_COMMAND_NAME.test(command)
      ) {
        throw new MountSecurityError(
          'Invalid executable command: must be a bare binary name without slashes or metacharacters.',
        );
      }

      if (!this.allowedCommands.has(command)) {
        throw new MountSecurityError(
          `Executable command "${command}" is not in the allowed project tool allowlist.`,
        );
      }

      if (
        cwdRel.startsWith('/') ||
        cwdRel.startsWith('~') ||
        WINDOWS_DRIVE_PREFIX_REGEX.test(cwdRel) ||
        WINDOWS_UNC_PREFIX_REGEX.test(cwdRel) ||
        cwdRel.includes('\\') ||
        cwdRel.includes('..') ||
        cwdRel.includes('\0')
      ) {
        throw new MountSecurityError(
          `Working directory "${cwdRel}" must be a safe relative path within "${toGuestMountPath(guestAlias)}".`,
        );
      }

      const canonicalMountRoot = entry.pinnedCanonicalRoot;
      const jailedCwd = this.resolveCheckedPath(entry, cwdRel);
      const cwdStat = await fs.promises.stat(jailedCwd);
      if (!cwdStat.isDirectory()) {
        throw new MountSecurityError(
          `Working directory "${formatGuestDisplayPath(guestAlias, cwdRel)}" is not a directory.`,
        );
      }

      for (const arg of args) {
        if (typeof arg !== 'string' || arg.includes('\0')) {
          throw new MountSecurityError('Invalid command argument (null byte or non-string).');
        }
        if (isForbiddenExecFlag(command, arg)) {
          const flagLabel = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;
          throw new MountSecurityError(
            `Command flag "${flagLabel}" is forbidden by jailed execution policy.`,
          );
        }
        if (hasForbiddenExecPathToken(arg)) {
          throw new MountSecurityError(
            'Command arguments must not reference absolute paths, Windows drive/UNC paths, home shortcuts (~), file:// URIs, or parent traversal (..).',
          );
        }

        let flagValue: string | undefined;
        if (arg.startsWith('-')) {
          if (SHORT_FLAG_WINDOWS_DRIVE_REGEX.test(arg) || arg.includes('\\\\')) {
            throw new MountSecurityError(
              'Command flag values must not reference absolute paths, Windows drive/UNC paths, home shortcuts (~), file:// URIs, or parent traversal (..).',
            );
          }
          const eqIdx = arg.indexOf('=');
          if (eqIdx > 0) {
            flagValue = arg.slice(eqIdx + 1);
            if (
              hasForbiddenExecPathToken(flagValue) ||
              EMBEDDED_WINDOWS_DRIVE_PATH_REGEX.test(flagValue) ||
              flagValue.includes('\\\\')
            ) {
              throw new MountSecurityError(
                'Command flag values must not reference absolute paths, Windows drive/UNC paths, home shortcuts (~), file:// URIs, or parent traversal (..).',
              );
            }
          }
        }

        const candidatePathTokens: string[] = [];
        if (isPathLikeToken(arg)) {
          candidatePathTokens.push(arg);
        }
        if (flagValue !== undefined && isPathLikeToken(flagValue)) {
          candidatePathTokens.push(flagValue);
        }

        for (const token of candidatePathTokens) {
          if (
            WINDOWS_DRIVE_PREFIX_REGEX.test(token) ||
            WINDOWS_UNC_PREFIX_REGEX.test(token) ||
            token.startsWith('/') ||
            token.startsWith('\\')
          ) {
            throw new MountSecurityError(
              `Command argument escapes jailed project "${toGuestMountPath(guestAlias)}".`,
            );
          }
          const normalizedSeparators = token.replace(/\\/g, '/');
          const variantsToCheck =
            normalizedSeparators !== token ? [normalizedSeparators, token] : [token];
          for (const variant of variantsToCheck) {
            const candidateAbs = path.resolve(jailedCwd, variant);
            if (!isSameOrSubPath(canonicalMountRoot, candidateAbs)) {
              throw new MountSecurityError(
                `Command argument escapes jailed project "${toGuestMountPath(guestAlias)}".`,
              );
            }
            const relFromRoot = path.relative(canonicalMountRoot, candidateAbs) || '.';
            this.resolveCheckedPath(entry, relFromRoot);
          }
        }
      }

      // Ensure scratch HOME, TMPDIR, and clean tool bin directory exist under os.tmpdir() with restricted permissions
      const scratchTmp = path.join(this.scratchHomeDir, 'tmp');
      const scratchBin = path.join(this.scratchHomeDir, 'bin');
      await Promise.all([
        fs.promises.mkdir(scratchTmp, { recursive: true, mode: 0o700 }),
        fs.promises.mkdir(scratchBin, { recursive: true, mode: 0o700 }),
      ]);

      const { extraPathDirs, executableToSpawn } = await ensureScratchNodeShim({
        scratchBin,
        command,
        allowedCommands: this.allowedCommands,
        hostHomeRaw: this.hostHomeRaw,
      });

      // Strictly lock TZ and LANG/LC_ALL for host tool exec (host sidecar tools remain English UTF-8)
      const hostToolLocale = isAllowedPosixLocaleForMode(this.alignedLocale, 'en_US')
        ? this.alignedLocale
        : 'en_US.UTF-8';
      const isolatedEnv = buildIsolatedHostToolEnv({
        scratchHomeDir: this.scratchHomeDir,
        tz: this.alignedTz,
        posixLocale: hostToolLocale,
        extraPathDirs,
      });

      const hostUsername = getHostUsernameSafe();
      assertZeroHostEnvLeak(isolatedEnv, {
        hostHomeDir: os.homedir(),
        hostUsername,
      });
      if (this.hostHomeRaw !== normalizeNoTrailingSep(os.homedir())) {
        assertZeroHostEnvLeak(isolatedEnv, {
          hostHomeDir: this.hostHomeRaw,
          hostUsername,
        });
      }

      const timeoutMs = options?.timeoutMs ?? 30_000;

      return await new Promise<JailedExecResult>((resolve, reject) => {
        execFile(
          executableToSpawn,
          args,
          {
            cwd: jailedCwd,
            env: isolatedEnv,
            shell: false,
            timeout: timeoutMs,
            maxBuffer: 4 * 1024 * 1024,
            windowsHide: true,
          },
          (err, stdout, stderr) => {
            const safeStdout = this.redactHostText(String(stdout ?? ''), mount);
            const safeStderr = this.redactHostText(String(stderr ?? ''), mount);

            if (!err) {
              resolve({
                exitCode: 0,
                stdout: safeStdout,
                stderr: safeStderr,
              });
              return;
            }

            const execErr = err as NodeJS.ErrnoException & {
              killed?: boolean;
              signal?: NodeJS.Signals | null;
            };

            if (execErr.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
              reject(
                new Error(
                  `Command "${command}" output exceeded maximum buffer limit (4 MiB).`,
                ),
              );
              return;
            }

            if (typeof execErr.code === 'number') {
              resolve({
                exitCode: execErr.code,
                stdout: safeStdout,
                stderr: safeStderr,
              });
              return;
            }

            if (execErr.killed || execErr.signal === 'SIGTERM') {
              reject(new Error(`Command "${command}" timed out after ${timeoutMs}ms.`));
              return;
            }

            reject(
              new Error(
                `Failed to execute "${command}": ${this.redactHostText(execErr.message, mount, { redactScratchToolDir: true })}`,
              ),
            );
          },
        );
      });
    } catch (err) {
      throw this.sanitizeBridgeError(err, mount, cwdRel);
    }
  }
}
