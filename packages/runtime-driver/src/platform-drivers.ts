import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  HostRuntimeCapabilitiesSchema,
  assertZeroHostEnvLeak,
  buildIsolatedHostToolEnv,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  type HostRuntimeCapabilities,
  type Profile,
  type RuntimeMode,
} from '@claudedeck/shared';
import {
  deriveProfileNetworkAllocation,
  type MaterializedProfileBundle,
} from './bundle-generator.js';

const execFileAsync = promisify(execFile);

const UNIX_STANDARD_BIN_DIRS: readonly string[] = [
  '/opt/homebrew/bin',
  '/usr/local/bin',
  '/usr/bin',
  '/bin',
  '/usr/sbin',
  '/sbin',
];

const WINDOWS_STANDARD_BIN_DIRS: readonly string[] = [
  'C:\\Program Files\\Docker\\Docker\\resources\\bin',
  'C:\\Program Files\\Lima\\bin',
  'C:\\ProgramData\\chocolatey\\bin',
  'C:\\Windows\\System32',
];

const DEFAULT_WINDOWS_SYSTEM32_DIR = 'C:\\Windows\\System32';
const SAFE_VM_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;
const SAFE_PROFILE_ID_REGEX = /^[0-9a-fA-F-]{8,64}$/;
const SAFE_MAC_REGEX = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;
const SAFE_HOSTNAME_REGEX = /^[A-Za-z][A-Za-z0-9-]{1,13}[A-Za-z0-9]$/;
const SAFE_GUEST_USER_REGEX = /^[a-z][a-z0-9_]{2,23}$/;
const SAFE_GUEST_HOME_REGEX = /^\/home\/[a-zA-Z][a-zA-Z0-9._-]{0,62}$/;
const DEFAULT_EXEC_TIMEOUT_MS = 60_000;

export interface DetectHostRuntimeCapabilitiesOptions {
  platform?: NodeJS.Platform;
  arch?: string;
  extraBinDirs?: readonly string[];
  /** Optional override for standard search directories (primarily for deterministic testing). */
  standardBinDirs?: readonly string[];
  /** Optional override for Windows System32 path (default: C:\Windows\System32). */
  windowsSystem32Dir?: string;
}

export interface HostCommandSpec {
  binary: string;
  args: string[];
  description: string;
  requiresShell: false;
}

export interface HostCommandExecutionResult {
  stdout: string;
  stderr: string;
  command: HostCommandSpec;
  env: Record<string, string>;
}

export type HostCommandRunner = (
  binary: string,
  args: readonly string[],
  options: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    timeout: number;
    windowsHide: true;
  },
) => Promise<{ stdout: string; stderr: string }>;

export interface LimaVmOrchestratorOptions {
  limactlPath?: string;
  scratchRootDir?: string;
  limaHomeDir?: string;
  tz?: string;
  posixLocale?: string;
  timeoutMs?: number;
  hostHomeDir?: string;
  hostUsername?: string;
  commandRunner?: HostCommandRunner;
}

export interface LinuxNativeNetnsGatewayListener {
  slot: number;
  proxyGatewayIp: string;
  dedicatedMixedPort: number;
  dedicatedDnsPort: number;
  mihomoListenAddress: string;
  guestIp: string;
  vncPort: number;
  browserVncPort: number;
  workspaceVncTarget: string;
  browserVncTarget: string;
}

export interface LinuxNativeNetnsPlan {
  profileId: string;
  netnsName: string;
  vethHost: string;
  vethGuest: 'eth0';
  gatewayCidr: string;
  guestCidr: string;
  proxyGatewayIp: string;
  guestIp: string;
  dedicatedMixedPort: number;
  dedicatedDnsPort: number;
  macAddress: string;
  hostname: string;
  nftablesPath: string;
  bootstrapEnvPath: string;
  vncPort: number;
  browserVncPort: number;
  gatewayListener: LinuxNativeNetnsGatewayListener;
  operatorNotes: string[];
  setupCommands: HostCommandSpec[];
  bootstrapCommand: HostCommandSpec;
  teardownCommands: HostCommandSpec[];
}

function isExecutableFileSync(candidatePath: string, targetPlatform: NodeJS.Platform): boolean {
  if (!candidatePath) return false;
  try {
    const stat = fs.statSync(candidatePath);
    if (!stat.isFile()) return false;
    if (targetPlatform === 'win32') {
      fs.accessSync(candidatePath, fs.constants.R_OK);
      return true;
    }
    fs.accessSync(candidatePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findBinaryInDirs(
  binaryName: string,
  searchDirs: readonly string[],
  targetPlatform: NodeJS.Platform,
): string | null {
  for (const dir of searchDirs) {
    if (!dir) continue;
    const candidate = path.join(dir, binaryName);
    if (isExecutableFileSync(candidate, targetPlatform)) {
      return candidate;
    }
  }
  return null;
}

function assertSafeVmName(vmName: string): string {
  const trimmed = vmName.trim();
  if (!SAFE_VM_NAME_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid Lima VM name "${vmName}": must match ${SAFE_VM_NAME_REGEX.source}.`,
    );
  }
  return trimmed;
}

function assertSafeProfileId(profileId: string): string {
  const trimmed = profileId.trim();
  if (!SAFE_PROFILE_ID_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid profileId "${profileId}": must match ${SAFE_PROFILE_ID_REGEX.source}.`,
    );
  }
  return trimmed;
}

function assertSafePathArg(inputPath: string, label: string): string {
  const trimmed = inputPath.trim();
  if (!trimmed) {
    throw new Error(`${label} must be a non-empty path.`);
  }
  if (trimmed.includes('\0') || trimmed.includes('\n') || trimmed.includes('\r')) {
    throw new Error(`${label} contains forbidden control characters.`);
  }
  if (trimmed.startsWith('-')) {
    throw new Error(`${label} must not start with '-' (argument injection guard).`);
  }
  const normalizedSegments = trimmed.replace(/\\/g, '/').split('/');
  if (normalizedSegments.includes('..')) {
    throw new Error(`${label} must not contain '..' path traversal segments.`);
  }
  return trimmed;
}

function getSafeHostUsername(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

function psSingleQuote(value: string): string {
  if (value.includes('\0') || value.includes('\r') || value.includes('\n')) {
    throw new Error('Refusing to embed control characters into PowerShell script literal.');
  }
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Strict POSIX single-quote escaping (`'...'`, escaping embedded `'` as `'\''`).
 * Rejects NUL/CR/LF control characters so paths with spaces or metacharacters
 * execute safely in `zsh`, `bash`, and POSIX `sh` without interpolation.
 */
export function posixShellQuote(value: string): string {
  if (value.includes('\0') || value.includes('\r') || value.includes('\n')) {
    throw new Error('Refusing to embed control characters into POSIX shell literal.');
  }
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export interface BuildClaudeCodeLaunchCommandParams {
  limaHomeDir: string;
  limactlPath: string;
  vmName: string;
  profileStateDir: string;
}

/**
 * Builds a copy-paste-safe POSIX host terminal command to enter the isolated guest
 * Claude Code clean-room shell (`claudedeck-code-shell`) even when `limaHomeDir`
 * or `limactlPath` contains spaces (e.g. `~/Library/Application Support/Claude-VM/lima`).
 */
export function buildClaudeCodeLaunchCommand(params: BuildClaudeCodeLaunchCommandParams): string {
  const safeVm = assertSafeVmName(params.vmName);
  const safeLimaHome = assertSafePathArg(params.limaHomeDir, 'limaHomeDir');
  const safeLimactl = assertSafePathArg(params.limactlPath, 'limactlPath');
  const safeStateDir = assertSafePathArg(params.profileStateDir, 'profileStateDir')
    .replace(/\\/g, '/')
    .replace(/\/+$/, '');
  const wrapperPath = `${safeStateDir}/bin/claudedeck-code-shell`;
  return `env LIMA_HOME=${posixShellQuote(safeLimaHome)} ${posixShellQuote(safeLimactl)} shell --workdir / ${safeVm} -- sudo -n ${posixShellQuote(wrapperPath)}`;
}

export type HostTerminalExecFileFn = (
  file: string,
  args: readonly string[],
  options: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    timeout: number;
    windowsHide: boolean;
  },
) => Promise<{ stdout?: string; stderr?: string } | void>;

export interface LaunchHostTerminalForProfileOptions {
  profileId: string;
  profileName: string;
  claudeCodeLaunchCmd: string;
  runtimeScratchDir: string;
  platform?: NodeJS.Platform;
  windowsSystem32Dir?: string;
  linuxTerminalSearchDirs?: readonly string[];
  execFileImpl?: HostTerminalExecFileFn;
}

export interface LaunchHostTerminalForProfileResult {
  launched: boolean;
  launcherPath: string | null;
  commandPreview: string;
}

const SAFE_BARE_UNQUOTED_CHAR_REGEX = /^[A-Za-z0-9._/:=-]$/;
const SAFE_UNQUOTED_EMIT_TOKEN_REGEX = /^(?:--?[A-Za-z0-9][A-Za-z0-9._=-]*|\/|[A-Za-z0-9._-]+)$/;
const SAFE_ENV_KEY_REGEX = /^[A-Z_][A-Z0-9_]*$/;

interface ParsedClaudeLaunchCommand {
  envEntries: Array<[string, string]>;
  executable: string;
  args: string[];
  canonicalPosixCmd: string;
}

function parseSafeClaudeLaunchCommand(rawCmd: string): ParsedClaudeLaunchCommand {
  const trimmed = rawCmd.trim();
  if (!trimmed) {
    throw new Error('claudeCodeLaunchCmd must be a non-empty command string.');
  }
  if (trimmed.includes('\0') || trimmed.includes('\r') || trimmed.includes('\n')) {
    throw new Error('claudeCodeLaunchCmd contains forbidden control characters.');
  }

  const tokens: string[] = [];
  let current = '';
  let hasTokenChars = false;
  let i = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i]!;
    if (ch === ' ' || ch === '\t') {
      if (hasTokenChars) {
        tokens.push(current);
        current = '';
        hasTokenChars = false;
      }
      i += 1;
      continue;
    }

    if (ch === "'") {
      hasTokenChars = true;
      i += 1;
      let closed = false;
      while (i < trimmed.length) {
        const inner = trimmed[i]!;
        if (inner === "'") {
          closed = true;
          i += 1;
          break;
        }
        current += inner;
        i += 1;
      }
      if (!closed) {
        throw new Error('claudeCodeLaunchCmd has an unterminated single-quoted literal.');
      }
      if (trimmed.slice(i, i + 2) === "\\'") {
        current += "'";
        i += 2;
      }
      continue;
    }

    if (ch === '"') {
      hasTokenChars = true;
      i += 1;
      let closed = false;
      while (i < trimmed.length) {
        const inner = trimmed[i]!;
        if (inner === '"') {
          closed = true;
          i += 1;
          break;
        }
        if (inner === '$' || inner === '`' || inner === '\\') {
          throw new Error(
            `Refusing unsafe expansion character "${inner}" inside double-quoted claudeCodeLaunchCmd.`,
          );
        }
        current += inner;
        i += 1;
      }
      if (!closed) {
        throw new Error('claudeCodeLaunchCmd has an unterminated double-quoted literal.');
      }
      continue;
    }

    if (!SAFE_BARE_UNQUOTED_CHAR_REGEX.test(ch)) {
      throw new Error(
        `Refusing unsafe unquoted shell metacharacter "${ch}" in claudeCodeLaunchCmd.`,
      );
    }
    hasTokenChars = true;
    current += ch;
    i += 1;
  }

  if (hasTokenChars) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    throw new Error('claudeCodeLaunchCmd parsed to zero arguments.');
  }

  let cursor = 0;
  if (tokens[cursor] === 'env') {
    cursor += 1;
  }

  const envEntries: Array<[string, string]> = [];
  while (cursor < tokens.length) {
    const candidate = tokens[cursor]!;
    const eqIdx = candidate.indexOf('=');
    if (eqIdx > 0) {
      const key = candidate.slice(0, eqIdx);
      const val = candidate.slice(eqIdx + 1);
      if (SAFE_ENV_KEY_REGEX.test(key)) {
        envEntries.push([key, val]);
        cursor += 1;
        continue;
      }
    }
    break;
  }

  const executable = tokens[cursor];
  if (!executable || executable.startsWith('-')) {
    throw new Error('claudeCodeLaunchCmd is missing a valid executable path.');
  }
  const args = tokens.slice(cursor + 1);

  const formattedArgs = args.map((arg, idx) => {
    const isLastArg = idx === args.length - 1;
    if (!isLastArg && SAFE_UNQUOTED_EMIT_TOKEN_REGEX.test(arg)) {
      return arg;
    }
    return arg.startsWith('/') || !SAFE_UNQUOTED_EMIT_TOKEN_REGEX.test(arg)
      ? posixShellQuote(arg)
      : arg;
  });

  const cmdTail = [posixShellQuote(executable), ...formattedArgs].join(' ');
  const canonicalPosixCmd =
    envEntries.length > 0
      ? `env ${envEntries.map(([k, v]) => `${k}=${posixShellQuote(v)}`).join(' ')} ${cmdTail}`
      : cmdTail;

  return {
    envEntries,
    executable,
    args,
    canonicalPosixCmd,
  };
}

async function ensureSafeNonSymlinkScratchDir(rawDir: string): Promise<string> {
  const safeRaw = assertSafePathArg(rawDir, 'runtimeScratchDir');
  const resolved = path.resolve(safeRaw);
  const parsedRoot = path.parse(resolved).root;

  // Walk upward from `resolved` to the deepest existing ancestor (without rejecting macOS `/var -> private/var` root firmlink)
  // and verify that the deepest existing directory (or `resolved` itself if present) is NOT a symlink.
  let probe = resolved;
  const toVerifyAfterMkdir: string[] = [];
  while (probe !== parsedRoot) {
    let st: fs.Stats | null = null;
    try {
      st = await fs.promises.lstat(probe);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ENOENT') {
        throw err;
      }
    }
    if (st !== null) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(
          `Security violation: runtimeScratchDir path "${probe}" is a symlink or not a directory.`,
        );
      }
      break;
    }
    toVerifyAfterMkdir.unshift(probe);
    const parent = path.dirname(probe);
    if (parent === probe) {
      break;
    }
    probe = parent;
  }

  await fs.promises.mkdir(resolved, { recursive: true, mode: 0o700 });
  for (const createdSeg of toVerifyAfterMkdir) {
    const segStat = await fs.promises.lstat(createdSeg);
    if (segStat.isSymbolicLink() || !segStat.isDirectory()) {
      throw new Error(
        `Security violation: created runtimeScratchDir segment "${createdSeg}" is a symlink or not a directory.`,
      );
    }
  }
  const dirStat = await fs.promises.lstat(resolved);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Security violation: runtimeScratchDir "${resolved}" is not a real directory.`);
  }
  await fs.promises.chmod(resolved, 0o700).catch(() => undefined);
  return resolved;
}

async function writeSafeLauncherFile(
  scratchDir: string,
  fileName: string,
  content: string,
): Promise<string> {
  const targetPath = path.join(scratchDir, fileName);
  try {
    const existing = await fs.promises.lstat(targetPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error(
        `Security violation: refusing to overwrite symlink or non-regular file at "${targetPath}".`,
      );
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== 'ENOENT') {
      throw err;
    }
  }

  const tmpPath = path.join(
    scratchDir,
    `.${fileName}.${process.pid}.${Date.now()}-${Math.random().toString(16).slice(2, 8)}.tmp`,
  );
  await fs.promises.writeFile(tmpPath, content, { encoding: 'utf8', mode: 0o700, flag: 'wx' });
  await fs.promises.chmod(tmpPath, 0o700);
  await fs.promises.rename(tmpPath, targetPath);

  const finalStat = await fs.promises.lstat(targetPath);
  if (finalStat.isSymbolicLink() || !finalStat.isFile()) {
    await fs.promises.rm(targetPath, { force: true }).catch(() => undefined);
    throw new Error(`Security violation: launcher file "${targetPath}" failed post-write lstat check.`);
  }
  return targetPath;
}

const HOST_GUI_LAUNCH_ALLOWLIST_KEYS: readonly string[] = [
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TERM',
  'TMPDIR',
  'DISPLAY',
  'WAYLAND_DISPLAY',
  'XAUTHORITY',
  'XDG_RUNTIME_DIR',
  'DBUS_SESSION_BUS_ADDRESS',
  '__CF_USER_TEXT_ENCODING',
  'SystemRoot',
  'WINDIR',
  'COMSPEC',
  'PATHEXT',
  'TEMP',
  'TMP',
  'USERPROFILE',
  'LOCALAPPDATA',
  'APPDATA',
];

function buildSafeHostTerminalLaunchEnv(targetPlatform: NodeJS.Platform): Record<string, string> {
  const env: Record<string, string> = {
    PATH:
      targetPlatform === 'win32'
        ? WINDOWS_STANDARD_BIN_DIRS.join(';')
        : UNIX_STANDARD_BIN_DIRS.join(':'),
  };
  for (const key of HOST_GUI_LAUNCH_ALLOWLIST_KEYS) {
    const val = process.env[key];
    if (typeof val === 'string' && val.length > 0 && !val.includes('\0')) {
      env[key] = val;
    }
  }
  return env;
}

/**
 * Writes an isolated `0o700` host launcher script (validated via `lstat` non-symlink checks
 * and zero unescaped shell interpolation) and opens it in the user's native host terminal:
 *   - `darwin`: `<runtimeScratchDir>/launch-claude-code.command` opened via `/usr/bin/open` (`shell: false`, zero AppleEvents TCC prompt).
 *   - `win32`: `<runtimeScratchDir>/launch-claude-code.ps1` opened via `cmd.exe /c start "" powershell.exe -NoExit -ExecutionPolicy Bypass -File <ps1Path>`.
 *   - `linux`: `<runtimeScratchDir>/launch-claude-code.sh` opened via `x-terminal-emulator` / `gnome-terminal` / `konsole` / `xterm`.
 */
export async function launchHostTerminalForProfile(
  options: LaunchHostTerminalForProfileOptions,
): Promise<LaunchHostTerminalForProfileResult> {
  assertSafeProfileId(options.profileId);
  const parsed = parseSafeClaudeLaunchCommand(options.claudeCodeLaunchCmd);
  const targetPlatform = options.platform ?? process.platform;
  const scratchDir = await ensureSafeNonSymlinkScratchDir(options.runtimeScratchDir);
  const launchEnv = buildSafeHostTerminalLaunchEnv(targetPlatform);

  const runner: HostTerminalExecFileFn =
    options.execFileImpl ??
    (async (file, args, execOpts) => {
      const res = await execFileAsync(file, [...args], execOpts);
      return {
        stdout: typeof res.stdout === 'string' ? res.stdout : String(res.stdout),
        stderr: typeof res.stderr === 'string' ? res.stderr : String(res.stderr),
      };
    });

  if (targetPlatform === 'darwin') {
    const zshScript = ['#!/bin/zsh', 'set -e', 'clear', `exec ${parsed.canonicalPosixCmd}`, ''].join(
      '\n',
    );
    const launcherPath = await writeSafeLauncherFile(
      scratchDir,
      'launch-claude-code.command',
      zshScript,
    );
    await runner('/usr/bin/open', [launcherPath], {
      cwd: scratchDir,
      env: launchEnv,
      shell: false,
      timeout: 15_000,
      windowsHide: false,
    });
    return {
      launched: true,
      launcherPath,
      commandPreview: parsed.canonicalPosixCmd,
    };
  }

  if (targetPlatform === 'win32') {
    const psEnvLines = parsed.envEntries.map(
      ([k, v]) => `$env:${k} = ${psSingleQuote(v)}`,
    );
    const psInvokeLine = `& ${[parsed.executable, ...parsed.args]
      .map((arg) => psSingleQuote(arg))
      .join(' ')}`;
    const psScript = [
      'Set-StrictMode -Version Latest',
      "$ErrorActionPreference = 'Stop'",
      'Clear-Host',
      ...psEnvLines,
      psInvokeLine,
      '',
    ].join('\r\n');
    const launcherPath = await writeSafeLauncherFile(
      scratchDir,
      'launch-claude-code.ps1',
      psScript,
    );
    const sys32Dir = options.windowsSystem32Dir ?? DEFAULT_WINDOWS_SYSTEM32_DIR;
    const cmdExe = path.win32.join(sys32Dir, 'cmd.exe');
    await runner(
      cmdExe,
      [
        '/c',
        'start',
        '',
        'powershell.exe',
        '-NoExit',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        launcherPath,
      ],
      {
        cwd: scratchDir,
        env: launchEnv,
        shell: false,
        timeout: 15_000,
        windowsHide: true,
      },
    );
    return {
      launched: true,
      launcherPath,
      commandPreview: parsed.canonicalPosixCmd,
    };
  }

  if (targetPlatform === 'linux') {
    const bashScript = [
      '#!/usr/bin/env bash',
      'set -e',
      'clear',
      `exec ${parsed.canonicalPosixCmd}`,
      '',
    ].join('\n');
    const launcherPath = await writeSafeLauncherFile(
      scratchDir,
      'launch-claude-code.sh',
      bashScript,
    );

    const terminalCandidates: ReadonlyArray<{
      name: string;
      buildArgs: (scriptPath: string) => string[];
    }> = [
      { name: 'x-terminal-emulator', buildArgs: (p) => ['-e', p] },
      { name: 'gnome-terminal', buildArgs: (p) => ['--', p] },
      { name: 'konsole', buildArgs: (p) => ['-e', p] },
      { name: 'xterm', buildArgs: (p) => ['-e', p] },
    ];

    const searchDirs = options.linuxTerminalSearchDirs ?? UNIX_STANDARD_BIN_DIRS;
    for (const candidate of terminalCandidates) {
      let resolvedBin = findBinaryInDirs(candidate.name, searchDirs, 'linux');
      if (
        resolvedBin === null &&
        options.execFileImpl !== undefined &&
        options.linuxTerminalSearchDirs === undefined
      ) {
        resolvedBin = `/usr/bin/${candidate.name}`;
      }
      if (!resolvedBin) {
        continue;
      }
      try {
        await runner(resolvedBin, candidate.buildArgs(launcherPath), {
          cwd: scratchDir,
          env: launchEnv,
          shell: false,
          timeout: 15_000,
          windowsHide: false,
        });
        return {
          launched: true,
          launcherPath,
          commandPreview: parsed.canonicalPosixCmd,
        };
      } catch {
        // Try next installed terminal emulator candidate
      }
    }

    return {
      launched: false,
      launcherPath,
      commandPreview: parsed.canonicalPosixCmd,
    };
  }

  return {
    launched: false,
    launcherPath: null,
    commandPreview: parsed.canonicalPosixCmd,
  };
}

function isSafeExtraBinDirSync(dirPath: string, targetPlatform: NodeJS.Platform): boolean {
  const trimmed = dirPath.trim();
  if (!trimmed) return false;
  if (targetPlatform === 'win32' || process.platform === 'win32') {
    return true;
  }
  try {
    const stat = fs.statSync(trimmed);
    if (!stat.isDirectory()) return false;
    return (stat.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

/**
 * Probes host runtime capabilities strictly via fixed safe filesystem paths (zero shell invocation,
 * never reading untrusted `process.env.PATH`).
 */
export function detectHostRuntimeCapabilities(
  options: DetectHostRuntimeCapabilitiesOptions = {},
): HostRuntimeCapabilities {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const isWindows = platform === 'win32';
  const exeSuffix = isWindows ? '.exe' : '';

  const defaultStandardDirs = isWindows ? WINDOWS_STANDARD_BIN_DIRS : UNIX_STANDARD_BIN_DIRS;
  const standardDirs = options.standardBinDirs ?? defaultStandardDirs;
  const safeExtraDirs = (options.extraBinDirs ?? [])
    .map((dir) => dir.trim())
    .filter((dir) => isSafeExtraBinDirSync(dir, platform));
  const searchDirs = Array.from(new Set([...safeExtraDirs, ...standardDirs]));

  const limactlPath = findBinaryInDirs(`limactl${exeSuffix}`, searchDirs, platform);
  const dockerPath = findBinaryInDirs(`docker${exeSuffix}`, searchDirs, platform);
  const mihomoPath = findBinaryInDirs(`mihomo${exeSuffix}`, searchDirs, platform);

  let hasNativeNetns = false;
  if (platform === 'linux') {
    const unsharePath = findBinaryInDirs('unshare', searchDirs, platform);
    const ipPath = findBinaryInDirs('ip', searchDirs, platform);
    const nftPath = findBinaryInDirs('nft', searchDirs, platform);
    hasNativeNetns = Boolean(unsharePath && ipPath && nftPath);
  }

  let hasWsl = false;
  if (isWindows) {
    const wslSearchDirs = Array.from(
      new Set([
        ...safeExtraDirs,
        options.windowsSystem32Dir ?? DEFAULT_WINDOWS_SYSTEM32_DIR,
      ]),
    );
    hasWsl = findBinaryInDirs('wsl.exe', wslSearchDirs, platform) !== null;
  }

  const hasLimactl = limactlPath !== null;
  const hasDocker = dockerPath !== null;
  const hasMihomo = mihomoPath !== null;

  const recommendedMode: RuntimeMode =
    hasLimactl || hasNativeNetns ? 'local-container' : 'preview-sandbox';

  return HostRuntimeCapabilitiesSchema.parse({
    platform,
    arch,
    hasLimactl,
    limactlPath,
    hasDocker,
    dockerPath,
    hasMihomo,
    mihomoPath,
    hasNativeNetns,
    hasWsl,
    supportsNativeIsolatedWindow: true,
    recommendedMode,
  });
}

/**
 * Pure command-spec builder to ensure/start a Lima Debian 13 base VM non-interactively.
 */
export function buildEnsureBaseVmCommand(
  vmName: string,
  limaYamlPath: string,
  limactlBinary = 'limactl',
): HostCommandSpec {
  const safeVm = assertSafeVmName(vmName);
  const safeYaml = assertSafePathArg(limaYamlPath, 'limaYamlPath');
  const safeBin = assertSafePathArg(limactlBinary, 'limactlBinary');

  return {
    binary: safeBin,
    args: ['start', '--tty=false', `--name=${safeVm}`, safeYaml],
    description: `Ensure and start Lima base VM "${safeVm}" using ${safeYaml}`,
    requiresShell: false,
  };
}

const INSTALL_STAGED_BUNDLE_GUEST_SCRIPT = [
  'set -euo pipefail',
  'PROFILE_ID="$1"',
  'STAGE_DIR="$2"',
  'TARGET_DIR="/var/lib/claudedeck/${PROFILE_ID}"',
  'TMP_TARGET="/var/lib/claudedeck/.${PROFILE_ID}.tmp.$$"',
  'PREV_TARGET="/var/lib/claudedeck/.${PROFILE_ID}.prev.$$"',
  'cleanup() {',
  '  if [[ ! -e "${TARGET_DIR}" && -e "${PREV_TARGET}" ]]; then',
  '    if [[ -d "${TMP_TARGET}/homes" && ! -e "${PREV_TARGET}/homes" ]]; then',
  '      mv "${TMP_TARGET}/homes" "${PREV_TARGET}/homes" 2>/dev/null || true',
  '    fi',
  '    mv "${PREV_TARGET}" "${TARGET_DIR}" 2>/dev/null || true',
  '  fi',
  '  rm -rf "${TMP_TARGET}" "${STAGE_DIR}"',
  '}',
  'trap cleanup ERR',
  'if [[ ! -d "${STAGE_DIR}" || -L "${STAGE_DIR}" ]]; then',
  '  echo "Staged bundle directory is missing or unsafe: ${STAGE_DIR}" >&2',
  '  exit 1',
  'fi',
  'if [[ -f "${STAGE_DIR}/bootstrap.env" ]]; then',
  '  SRC_DIR="${STAGE_DIR}"',
  'elif [[ -f "${STAGE_DIR}/${PROFILE_ID}/bootstrap.env" ]]; then',
  '  SRC_DIR="${STAGE_DIR}/${PROFILE_ID}"',
  'else',
  '  echo "Staged profile bundle missing bootstrap.env in ${STAGE_DIR}" >&2',
  '  exit 1',
  'fi',
  'if [[ -n "$(find "${SRC_DIR}" -type l -print -quit)" ]]; then',
  '  echo "Refusing symlink inside staged bundle ${SRC_DIR}" >&2',
  '  exit 1',
  'fi',
  'install -d -m 0711 -o root -g root /var/lib/claudedeck',
  'rm -rf "${TMP_TARGET}" "${PREV_TARGET}"',
  'install -d -m 0711 -o root -g root "${TMP_TARGET}"',
  'cp -R "${SRC_DIR}/." "${TMP_TARGET}/"',
  'chown -R root:root "${TMP_TARGET}"',
  'chmod 0711 "${TMP_TARGET}"',
  'find "${TMP_TARGET}" -mindepth 1 -type d -exec chmod 0700 {} +',
  'find "${TMP_TARGET}" -type f -exec chmod 0600 {} +',
  'if [[ -e "${TARGET_DIR}" ]]; then',
  '  mv "${TARGET_DIR}" "${PREV_TARGET}"',
  '  if [[ -d "${PREV_TARGET}/homes" && ! -L "${PREV_TARGET}/homes" ]]; then',
  '    mv "${PREV_TARGET}/homes" "${TMP_TARGET}/homes"',
  '  fi',
  'fi',
  'mv "${TMP_TARGET}" "${TARGET_DIR}"',
  'rm -rf "${PREV_TARGET}" "${STAGE_DIR}"',
  'trap - ERR',
].join('\n');

/**
 * Pure command-spec builder to stage ONLY the materialized profile bundle files from the host
 * into the guest Lima VM at `/var/lib/claudedeck/<profileId>` without mounting host `$HOME`.
 *
 * Uses a safe three-step pipeline to avoid direct `limactl copy -r` into root-owned
 * `/var/lib/claudedeck/<profileId>` and prevent nested `<id>/<id>` directories on re-staging:
 *   1. Remove any prior `/tmp/claudedeck-stage-<profileId>` directory inside the VM.
 *   2. Copy the host bundle into the clean temporary staging dir `/tmp/claudedeck-stage-<profileId>`.
 *   3. Atomically install into root-owned `0700 /var/lib/claudedeck/<profileId>` via `sudo -n` and clean up.
 */
export function buildStageBundleToLimaCommand(
  vmName: string,
  hostBundleDir: string,
  profileId: string,
  limactlBinary = 'limactl',
): HostCommandSpec[] {
  const safeVm = assertSafeVmName(vmName);
  const safeHostBundleDir = assertSafePathArg(hostBundleDir, 'hostBundleDir');
  const safeProfileId = assertSafeProfileId(profileId);
  const safeBin = assertSafePathArg(limactlBinary, 'limactlBinary');
  const guestStageDir = `/tmp/claudedeck-stage-${safeProfileId}`;
  const guestTargetDir = `/var/lib/claudedeck/${safeProfileId}`;

  return [
    {
      binary: safeBin,
      args: [
        'shell',
        '--workdir',
        '/',
        safeVm,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/rm',
        '-rf',
        '--',
        guestStageDir,
      ],
      description: `Remove any previous staging directory ${guestStageDir} in Lima VM "${safeVm}"`,
      requiresShell: false,
    },
    {
      binary: safeBin,
      args: ['copy', '-r', safeHostBundleDir, `${safeVm}:${guestStageDir}`],
      description: `Copy isolated profile bundle ${safeHostBundleDir} into Lima VM "${safeVm}" temporary staging directory ${guestStageDir}`,
      requiresShell: false,
    },
    {
      binary: safeBin,
      args: [
        'shell',
        '--workdir',
        '/',
        safeVm,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/bash',
        '-c',
        INSTALL_STAGED_BUNDLE_GUEST_SCRIPT,
        '--',
        safeProfileId,
        guestStageDir,
      ],
      description: `Atomically install staged profile bundle from ${guestStageDir} into ${guestTargetDir} in Lima VM "${safeVm}"`,
      requiresShell: false,
    },
  ];
}

/**
 * Pure command-spec builder to bootstrap an isolated profile namespace inside a running Lima VM
 * using `/opt/claudedeck/guest/profile-netns-init.sh --env-file <guestBundleDir>/bootstrap.env`.
 *
 * NOTE: Because `lima-base.yaml` mounts zero host `$HOME` paths, `bundleDir` MUST refer to the
 * guest-staged directory inside the Lima VM (typically `/var/lib/claudedeck/<profileId>` copied
 * via `buildStageBundleToLimaCommand()`), NOT an unmounted host path.
 */
export function buildStartProfileNamespaceCommand(
  vmName: string,
  bundleDir: string,
  limactlBinary = 'limactl',
): HostCommandSpec {
  const safeVm = assertSafeVmName(vmName);
  const safeBundleDir = assertSafePathArg(bundleDir, 'bundleDir');
  const safeBin = assertSafePathArg(limactlBinary, 'limactlBinary');
  const posixBundleDir = safeBundleDir.replace(/\\/g, '/').replace(/\/+$/, '');
  const bootstrapEnvPath = `${posixBundleDir}/bootstrap.env`;

  return {
    binary: safeBin,
    args: [
      'shell',
      '--workdir',
      '/',
      safeVm,
      '--',
      'sudo',
      '-n',
      '/opt/claudedeck/guest/profile-netns-init.sh',
      '--env-file',
      bootstrapEnvPath,
    ],
    description: `Start isolated profile namespace in Lima VM "${safeVm}" from ${bootstrapEnvPath}`,
    requiresShell: false,
  };
}

const STOP_NAMESPACE_GUEST_SCRIPT = [
  'set -euo pipefail',
  'PROFILE_ID="$1"',
  'NETNS_NAME="$2"',
  'VETH_HOST="$3"',
  'rm -f "/var/lib/claudedeck/${PROFILE_ID}"/*.pid 2>/dev/null || true',
  'if command -v ip >/dev/null 2>&1 && ip netns list 2>/dev/null | awk \'{print $1}\' | grep -Fxq "${NETNS_NAME}"; then',
  '  TERM_PIDS=()',
  '  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do',
  '    if [[ "${ns_pid}" =~ ^[0-9]+$ && -r "/proc/${ns_pid}/cmdline" ]]; then',
  '      NS_CMD="$({ tr \'\\0\' \' \' < "/proc/${ns_pid}/cmdline"; } 2>/dev/null || true)"',
  '      if [[ ( "${NS_CMD}" == *"desktop-session-launch"* ) || ( "${NS_CMD}" == *"claude-desktop"* && "${NS_CMD}" != *"--type="* ) || ( "${NS_CMD}" == *"/usr/bin/chromium"* && "${NS_CMD}" != *"--type="* ) ]]; then',
  '        kill -TERM "${ns_pid}" 2>/dev/null || true',
  '        TERM_PIDS+=("${ns_pid}")',
  '      fi',
  '    fi',
  '  done',
  '  if (( ${#TERM_PIDS[@]} > 0 )); then',
  '    for _ in {1..20}; do',
  '      STILL_ALIVE=0',
  '      for tp in "${TERM_PIDS[@]}"; do',
  '        if kill -0 "${tp}" 2>/dev/null; then STILL_ALIVE=1; break; fi',
  '      done',
  '      (( STILL_ALIVE == 0 )) && break',
  '      sleep 0.1',
  '    done',
  '    sync 2>/dev/null || true',
  '  fi',
  'fi',
  'PROXY_GATEWAY_IP=""',
  'GUEST_IP=""',
  'VNC_PORT=""',
  'BROWSER_VNC_PORT=""',
  'BOOTSTRAP_ENV="/var/lib/claudedeck/${PROFILE_ID}/bootstrap.env"',
  'if [[ -f "${BOOTSTRAP_ENV}" && ! -L "${BOOTSTRAP_ENV}" ]]; then',
  '  while IFS=\'=\' read -r b_key b_val || [[ -n "${b_key}" ]]; do',
  '    case "${b_key}" in',
  '      PROXY_GATEWAY_IP)',
  '        if [[ "${b_val}" =~ ^[0-9]{1,3}(\\.[0-9]{1,3}){3}$ ]]; then PROXY_GATEWAY_IP="${b_val}"; fi',
  '        ;;',
  '      GUEST_IP)',
  '        if [[ "${b_val}" =~ ^[0-9]{1,3}(\\.[0-9]{1,3}){3}$ ]]; then GUEST_IP="${b_val}"; fi',
  '        ;;',
  '      VNC_PORT)',
  '        if [[ "${b_val}" =~ ^[0-9]{2,5}$ ]]; then VNC_PORT="${b_val}"; fi',
  '        ;;',
  '      BROWSER_VNC_PORT)',
  '        if [[ "${b_val}" =~ ^[0-9]{2,5}$ ]]; then BROWSER_VNC_PORT="${b_val}"; fi',
  '        ;;',
  '    esac',
  '  done < "${BOOTSTRAP_ENV}"',
  'fi',
  'for pid_name in namespace.pid socat-proxy.pid socat-dns-udp.pid socat-dns-tcp.pid socat-vnc.pid ns-inner.pid; do',
  '  PID_FILE="/run/claudedeck/${PROFILE_ID}/${pid_name}"',
  '  if [[ -f "${PID_FILE}" ]]; then',
  '    PROC_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"',
  '    if [[ "${PROC_PID}" =~ ^[0-9]+$ && -r "/proc/${PROC_PID}/cmdline" ]]; then',
  '      PROC_CMDLINE="$({ tr \'\\0\' \' \' < "/proc/${PROC_PID}/cmdline"; } 2>/dev/null || true)"',
  '      MATCH_SCOPED_PID=0',
  '      if [[ -n "${PROC_CMDLINE}" ]]; then',
  '        if [[ "${PROC_CMDLINE}" == *"socat"* ]]; then',
  '          if [[ ( -n "${PROXY_GATEWAY_IP}" && "${PROC_CMDLINE}" == *"${PROXY_GATEWAY_IP}"* ) || ( -n "${GUEST_IP}" && -n "${VNC_PORT}" && "${PROC_CMDLINE}" == *"${GUEST_IP}:${VNC_PORT}"* ) || ( -n "${GUEST_IP}" && -n "${BROWSER_VNC_PORT}" && "${PROC_CMDLINE}" == *"${GUEST_IP}:${BROWSER_VNC_PORT}"* ) ]]; then',
  '            MATCH_SCOPED_PID=1',
  '          fi',
  '        elif [[ "${PROC_CMDLINE}" == *"unshare"* && ( "${PROC_CMDLINE}" == *"${PROFILE_ID}"* || "${PROC_CMDLINE}" == *"${NETNS_NAME}"* ) ]]; then',
  '          MATCH_SCOPED_PID=1',
  '        elif [[ "${PROC_CMDLINE}" == *"${PROFILE_ID}"* || "${PROC_CMDLINE}" == *"${NETNS_NAME}"* ]]; then',
  '          MATCH_SCOPED_PID=1',
  '        fi',
  '      fi',
  '      if (( MATCH_SCOPED_PID == 1 )); then',
  '        kill -KILL "${PROC_PID}" 2>/dev/null || true',
  '        pkill -KILL -P "${PROC_PID}" 2>/dev/null || true',
  '      fi',
  '    fi',
  '    rm -f "${PID_FILE}"',
  '  fi',
  'done',
  'rm -rf "/run/claudedeck/${PROFILE_ID}"',
  'if ip netns list | awk \'{print $1}\' | grep -Fxq "${NETNS_NAME}"; then',
  '  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do',
  '    if [[ "${ns_pid}" =~ ^[0-9]+$ ]]; then',
  '      kill -KILL "${ns_pid}" 2>/dev/null || true',
  '    fi',
  '  done',
  '  ip netns del "${NETNS_NAME}" 2>/dev/null || true',
  'fi',
  'if ip link show "${VETH_HOST}" >/dev/null 2>&1; then',
  '  ip link del "${VETH_HOST}" 2>/dev/null || true',
  'fi',
  'MOUNTS_DIR="/var/lib/claudedeck/mounts/${PROFILE_ID}"',
  'if [[ -d "${MOUNTS_DIR}" && ! -L "${MOUNTS_DIR}" ]]; then',
  '  shopt -s nullglob dotglob',
  '  for entry in "${MOUNTS_DIR}"/*; do',
  '    if mountpoint -q "${entry}" 2>/dev/null; then',
  '      ENTRY_FSTYPE="$(findmnt -n -o FSTYPE --target "${entry}" 2>/dev/null || true)"',
  '      if [[ -n "${ENTRY_FSTYPE}" && "${ENTRY_FSTYPE}" != "virtiofs" ]]; then',
  '        umount -l "${entry}" 2>/dev/null || true',
  '      fi',
  '    fi',
  '  done',
  'fi',
].join('\n');

/**
 * Pure command-spec builder to cleanly terminate a profile namespace, network namespace,
 * and veth pair inside a Lima VM without interpolating profile identifiers into shell code.
 */
export function buildStopProfileNamespaceCommand(
  vmName: string,
  profileId: string,
  limactlBinary = 'limactl',
): HostCommandSpec {
  const safeVm = assertSafeVmName(vmName);
  const safeProfileId = assertSafeProfileId(profileId);
  const safeBin = assertSafePathArg(limactlBinary, 'limactlBinary');

  const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
  const netnsName = `cd_prof_${shortId}`;
  const vethHost = `vh_${shortId}`;

  return {
    binary: safeBin,
    args: [
      'shell',
      '--workdir',
      '/',
      safeVm,
      '--',
      'sudo',
      '-n',
      '/usr/bin/env',
      '-i',
      'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      '/bin/bash',
      '-c',
      STOP_NAMESPACE_GUEST_SCRIPT,
      '--',
      safeProfileId,
      netnsName,
      vethHost,
    ],
    description: `Stop isolated profile namespace "${netnsName}" for profile ${safeProfileId} in Lima VM "${safeVm}"`,
    requiresShell: false,
  };
}

/**
 * Pure command-spec builder to read the root-only `0600` per-session VncAuth password
 * generated inside the Lima VM for `profileId`.
 */
export function buildReadVncAuthSecretCommand(
  vmName: string,
  profileId: string,
  limactlBinary = 'limactl',
): HostCommandSpec {
  const safeVm = assertSafeVmName(vmName);
  const safeProfileId = assertSafeProfileId(profileId);
  const safeBin = assertSafePathArg(limactlBinary, 'limactlBinary');

  return {
    binary: safeBin,
    args: [
      'shell',
      '--workdir',
      '/',
      safeVm,
      '--',
      'sudo',
      '-n',
      '/usr/bin/env',
      '-i',
      'PATH=/usr/bin:/bin',
      '/bin/cat',
      `/var/lib/claudedeck/${safeProfileId}/auth/workspace.vncsecret`,
    ],
    description: `Read per-session VncAuth secret for profile ${safeProfileId} from Lima VM "${safeVm}"`,
    requiresShell: false,
  };
}

export const GUEST_PTY_RELAY_PYTHON_SCRIPT = [
  'import base64, errno, fcntl, json, os, pty, select, signal, struct, subprocess, sys, termios',
  'cols = max(20, min(500, int(sys.argv[1])))',
  'rows = max(6, min(200, int(sys.argv[2])))',
  'shell_cmd = sys.argv[3:]',
  'if not shell_cmd:',
  '    sys.exit(2)',
  'master_fd, slave_fd = pty.openpty()',
  'def set_winsize(fd, r, c):',
  '    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))',
  'set_winsize(master_fd, rows, cols)',
  'def child_preexec():',
  '    os.setsid()',
  '    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)',
  'proc = subprocess.Popen(',
  '    shell_cmd,',
  '    stdin=slave_fd,',
  '    stdout=slave_fd,',
  '    stderr=slave_fd,',
  '    preexec_fn=child_preexec,',
  '    close_fds=True,',
  ')',
  'os.close(slave_fd)',
  'stdin_fd = sys.stdin.fileno()',
  'stdout_fd = sys.stdout.fileno()',
  'os.set_blocking(master_fd, False)',
  'os.set_blocking(stdin_fd, False)',
  'stdin_buf = b""',
  'stdin_open = True',
  'def terminate_child(*_):',
  '    try:',
  '        os.killpg(proc.pid, signal.SIGHUP)',
  '    except OSError:',
  '        try:',
  '            proc.terminate()',
  '        except OSError:',
  '            pass',
  'signal.signal(signal.SIGTERM, terminate_child)',
  'signal.signal(signal.SIGINT, terminate_child)',
  'try:',
  '    while True:',
  '        watch_r = [master_fd]',
  '        if stdin_open:',
  '            watch_r.append(stdin_fd)',
  '        try:',
  '            rlist, _, _ = select.select(watch_r, [], [], 0.2)',
  '        except InterruptedError:',
  '            continue',
  '        if master_fd in rlist:',
  '            try:',
  '                data = os.read(master_fd, 16384)',
  '            except OSError as exc:',
  '                if exc.errno in (errno.EIO, errno.EBADF):',
  '                    break',
  '                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):',
  '                    data = b""',
  '                else:',
  '                    break',
  '            if not data:',
  '                break',
  '            view = memoryview(data)',
  '            off = 0',
  '            while off < len(data):',
  '                try:',
  '                    written = os.write(stdout_fd, view[off:])',
  '                    if written <= 0:',
  '                        break',
  '                    off += written',
  '                except OSError as exc:',
  '                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):',
  '                        select.select([], [stdout_fd], [], 0.1)',
  '                        continue',
  '                    raise',
  '        if stdin_open and stdin_fd in rlist:',
  '            try:',
  '                chunk = os.read(stdin_fd, 65536)',
  '            except OSError as exc:',
  '                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):',
  '                    chunk = None',
  '                else:',
  '                    chunk = b""',
  '            if chunk == b"":',
  '                stdin_open = False',
  '                terminate_child()',
  '            elif chunk:',
  '                stdin_buf += chunk',
  '                if len(stdin_buf) > 262144 and b"\\n" not in stdin_buf:',
  '                    stdin_open = False',
  '                    stdin_buf = b""',
  '                    terminate_child()',
  '                    break',
  '                oversized_line = False',
  '                while b"\\n" in stdin_buf:',
  '                    raw_line, stdin_buf = stdin_buf.split(b"\\n", 1)',
  '                    if len(raw_line) > 262144:',
  '                        oversized_line = True',
  '                        break',
  '                    raw_line = raw_line.strip()',
  '                    if not raw_line:',
  '                        continue',
  '                    try:',
  '                        msg = json.loads(raw_line.decode("utf-8", errors="replace"))',
  '                    except Exception:',
  '                        continue',
  '                    if not isinstance(msg, dict):',
  '                        continue',
  '                    mtype = msg.get("t")',
  '                    if mtype == "d":',
  '                        b64 = msg.get("b")',
  '                        if isinstance(b64, str) and b64:',
  '                            try:',
  '                                payload = base64.b64decode(b64)',
  '                            except Exception:',
  '                                payload = b""',
  '                            p_off = 0',
  '                            while p_off < len(payload):',
  '                                try:',
  '                                    w = os.write(master_fd, payload[p_off:])',
  '                                    if w <= 0:',
  '                                        break',
  '                                    p_off += w',
  '                                except OSError as exc:',
  '                                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):',
  '                                        select.select([], [master_fd], [], 0.05)',
  '                                        continue',
  '                                    break',
  '                    elif mtype == "r":',
  '                        new_c = max(20, min(500, int(msg.get("c") or cols)))',
  '                        new_r = max(6, min(200, int(msg.get("r") or rows)))',
  '                        cols, rows = new_c, new_r',
  '                        try:',
  '                            set_winsize(master_fd, rows, cols)',
  '                            os.killpg(proc.pid, signal.SIGWINCH)',
  '                        except OSError:',
  '                            pass',
  '                    elif mtype == "x":',
  '                        stdin_open = False',
  '                        terminate_child()',
  '                if oversized_line or (len(stdin_buf) > 262144 and b"\\n" not in stdin_buf):',
  '                    stdin_open = False',
  '                    stdin_buf = b""',
  '                    terminate_child()',
  '                    break',
  '        if proc.poll() is not None and master_fd not in rlist:',
  '            try:',
  '                rem = os.read(master_fd, 16384)',
  '                if rem:',
  '                    os.write(stdout_fd, rem)',
  '                    continue',
  '            except OSError:',
  '                pass',
  '            break',
  'finally:',
  '    try:',
  '        os.close(master_fd)',
  '    except OSError:',
  '        pass',
  '    if proc.poll() is None:',
  '        terminate_child()',
  '        try:',
  '            proc.wait(timeout=1.5)',
  '        except Exception:',
  '            try:',
  '                os.killpg(proc.pid, signal.SIGKILL)',
  '            except OSError:',
  '                try:',
  '                    proc.kill()',
  '                except OSError:',
  '                    pass',
  '            proc.wait()',
  'sys.exit(proc.returncode if proc.returncode is not None else 0)',
].join('\n');

export interface BuildGuestOAuthDeliverLimaCommandParams {
  vmName: string;
  profileStateDir: string;
  subcommand: 'claude-uri' | 'http-loopback';
  targetUrl: string;
  limactlBinary?: string;
}

/**
 * Pure command-spec builder to invoke the fail-closed `claudedeck-oauth-deliver` wrapper
 * inside a running Lima VM without shell interpolation.
 */
export function buildGuestOAuthDeliverLimaCommand(
  params: BuildGuestOAuthDeliverLimaCommandParams,
): HostCommandSpec {
  const safeVm = assertSafeVmName(params.vmName);
  const safeBin = assertSafePathArg(params.limactlBinary ?? 'limactl', 'limactlBinary');
  const safeStateDir = assertSafePathArg(params.profileStateDir, 'profileStateDir')
    .replace(/\\/g, '/')
    .replace(/\/+$/, '');
  if (params.subcommand !== 'claude-uri' && params.subcommand !== 'http-loopback') {
    throw new Error(`Unsupported claudedeck-oauth-deliver subcommand "${String(params.subcommand)}".`);
  }
  const targetUrl = params.targetUrl;
  const hasControlOrWhitespace = (() => {
    if (!targetUrl) return true;
    for (let i = 0; i < targetUrl.length; i += 1) {
      const code = targetUrl.charCodeAt(i);
      if (code <= 0x20 || code === 0x7f) {
        return true;
      }
    }
    return false;
  })();
  if (
    !targetUrl ||
    targetUrl.length > 8192 ||
    hasControlOrWhitespace ||
    targetUrl.startsWith('-')
  ) {
    throw new Error('Invalid targetUrl for claudedeck-oauth-deliver command.');
  }
  const wrapperPath = `${safeStateDir}/bin/claudedeck-oauth-deliver`;

  return {
    binary: safeBin,
    args: [
      'shell',
      '--workdir',
      '/',
      safeVm,
      '--',
      'sudo',
      '-n',
      wrapperPath,
      params.subcommand,
      targetUrl,
    ],
    description: `Deliver ${params.subcommand} OAuth callback via ${wrapperPath} in Lima VM "${safeVm}"`,
    requiresShell: false,
  };
}

export interface BuildGuestPtyRelayLimaCommandParams {
  vmName: string;
  profileStateDir: string;
  cols: number;
  rows: number;
  limactlBinary?: string;
}

/**
 * Pure command-spec builder to spawn the Python3 `pty.openpty()` bridge attached to
 * `<profileStateDir>/bin/claudedeck-pty-shell` inside a running Lima VM (`shell: false`).
 */
export function buildGuestPtyRelayLimaCommand(
  params: BuildGuestPtyRelayLimaCommandParams,
): HostCommandSpec {
  const safeVm = assertSafeVmName(params.vmName);
  const safeBin = assertSafePathArg(params.limactlBinary ?? 'limactl', 'limactlBinary');
  const safeStateDir = assertSafePathArg(params.profileStateDir, 'profileStateDir')
    .replace(/\\/g, '/')
    .replace(/\/+$/, '');
  const cols = Math.max(20, Math.min(500, Math.floor(params.cols)));
  const rows = Math.max(6, Math.min(200, Math.floor(params.rows)));
  const wrapperPath = `${safeStateDir}/bin/claudedeck-pty-shell`;

  return {
    binary: safeBin,
    args: [
      'shell',
      '--workdir',
      '/',
      safeVm,
      '--',
      'sudo',
      '-n',
      '/usr/bin/python3',
      '-u',
      '-c',
      GUEST_PTY_RELAY_PYTHON_SCRIPT,
      String(cols),
      String(rows),
      wrapperPath,
    ],
    description: `Spawn interactive PTY bridge (${cols}x${rows}) via ${wrapperPath} in Lima VM "${safeVm}"`,
    requiresShell: false,
  };
}

/**
 * Generates a direct Linux host `ip netns` + fail-closed `nft` + `unshare` isolation plan
 * requiring NO intermediate hypervisor/VM when running natively on Linux.
 */
export function generateLinuxNativeNetnsPlan(
  profile: Profile,
  bundle: MaterializedProfileBundle,
): LinuxNativeNetnsPlan {
  const safeProfileId = assertSafeProfileId(profile.id);
  const macAddress = profile.fingerprint.macAddress;
  const hostname = profile.fingerprint.hostname;
  if (!SAFE_MAC_REGEX.test(macAddress)) {
    throw new Error(`Invalid profile MAC address "${macAddress}" for Linux netns plan.`);
  }
  if (!SAFE_HOSTNAME_REGEX.test(hostname)) {
    throw new Error(`Invalid profile hostname "${hostname}" for Linux netns plan.`);
  }

  const safeBundleDir = assertSafePathArg(bundle.bundleDir, 'bundle.bundleDir');
  const safeNftPath = assertSafePathArg(bundle.nftablesPath, 'bundle.nftablesPath');
  const safeBootstrapEnvPath = assertSafePathArg(
    bundle.bootstrapEnvPath,
    'bundle.bootstrapEnvPath',
  );

  const netAlloc = deriveProfileNetworkAllocation(
    profile.proxy.dedicatedMixedPort,
    bundle.proxyGatewayIp,
  );
  const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
  const netnsName = `cd_prof_${shortId}`;
  const vethHost = `vh_${shortId}`;

  const alignedTz = profile.geo.resolvedTimezone?.trim();
  if (!alignedTz || !isValidIanaTimezone(alignedTz)) {
    throw new Error(
      `Fail-closed: profile "${safeProfileId}" is missing a valid IANA resolvedTimezone ("${profile.geo.resolvedTimezone ?? ''}"). Verify proxy egress before generating a Linux native netns plan.`,
    );
  }
  const alignedLocale = profile.geo.resolvedLocale?.trim();
  if (!alignedLocale || !isAllowedPosixLocaleForMode(alignedLocale, profile.geo.localeMode)) {
    throw new Error(
      profile.geo.localeMode === 'zh_CN'
        ? `Fail-closed: profile "${safeProfileId}" has invalid or missing resolvedLocale ("${profile.geo.resolvedLocale ?? ''}"); must be zh_CN.UTF-8 when localeMode is "zh_CN".`
        : `Fail-closed: profile "${safeProfileId}" has invalid or missing resolvedLocale ("${profile.geo.resolvedLocale ?? ''}"); must match en_XX.UTF-8.`,
    );
  }

  const workspaceUser = profile.fingerprint.guestUsers.workspaceUser;
  const workspaceHome = profile.fingerprint.guestUsers.workspaceHome;
  if (!SAFE_GUEST_USER_REGEX.test(workspaceUser) || workspaceUser === 'root') {
    throw new Error(`Invalid guest workspaceUser "${workspaceUser}" for Linux netns plan.`);
  }
  if (!SAFE_GUEST_HOME_REGEX.test(workspaceHome)) {
    throw new Error(`Invalid guest workspaceHome "${workspaceHome}" for Linux netns plan.`);
  }

  const setupCommands: HostCommandSpec[] = [
    {
      binary: 'ip',
      args: ['netns', 'add', netnsName],
      description: `Create isolated Linux network namespace ${netnsName}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['link', 'add', vethHost, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', netnsName],
      description: `Attach veth pair ${vethHost} <-> eth0 inside ${netnsName}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['addr', 'add', netAlloc.gatewayCidr, 'dev', vethHost],
      description: `Assign proxy bridge CIDR ${netAlloc.gatewayCidr} on ${vethHost}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['link', 'set', vethHost, 'up'],
      description: `Bring up host-side veth ${vethHost}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'sysctl', '-qw', 'net.ipv6.conf.all.disable_ipv6=1'],
      description: 'Disable IPv6 (all) inside profile netns to prevent IPv6 bypass',
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'sysctl', '-qw', 'net.ipv6.conf.default.disable_ipv6=1'],
      description: 'Disable IPv6 (default) inside profile netns',
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'ip', 'link', 'set', 'dev', 'lo', 'up'],
      description: 'Bring up loopback interface inside profile netns',
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'ip', 'link', 'set', 'dev', 'eth0', 'address', macAddress],
      description: `Apply per-profile synthetic MAC ${macAddress} to eth0`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'ip', 'addr', 'add', netAlloc.guestCidr, 'dev', 'eth0'],
      description: `Assign guest CIDR ${netAlloc.guestCidr} to eth0`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'ip', 'link', 'set', 'dev', 'eth0', 'up'],
      description: 'Bring up guest eth0 inside profile netns',
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: [
        'netns',
        'exec',
        netnsName,
        'ip',
        'route',
        'replace',
        'default',
        'via',
        netAlloc.proxyGatewayIp,
        'dev',
        'eth0',
      ],
      description: `Route default egress exclusively via proxy gateway ${netAlloc.proxyGatewayIp}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['netns', 'exec', netnsName, 'nft', '-f', safeNftPath],
      description: 'Load fail-closed nftables ruleset + DNS :53 DNAT BEFORE launching userland',
      requiresShell: false,
    },
  ];

  const normalizedBundleDir = safeBundleDir.replace(/\\/g, '/').replace(/\/+$/, '');
  const normalizedStateDir = (bundle.profileStateDir ?? '').replace(/\\/g, '/').replace(/\/+$/, '');
  const bootstrapArgs =
    normalizedStateDir === normalizedBundleDir
      ? ['--env-file', safeBootstrapEnvPath]
      : ['--env-file', safeBootstrapEnvPath, '--state-dir', normalizedBundleDir];

  const bootstrapCommand: HostCommandSpec = {
    binary: '/opt/claudedeck/guest/profile-netns-init.sh',
    args: bootstrapArgs,
    description: `Execute full guest namespace bootstrap for profile ${safeProfileId} (using materialized bundle dir ${normalizedBundleDir})`,
    requiresShell: false,
  };

  const teardownCommands: HostCommandSpec[] = [
    {
      binary: 'ip',
      args: ['netns', 'del', netnsName],
      description: `Delete isolated network namespace ${netnsName}`,
      requiresShell: false,
    },
    {
      binary: 'ip',
      args: ['link', 'del', vethHost],
      description: `Remove host-side veth interface ${vethHost}`,
      requiresShell: false,
    },
  ];

  const gatewayListener: LinuxNativeNetnsGatewayListener = {
    slot: netAlloc.slot,
    proxyGatewayIp: netAlloc.proxyGatewayIp,
    dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
    dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
    mihomoListenAddress: netAlloc.proxyGatewayIp,
    guestIp: netAlloc.guestIp,
    vncPort: bundle.vncPort,
    browserVncPort: bundle.browserVncPort,
    workspaceVncTarget: `${netAlloc.guestIp}:${bundle.vncPort}`,
    browserVncTarget: `${netAlloc.guestIp}:${bundle.browserVncPort}`,
  };

  const operatorNotes: string[] = [
    `Bind Mihomo per-profile listenAddress=${netAlloc.proxyGatewayIp} for mixed port ${profile.proxy.dedicatedMixedPort} and DNS port ${profile.proxy.dedicatedDnsPort} (veth gateway ${vethHost} ${netAlloc.gatewayCidr}).`,
    `Guest Xvnc binds strictly to ${netAlloc.guestIp} (workspace ${netAlloc.guestIp}:${bundle.vncPort}, browser ${netAlloc.guestIp}:${bundle.browserVncPort}) with VncAuth; fail-closed nftables chain input permits new TCP only from ${netAlloc.proxyGatewayIp} over eth0.`,
    `Configure host/VM WsVncBridge with targetHost=${netAlloc.guestIp} and allowNonLoopbackTarget=true to bridge authenticated VNC traffic across ${vethHost}.`,
  ];

  return {
    profileId: safeProfileId,
    netnsName,
    vethHost,
    vethGuest: 'eth0',
    gatewayCidr: netAlloc.gatewayCidr,
    guestCidr: netAlloc.guestCidr,
    proxyGatewayIp: netAlloc.proxyGatewayIp,
    guestIp: netAlloc.guestIp,
    dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
    dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
    macAddress,
    hostname,
    nftablesPath: safeNftPath,
    bootstrapEnvPath: safeBootstrapEnvPath,
    vncPort: bundle.vncPort,
    browserVncPort: bundle.browserVncPort,
    gatewayListener,
    operatorNotes,
    setupCommands,
    bootstrapCommand,
    teardownCommands,
  };
}

export interface GenerateWindowsWsl2BootstrapOptions {
  /** Optional host directory containing `profile-netns-init.sh` to stage into `/opt/claudedeck/guest/profile-netns-init.sh`. */
  guestScriptsDir?: string;
}

function resolveDefaultHostGuestInitScript(
  bundleDir: string,
  options?: GenerateWindowsWsl2BootstrapOptions,
): string | null {
  const candidates: string[] = [];
  if (options?.guestScriptsDir !== undefined) {
    if (options.guestScriptsDir.trim().length > 0) {
      candidates.push(path.join(options.guestScriptsDir.trim(), 'profile-netns-init.sh'));
    }
  } else {
    candidates.push(path.resolve(bundleDir, '..', '..', 'guest', 'profile-netns-init.sh'));
    try {
      candidates.push(fileURLToPath(new URL('../../../guest/profile-netns-init.sh', import.meta.url)));
    } catch {
      // ignore URL resolution errors in non-file environments
    }
  }
  for (const candidate of candidates) {
    if (
      candidate &&
      !candidate.includes('\0') &&
      !candidate.includes('\r') &&
      !candidate.includes('\n') &&
      fs.existsSync(candidate)
    ) {
      return candidate;
    }
  }
  return null;
}

/**
 * Generates a hardened PowerShell bootstrap script for running an isolated Debian 13
 * ClaudeDeck profile inside Windows WSL2 without leaking Windows environment variables,
 * host PATH, or C:\Users automounts into the guest namespace.
 */
export function generateWindowsWsl2BootstrapScript(
  profile: Profile,
  bundle: MaterializedProfileBundle,
  options: GenerateWindowsWsl2BootstrapOptions = {},
): string {
  const safeProfileId = assertSafeProfileId(profile.id);
  const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
  const netnsName = `cd_prof_${shortId}`;
  const distroName = 'ClaudeDeck-Debian13';
  const guestStateDir = `/var/lib/claudedeck/${safeProfileId}`;
  const safeBundleDir = assertSafePathArg(bundle.bundleDir, 'bundle.bundleDir');
  const safeGuestIp = bundle.guestIp.trim();
  if (!/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(safeGuestIp)) {
    throw new Error(`Invalid guestIp "${bundle.guestIp}" in profile bundle.`);
  }
  const detectedGuestInitPath = resolveDefaultHostGuestInitScript(safeBundleDir, options);

  const lines = [
    '#Requires -Version 5.1',
    '<#',
    '  ClaudeDeck Isolated Windows WSL2 (Debian 13) Profile Bootstrap Script',
    `  Profile ID   : ${safeProfileId}`,
    `  Profile Name : ${profile.name.replace(/[\r\n<>#]/g, ' ')}`,
    `  NetNS        : ${netnsName}`,
    `  Hostname     : ${profile.fingerprint.hostname}`,
    `  Proxy Port   : ${profile.proxy.dedicatedMixedPort} (DNS: ${profile.proxy.dedicatedDnsPort})`,
    `  VNC Ports    : Workspace=${bundle.vncPort}, Browser=${bundle.browserVncPort}`,
    '#>',
    'Set-StrictMode -Version Latest',
    '$ErrorActionPreference = \'Stop\'',
    '',
    '# Prevent Windows host environment variables from leaking across WSLENV into Debian 13 and force UTF-8 wsl.exe output',
    '$env:WSLENV = \'\'',
    '$env:WSL_UTF8 = \'1\'',
    '',
    `$WslExe = Join-Path $env:SystemRoot 'System32\\wsl.exe'`,
    'if (-not (Test-Path -LiteralPath $WslExe)) {',
    '  throw \'wsl.exe was not found in System32. Install WSL2 first: wsl --install --no-distribution\'',
    '}',
    '',
    `$DistroName = ${psSingleQuote(distroName)}`,
    `$ProfileId = ${psSingleQuote(safeProfileId)}`,
    `$NetnsName = ${psSingleQuote(netnsName)}`,
    `$BundleDir = ${psSingleQuote(safeBundleDir)}`,
    `$GuestStateDir = ${psSingleQuote(guestStateDir)}`,
    `$GuestIp = ${psSingleQuote(safeGuestIp)}`,
    `$WorkspaceVncPort = ${bundle.vncPort}`,
    `$BrowserVncPort = ${bundle.browserVncPort}`,
    `$HostGuestInitScript = ${psSingleQuote(detectedGuestInitPath ?? '')}`,
    '',
    '# 1. Verify Debian 13 WSL2 distribution exists and runs on WSL version 2',
    '$InstalledDistros = @(& $WslExe --list --quiet 2>$null | ForEach-Object { ($_ -replace "`0", \'\' -replace \'^\\uFEFF\', \'\').Trim() } | Where-Object { $_ -ne \'\' })',
    'if ($InstalledDistros -notcontains $DistroName) {',
    '  Write-Host "Distribution \'$DistroName\' not found. Provision Debian 13 base image first:"',
    '  Write-Host "  wsl --import $DistroName C:\\ProgramData\\ClaudeDeck\\wsl\\$DistroName <debian-13-rootfs.tar.gz> --version 2"',
    '  throw "Missing WSL2 Debian 13 distribution: $DistroName"',
    '}',
    '& $WslExe --set-version $DistroName 2 | Out-Null',
    '',
    '# 2. Enforce hardened /etc/wsl.conf ONLY when content differs so booting a sibling profile never terminates active sessions',
    '$HardenedWslConf = @"',
    '[automount]',
    'enabled = false',
    '',
    '[interop]',
    'enabled = false',
    'appendWindowsPath = false',
    '',
    '[network]',
    'generateResolvConf = false',
    '"@',
    '$WslConfBytes = [System.Text.Encoding]::UTF8.GetBytes(($HardenedWslConf -replace "`r`n", "`n") + "`n")',
    '$WslConfB64 = [System.Convert]::ToBase64String($WslConfBytes)',
    '$ReadExistingWslConfCmd = @\'',
    'if [ -f /etc/wsl.conf ]; then base64 /etc/wsl.conf | tr -d \'\\r\\n\'; fi',
    '\'@',
    '$ExistingWslConfB64 = ((& $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c $ReadExistingWslConfCmd 2>$null) -join \'\').Trim()',
    'if ($ExistingWslConfB64 -ne $WslConfB64) {',
    '  $DecodeWslConfCmd = @\'',
    'umask 022 && tr -d \'\\r\\n\' | base64 -d > /etc/wsl.conf',
    '\'@',
    '  $WslConfB64 | & $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c $DecodeWslConfCmd',
    '  if ($LASTEXITCODE -ne 0) {',
    '    throw "Failed to write hardened /etc/wsl.conf in $DistroName (exit code $LASTEXITCODE)"',
    '  }',
    '  # Terminate distro only when /etc/wsl.conf changed so automount and interop disablement take effect before staging',
    '  & $WslExe --terminate $DistroName',
    '  if ($LASTEXITCODE -ne 0) {',
    '    throw "Failed to restart $DistroName via wsl --terminate (exit code $LASTEXITCODE)"',
    '  }',
    '}',
    '',
    '# 3. Create isolated per-profile state directory and stage ONLY profile bundle artifacts (zero host $HOME exposure)',
    '& $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/mkdir -p -m 0700 $GuestStateDir',
    'if ($LASTEXITCODE -ne 0) {',
    '  throw "Failed to create guest state directory $GuestStateDir (exit code $LASTEXITCODE)"',
    '}',
    '$BundleArtifacts = @(',
    '  \'nftables.conf\',',
    '  \'bootstrap.env\',',
    '  \'mounts.manifest\',',
    '  \'chromium-flags.json\',',
    '  \'guest-env.json\',',
    '  \'launch-manifest.json\'',
    ')',
    '$DecodeArtifactCmd = @\'',
    'umask 077 && tr -d \'\\r\\n\' | base64 -d > "$1"',
    '\'@',
    'foreach ($ArtifactName in $BundleArtifacts) {',
    '  $LocalArtifactPath = Join-Path $BundleDir $ArtifactName',
    '  if (-not (Test-Path -LiteralPath $LocalArtifactPath)) {',
    '    throw "Required profile bundle artifact missing: $LocalArtifactPath"',
    '  }',
    '  $TargetGuestPath = "$GuestStateDir/$ArtifactName"',
    '  $ArtifactB64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($LocalArtifactPath))',
    '  $ArtifactB64 | & $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c $DecodeArtifactCmd -- $TargetGuestPath',
    '  if ($LASTEXITCODE -ne 0) {',
    '    throw "Failed to stage profile bundle artifact $ArtifactName (exit code $LASTEXITCODE)"',
    '  }',
    '}',
    '',
    '# Stage optional dmi-id and chromium-ext directories when present in bundle',
    'foreach ($SubDirName in @(\'dmi-id\', \'chromium-ext\')) {',
    '  $LocalSubDir = Join-Path $BundleDir $SubDirName',
    '  if (Test-Path -LiteralPath $LocalSubDir -PathType Container) {',
    '    & $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/mkdir -p -m 0700 "$GuestStateDir/$SubDirName"',
    '    foreach ($ChildFile in (Get-ChildItem -LiteralPath $LocalSubDir -File)) {',
    '      $ChildB64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($ChildFile.FullName))',
    '      $ChildB64 | & $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c $DecodeArtifactCmd -- "$GuestStateDir/$SubDirName/$($ChildFile.Name)"',
    '      if ($LASTEXITCODE -ne 0) {',
    '        throw "Failed to stage bundle sub-artifact $SubDirName/$($ChildFile.Name) (exit code $LASTEXITCODE)"',
    '      }',
    '    }',
    '  }',
    '}',
    '',
    '# Stage guest/profile-netns-init.sh into /opt/claudedeck/guest/profile-netns-init.sh (0755) when present on disk',
    '$GuestInitCandidates = @()',
    'if ($HostGuestInitScript -ne \'\') { $GuestInitCandidates += $HostGuestInitScript }',
    'if ($PSScriptRoot) { $GuestInitCandidates += (Join-Path $PSScriptRoot \'guest\\profile-netns-init.sh\') }',
    '$GuestInitCandidates += (Join-Path $BundleDir \'..\\..\\guest\\profile-netns-init.sh\')',
    '$InstallGuestInitCmd = @\'',
    'install -d -m 0755 /opt/claudedeck/guest && umask 022 && tr -d \'\\r\\n\' | base64 -d > /opt/claudedeck/guest/profile-netns-init.sh && chmod 0755 /opt/claudedeck/guest/profile-netns-init.sh',
    '\'@',
    'foreach ($CandidateGuestInit in $GuestInitCandidates) {',
    '  if ($CandidateGuestInit -and (Test-Path -LiteralPath $CandidateGuestInit)) {',
    '    $GuestInitB64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($CandidateGuestInit))',
    '    $GuestInitB64 | & $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c $InstallGuestInitCmd',
    '    if ($LASTEXITCODE -ne 0) {',
    '      throw "Failed to stage /opt/claudedeck/guest/profile-netns-init.sh (exit code $LASTEXITCODE)"',
    '    }',
    '    break',
    '  }',
    '}',
    '',
    '# 4. Bootstrap isolated network/UTS/mount/PID namespace inside Debian 13 WSL2 with clean environment',
    '& $WslExe -d $DistroName -u root -- /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /opt/claudedeck/guest/profile-netns-init.sh --env-file "$GuestStateDir/bootstrap.env"',
    'if ($LASTEXITCODE -ne 0) {',
    '  throw "profile-netns-init.sh failed with exit code $LASTEXITCODE"',
    '}',
    '',
    'Write-Host "ClaudeDeck WSL2 profile $ProfileId ($NetnsName) started."',
    'Write-Host "Namespace VNC endpoints: Workspace=$GuestIp:$WorkspaceVncPort Browser=$GuestIp:$BrowserVncPort"',
    '',
  ];

  return lines.join('\n');
}

/**
 * Orchestrates Lima base VM and per-profile guest namespaces using pure command-spec
 * builders and isolated host-tool execution (`buildIsolatedHostToolEnv`, `shell: false`,
 * NEVER inheriting `process.env`).
 */
export class LimaVmOrchestrator {
  private readonly limactlPath: string;
  private readonly scratchRootDir: string;
  private readonly limaHomeDir?: string;
  private readonly tz: string;
  private readonly posixLocale: string;
  private readonly timeoutMs: number;
  private readonly hostHomeDir: string;
  private readonly hostUsername?: string;
  private readonly commandRunner: HostCommandRunner;

  constructor(options: LimaVmOrchestratorOptions = {}) {
    this.limactlPath = options.limactlPath ?? 'limactl';
    this.scratchRootDir = path.resolve(
      options.scratchRootDir ?? path.join(os.tmpdir(), 'claudedeck-scratch', 'lima'),
    );
    if (options.limaHomeDir && options.limaHomeDir.trim().length > 0) {
      this.limaHomeDir = path.resolve(options.limaHomeDir);
    } else if (options.scratchRootDir && options.scratchRootDir.trim().length > 0) {
      this.limaHomeDir = path.join(this.scratchRootDir, 'lima');
    }
    this.tz = options.tz ?? 'UTC';
    this.posixLocale = options.posixLocale ?? 'en_US.UTF-8';
    this.timeoutMs = Math.max(1_000, options.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS);
    this.hostHomeDir = options.hostHomeDir ?? os.homedir();
    this.hostUsername = options.hostUsername ?? getSafeHostUsername();
    this.commandRunner =
      options.commandRunner ??
      (async (binary, args, execOpts) => {
        try {
          const result = await execFileAsync(binary, [...args], execOpts);
          return {
            stdout: typeof result.stdout === 'string' ? result.stdout : String(result.stdout),
            stderr: typeof result.stderr === 'string' ? result.stderr : String(result.stderr),
          };
        } catch (err) {
          const rec = err as NodeJS.ErrnoException & {
            stderr?: string | Buffer;
            stdout?: string | Buffer;
            killed?: boolean;
            signal?: NodeJS.Signals | null;
          };
          const stderrText =
            typeof rec?.stderr === 'string'
              ? rec.stderr.trim()
              : Buffer.isBuffer(rec?.stderr)
                ? rec.stderr.toString('utf8').trim()
                : '';
          const hasInlineScript = args.some((a) => a.includes('\n') || a.length > 160);
          if (hasInlineScript && err instanceof Error) {
            const safeArgs = args
              .slice(0, 5)
              .map((a) => (a.includes('\n') || a.length > 80 ? '<guest-script>' : a))
              .join(' ');
            const detail = stderrText || 'subcommand exited with non-zero status';
            const sanitized = new Error(`Command failed (${path.basename(binary)} ${safeArgs}): ${detail}`);
            Object.assign(sanitized, {
              code: rec.code,
              killed: rec.killed,
              signal: rec.signal,
              stdout: rec.stdout,
              stderr: rec.stderr,
            });
            throw sanitized;
          }
          throw err;
        }
      });
  }

  public static buildEnsureBaseVmCommand(
    vmName: string,
    limaYamlPath: string,
    limactlBinary = 'limactl',
  ): HostCommandSpec {
    return buildEnsureBaseVmCommand(vmName, limaYamlPath, limactlBinary);
  }

  public static buildStageBundleToLimaCommand(
    vmName: string,
    hostBundleDir: string,
    profileId: string,
    limactlBinary = 'limactl',
  ): HostCommandSpec[] {
    return buildStageBundleToLimaCommand(vmName, hostBundleDir, profileId, limactlBinary);
  }

  public static buildStartProfileNamespaceCommand(
    vmName: string,
    bundleDir: string,
    limactlBinary = 'limactl',
  ): HostCommandSpec {
    return buildStartProfileNamespaceCommand(vmName, bundleDir, limactlBinary);
  }

  public static buildStopProfileNamespaceCommand(
    vmName: string,
    profileId: string,
    limactlBinary = 'limactl',
  ): HostCommandSpec {
    return buildStopProfileNamespaceCommand(vmName, profileId, limactlBinary);
  }

  public buildEnsureBaseVmCommand(vmName: string, limaYamlPath: string): HostCommandSpec {
    return buildEnsureBaseVmCommand(vmName, limaYamlPath, this.limactlPath);
  }

  public buildStageBundleToLimaCommand(
    vmName: string,
    hostBundleDir: string,
    profileId: string,
  ): HostCommandSpec[] {
    return buildStageBundleToLimaCommand(vmName, hostBundleDir, profileId, this.limactlPath);
  }

  public buildStartProfileNamespaceCommand(vmName: string, bundleDir: string): HostCommandSpec {
    return buildStartProfileNamespaceCommand(vmName, bundleDir, this.limactlPath);
  }

  public buildStopProfileNamespaceCommand(vmName: string, profileId: string): HostCommandSpec {
    return buildStopProfileNamespaceCommand(vmName, profileId, this.limactlPath);
  }

  public async executeCommandSpec(spec: HostCommandSpec): Promise<HostCommandExecutionResult> {
    await fs.promises.mkdir(path.join(this.scratchRootDir, 'tmp'), {
      recursive: true,
      mode: 0o700,
    });
    if (this.limaHomeDir) {
      await fs.promises.mkdir(this.limaHomeDir, {
        recursive: true,
        mode: 0o700,
      });
    }

    const baseEnv = buildIsolatedHostToolEnv({
      scratchHomeDir: this.scratchRootDir,
      tz: this.tz,
      posixLocale: this.posixLocale,
    });
    const isolatedEnv: Record<string, string> = this.limaHomeDir
      ? {
          ...baseEnv,
          LIMA_HOME: this.limaHomeDir,
        }
      : baseEnv;

    assertZeroHostEnvLeak(isolatedEnv, {
      hostHomeDir: this.hostHomeDir,
      hostUsername: this.hostUsername,
    });

    const { stdout, stderr } = await this.commandRunner(spec.binary, spec.args, {
      cwd: this.scratchRootDir,
      env: isolatedEnv,
      shell: false,
      timeout: this.timeoutMs,
      windowsHide: true,
    });

    return {
      stdout,
      stderr,
      command: spec,
      env: isolatedEnv,
    };
  }

  public async ensureBaseVm(
    vmName: string,
    limaYamlPath: string,
  ): Promise<HostCommandExecutionResult> {
    const spec = this.buildEnsureBaseVmCommand(vmName, limaYamlPath);
    return await this.executeCommandSpec(spec);
  }

  public async stageBundleToLima(
    vmName: string,
    hostBundleDir: string,
    profileId: string,
  ): Promise<HostCommandExecutionResult[]> {
    const specs = this.buildStageBundleToLimaCommand(vmName, hostBundleDir, profileId);
    const results: HostCommandExecutionResult[] = [];
    for (const spec of specs) {
      results.push(await this.executeCommandSpec(spec));
    }
    return results;
  }

  public async startProfileNamespace(
    vmName: string,
    bundleDir: string,
  ): Promise<HostCommandExecutionResult> {
    const spec = this.buildStartProfileNamespaceCommand(vmName, bundleDir);
    return await this.executeCommandSpec(spec);
  }

  public async stopProfileNamespace(
    vmName: string,
    profileId: string,
  ): Promise<HostCommandExecutionResult> {
    const spec = this.buildStopProfileNamespaceCommand(vmName, profileId);
    return await this.executeCommandSpec(spec);
  }
}
