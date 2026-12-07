import { isAllowedPosixLocaleForMode, isValidIanaTimezone } from './geo-locale.js';
import type { LocaleMode } from './schemas.js';

export class EnvIsolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EnvIsolationError';
  }
}

const VALID_ENGLISH_UTF8_LOCALE = /^en_[A-Z]{2}\.UTF-8$/;

export interface GuestEnvInput {
  tz: string;
  posixLocale: string;
  localeMode?: LocaleMode;
  workspaceUser: string;
  workspaceHome: string;
  proxyHost: string;
  proxyPort: number;
  proxyScheme?: 'socks5h' | 'http';
  extraSafeVars?: Readonly<Record<string, string>>;
}

export interface HostSidecarEnvInput {
  scratchHomeDir: string;
  tz?: string;
  posixLocale?: string;
  extraPathDirs?: readonly string[];
  platform?: NodeJS.Platform;
  systemRoot?: string;
}

const FORBIDDEN_ENV_KEY_PATTERNS = [
  /^ANTHROPIC_/i,
  /^CLAUDE_/i,
  /^SSH_/i,
  /^AWS_/i,
  /^GITHUB_/i,
  /^GH_/i,
  /^OPENAI_/i,
  /^GEMINI_/i,
  /^GOOGLE_/i,
  /^KUBE/i,
  /^DOCKER_/i,
  /^NPM_TOKEN$/i,
  /^__CF_/i,
  /^XPC_/i,
  /^TERM_SESSION_ID$/i,
  /^ITERM_/i,
  /^VSCODE_/i,
  /^LD_/i,
  /^DYLD_/i,
  /^NODE_OPTIONS$/i,
  /^LC_/i,
  /^BASH_ENV$/i,
  /^ENV$/i,
];

function assertSafeKeyAndValue(key: string, value: string): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
    throw new EnvIsolationError(`Invalid environment variable name "${key}".`);
  }
  if (FORBIDDEN_ENV_KEY_PATTERNS.some((rx) => rx.test(key))) {
    throw new EnvIsolationError(
      `Forbidden sensitive or host-identifying environment variable "${key}".`,
    );
  }
  if (value.includes('\0')) {
    throw new EnvIsolationError(`Null byte in environment variable "${key}".`);
  }
}

/**
 * Constructs a clean-room environment map for a Guest Profile (Claude Desktop / Claude Code / Browser)
 * starting from an empty object — NEVER reading or merging host `process.env`.
 */
export function buildIsolatedGuestEnv(input: GuestEnvInput): Record<string, string> {
  if (!isValidIanaTimezone(input.tz)) {
    throw new EnvIsolationError(`Refusing to build guest env with invalid TZ "${input.tz}".`);
  }
  const localeMode: LocaleMode = input.localeMode ?? 'en_US';
  if (!isAllowedPosixLocaleForMode(input.posixLocale, localeMode)) {
    throw new EnvIsolationError(
      localeMode === 'zh_CN'
        ? `Refusing to build guest env with invalid zh_CN locale "${input.posixLocale}" (must be zh_CN.UTF-8).`
        : `Refusing to build guest env with non-English locale "${input.posixLocale}" (must match en_XX.UTF-8 unless localeMode is explicitly "zh_CN").`,
    );
  }
  if (!input.workspaceHome.startsWith('/home/')) {
    throw new EnvIsolationError(
      `Guest HOME must be under /home/, got "${input.workspaceHome}".`,
    );
  }
  if (!Number.isInteger(input.proxyPort) || input.proxyPort < 1024 || input.proxyPort > 65535) {
    throw new EnvIsolationError(`Invalid dedicated proxy port "${input.proxyPort}".`);
  }

  const scheme = input.proxyScheme ?? 'socks5h';
  const proxyUrl = `${scheme}://${input.proxyHost}:${input.proxyPort}`;
  const httpProxyUrl = `http://${input.proxyHost}:${input.proxyPort}`;

  const env: Record<string, string> = {
    HOME: input.workspaceHome,
    USER: input.workspaceUser,
    LOGNAME: input.workspaceUser,
    SHELL: '/bin/bash',
    PATH: `${input.workspaceHome}/.local/bin:/usr/local/bin:/usr/bin:/bin`,
    TERM: 'xterm-256color',
    TZ: input.tz,
    LANG: input.posixLocale,
    LC_ALL: input.posixLocale,
    LANGUAGE: input.posixLocale.slice(0, 5),
    HTTP_PROXY: httpProxyUrl,
    HTTPS_PROXY: httpProxyUrl,
    ALL_PROXY: proxyUrl,
    http_proxy: httpProxyUrl,
    https_proxy: httpProxyUrl,
    all_proxy: proxyUrl,
    NO_PROXY: '127.0.0.1,localhost',
    no_proxy: '127.0.0.1,localhost',
  };

  if (input.extraSafeVars) {
    for (const [k, v] of Object.entries(input.extraSafeVars)) {
      if (k in env) {
        throw new EnvIsolationError(`Cannot override core isolated env variable "${k}".`);
      }
      assertSafeKeyAndValue(k, v);
      env[k] = v;
    }
  }

  return env;
}

const SAFE_WINDOWS_SYSROOT_REGEX = /^[A-Za-z]:[\\/](?:[A-Za-z0-9._ -]+[\\/]?)*$/;

function resolveSafeWindowsSystemRoot(explicitSystemRoot?: string): string {
  const procEnv = typeof process !== 'undefined' && process.env ? process.env : undefined;
  const nonEmpty = (s: string | undefined): string | undefined =>
    s !== undefined && s.trim().length > 0 ? s : undefined;
  const rawCandidate =
    explicitSystemRoot !== undefined
      ? explicitSystemRoot
      : (nonEmpty(procEnv?.SystemRoot) ?? nonEmpty(procEnv?.WINDIR) ?? 'C:\\Windows');
  const trimmed = rawCandidate.trim();
  if (
    !trimmed ||
    trimmed.includes('\0') ||
    trimmed.includes('..') ||
    !SAFE_WINDOWS_SYSROOT_REGEX.test(trimmed)
  ) {
    return 'C:\\Windows';
  }
  const normalized = trimmed.replace(/\//g, '\\').replace(/\\+$/, '');
  const segments = normalized.split('\\');
  if (
    segments.length < 2 ||
    segments.slice(1).some((seg) => !seg.trim() || seg === '.' || seg === '..') ||
    /^[A-Za-z]:\\Users(?:\\|$)/i.test(normalized)
  ) {
    return 'C:\\Windows';
  }
  return normalized;
}

/**
 * Constructs a sanitized minimal environment for host-side helper processes
 * (such as the Mihomo proxy sidecar or jailed project tunnel commands)
 * without leaking host `process.env` secrets, `$HOME`, `$USER`, or host `LANG`/`TZ`.
 */
export function buildIsolatedHostToolEnv(input: HostSidecarEnvInput): Record<string, string> {
  const trimmedScratch = input.scratchHomeDir.trim();
  if (
    !trimmedScratch ||
    trimmedScratch.includes('\0') ||
    trimmedScratch === '/' ||
    /^[\\/]+$/.test(trimmedScratch) ||
    /^[A-Za-z]:[\\/]*$/.test(trimmedScratch)
  ) {
    throw new EnvIsolationError('Host tool scratchHomeDir must be a dedicated non-root directory.');
  }
  if (input.extraPathDirs?.some((dir) => dir.includes('\0'))) {
    throw new EnvIsolationError('Null byte in host tool extraPathDirs.');
  }
  const tz = input.tz ?? 'UTC';
  if (!isValidIanaTimezone(tz)) {
    throw new EnvIsolationError(`Invalid TZ "${tz}" for host tool environment.`);
  }
  const locale = input.posixLocale ?? 'en_US.UTF-8';
  if (!VALID_ENGLISH_UTF8_LOCALE.test(locale)) {
    throw new EnvIsolationError(`Invalid locale "${locale}" for host tool environment.`);
  }

  const effectivePlatform: NodeJS.Platform =
    input.platform ?? (typeof process !== 'undefined' ? process.platform : 'linux');

  if (effectivePlatform === 'win32') {
    const sysRoot = resolveSafeWindowsSystemRoot(input.systemRoot);
    const basePaths = [
      ...(input.extraPathDirs ?? []),
      `${sysRoot}\\System32`,
      sysRoot,
      `${sysRoot}\\System32\\Wbem`,
      `${sysRoot}\\System32\\WindowsPowerShell\\v1.0`,
      `${sysRoot}\\System32\\OpenSSH`,
    ];
    const winTmp = `${trimmedScratch.replace(/[\\/]+$/, '')}\\tmp`;

    return {
      HOME: trimmedScratch,
      USERPROFILE: trimmedScratch,
      TMPDIR: winTmp,
      TEMP: winTmp,
      TMP: winTmp,
      USER: 'claudedeck',
      LOGNAME: 'claudedeck',
      PATH: Array.from(new Set(basePaths)).join(';'),
      SystemRoot: sysRoot,
      WINDIR: sysRoot,
      COMSPEC: `${sysRoot}\\System32\\cmd.exe`,
      PATHEXT: '.COM;.EXE;.BAT;.CMD',
      LANG: locale,
      LC_ALL: locale,
      TZ: tz,
      TERM: 'xterm-256color',
    };
  }

  const basePaths = [
    ...(input.extraPathDirs ?? []),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    '/usr/bin',
    '/bin',
    '/usr/sbin',
    '/sbin',
  ];

  return {
    HOME: trimmedScratch,
    TMPDIR: `${trimmedScratch.replace(/\/+$/, '')}/tmp`,
    USER: 'claudedeck',
    LOGNAME: 'claudedeck',
    PATH: Array.from(new Set(basePaths)).join(':'),
    LANG: locale,
    LC_ALL: locale,
    TZ: tz,
    TERM: 'xterm-256color',
  };
}

function isWindowsStylePath(p: string): boolean {
  return /^[A-Za-z]:(?:[\\/]|$)/.test(p) || p.includes('\\');
}

function hasParentTraversalSegment(p: string): boolean {
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(p);
}

function normalizeSlashPath(rawPath: string, treatBackslashAsSep: boolean): string {
  const unified = treatBackslashAsSep ? rawPath.replace(/\\/g, '/') : rawPath;
  const winDriveMatch = /^([A-Za-z]:)(?:\/(.*))?$/.exec(unified);
  if (winDriveMatch) {
    const drive = winDriveMatch[1]!;
    const rest = winDriveMatch[2] ?? '';
    const stack: string[] = [];
    for (const seg of rest.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        stack.pop();
      } else {
        stack.push(seg);
      }
    }
    return stack.length === 0 ? `${drive}/` : `${drive}/${stack.join('/')}`;
  }
  if (unified.startsWith('/')) {
    const stack: string[] = [];
    for (const seg of unified.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        stack.pop();
      } else {
        stack.push(seg);
      }
    }
    return stack.length === 0 ? '/' : `/${stack.join('/')}`;
  }
  return unified.replace(/\/+$/, '');
}

function splitPathListSegments(pathValue: string): string[] {
  const segments: string[] = [];
  let current = '';
  for (let i = 0; i < pathValue.length; i += 1) {
    const ch = pathValue[i]!;
    if (ch === ';') {
      const cleaned = current.trim().replace(/^"+|"+$/g, '');
      if (cleaned) segments.push(cleaned);
      current = '';
      continue;
    }
    if (ch === ':') {
      const unquotedCurrent = current.trimStart().replace(/^"+/, '');
      const next = pathValue[i + 1];
      const isWinDrivePrefix =
        unquotedCurrent.length === 1 &&
        /^[A-Za-z]$/.test(unquotedCurrent) &&
        (next === '\\' ||
          next === '/' ||
          next === undefined ||
          next === ';' ||
          next === ':' ||
          next === '"');
      if (!isWinDrivePrefix) {
        const cleaned = current.trim().replace(/^"+|"+$/g, '');
        if (cleaned) segments.push(cleaned);
        current = '';
        continue;
      }
    }
    current += ch;
  }
  const cleaned = current.trim().replace(/^"+|"+$/g, '');
  if (cleaned) segments.push(cleaned);
  return segments;
}

export function isAllowedScratchSubpath(
  candidateValue: string,
  hostHomeDir: string,
  allowedScratchDirs?: readonly string[],
): boolean {
  const trimmedCandidate = candidateValue.trim().replace(/^"+|"+$/g, '');
  if (
    !trimmedCandidate ||
    trimmedCandidate.includes('\0') ||
    hasParentTraversalSegment(trimmedCandidate)
  ) {
    return false;
  }

  const segments = splitPathListSegments(trimmedCandidate);
  if (segments.length !== 1) {
    return false;
  }

  const trimmedHome = hostHomeDir.trim();
  const isWinStyle = isWindowsStylePath(trimmedHome) || isWindowsStylePath(trimmedCandidate);
  const isCaseInsensitive =
    isWinStyle ||
    (typeof process !== 'undefined' &&
      (process.platform === 'darwin' || process.platform === 'win32'));

  const normCandidate = normalizeSlashPath(trimmedCandidate, isWinStyle);
  if (normCandidate === '/' || /^[A-Za-z]:\/$/.test(normCandidate)) {
    return false;
  }

  const normHome = trimmedHome ? normalizeSlashPath(trimmedHome, isWinStyle) : '';
  const cmpCandidate = isCaseInsensitive ? normCandidate.toLowerCase() : normCandidate;
  const cmpHome = isCaseInsensitive ? normHome.toLowerCase() : normHome;

  if (cmpHome && (cmpCandidate === cmpHome || cmpHome.startsWith(`${cmpCandidate}/`))) {
    return false;
  }

  if (allowedScratchDirs) {
    for (const rawScratch of allowedScratchDirs) {
      const trimmedScratch = rawScratch.trim();
      if (
        !trimmedScratch ||
        trimmedScratch.includes('\0') ||
        hasParentTraversalSegment(trimmedScratch)
      ) {
        continue;
      }
      const winScratch = isWinStyle || isWindowsStylePath(trimmedScratch);
      const caseInsensitive = isCaseInsensitive || winScratch;
      const normScratch = normalizeSlashPath(trimmedScratch, winScratch);
      if (normScratch === '/' || /^[A-Za-z]:\/$/.test(normScratch)) {
        continue;
      }
      const cmpScratch = caseInsensitive ? normScratch.toLowerCase() : normScratch;
      const cmpCand = caseInsensitive
        ? normalizeSlashPath(trimmedCandidate, winScratch).toLowerCase()
        : normCandidate;
      const cmpH = cmpHome
        ? caseInsensitive
          ? normalizeSlashPath(trimmedHome, winScratch).toLowerCase()
          : normHome
        : '';

      if (cmpH && (cmpScratch === cmpH || cmpH.startsWith(`${cmpScratch}/`))) {
        continue;
      }
      if (winScratch && cmpH && cmpScratch === `${cmpH}/appdata/local/temp`) {
        continue;
      }
      if (cmpCand === cmpScratch || cmpCand.startsWith(`${cmpScratch}/`)) {
        return true;
      }
    }
  }

  if (trimmedHome && isWindowsStylePath(trimmedHome)) {
    const winHome = normalizeSlashPath(trimmedHome, true).toLowerCase();
    if (!/^[a-z]:\/$/.test(winHome)) {
      const winCand = normalizeSlashPath(trimmedCandidate, true);
      const winCandLower = winCand.toLowerCase();
      const tempPrefix = `${winHome}/appdata/local/temp/`;
      if (winCandLower.startsWith(tempPrefix)) {
        const remainder = winCand.slice(tempPrefix.length);
        const firstSegment = remainder.split('/')[0] ?? '';
        if (firstSegment.trim().length > 0 && firstSegment !== '.' && firstSegment !== '..') {
          return true;
        }
      }
    }
  }

  return false;
}

function isHostHomeOrSubpath(value: string, hostHomeDir: string): boolean {
  const trimmedHome = hostHomeDir.trim();
  if (!trimmedHome) return false;

  const isWinStyle = isWindowsStylePath(trimmedHome) || isWindowsStylePath(value);
  const isCaseInsensitive =
    isWinStyle ||
    (typeof process !== 'undefined' &&
      (process.platform === 'darwin' || process.platform === 'win32'));

  const stripTrailing = (p: string): string =>
    p === '/' || /^[A-Za-z]:[\\/]$/.test(p) ? p : p.replace(/[\\/]+$/, '');

  const cleanHome = stripTrailing(trimmedHome);
  if (!cleanHome) return false;

  const cleanVal = stripTrailing(value);
  const normHome = normalizeSlashPath(cleanHome, isWinStyle);
  const normVal = isWinStyle ? cleanVal.replace(/\\/g, '/') : cleanVal;
  const resolvedVal = normalizeSlashPath(value, isWinStyle);
  const rawNormVal = isWinStyle ? value.replace(/\\/g, '/') : value;

  const cmpHome = isCaseInsensitive ? normHome.toLowerCase() : normHome;
  const cmpVal = isCaseInsensitive ? normVal.toLowerCase() : normVal;
  const cmpResolvedVal = isCaseInsensitive ? resolvedVal.toLowerCase() : resolvedVal;
  const cmpRawVal = isCaseInsensitive ? rawNormVal.toLowerCase() : rawNormVal;

  if (cmpVal === cmpHome || cmpResolvedVal === cmpHome) return true;
  if (cmpHome === '/' || /^[a-z]:\/$/i.test(cmpHome)) {
    return false;
  }
  return (
    cmpVal.startsWith(`${cmpHome}/`) ||
    cmpResolvedVal.startsWith(`${cmpHome}/`) ||
    cmpRawVal.startsWith(`${cmpHome}/`)
  );
}

function isSingleValueHostHomeLeak(
  candidate: string,
  hostHomeDir: string,
  allowedScratchDirs?: readonly string[],
): boolean {
  if (!isHostHomeOrSubpath(candidate, hostHomeDir)) {
    return false;
  }
  return !isAllowedScratchSubpath(candidate, hostHomeDir, allowedScratchDirs);
}

function hasDisallowedHostHomeLeak(
  rawValue: string,
  hostHomeDir: string,
  allowedScratchDirs?: readonly string[],
): boolean {
  if (!hostHomeDir.trim() || !rawValue) {
    return false;
  }
  const segments = splitPathListSegments(rawValue);
  for (const segment of segments) {
    if (isSingleValueHostHomeLeak(segment, hostHomeDir, allowedScratchDirs)) {
      return true;
    }
  }
  if (segments.length === 0) {
    return isSingleValueHostHomeLeak(rawValue, hostHomeDir, allowedScratchDirs);
  }
  return false;
}

/**
 * Runtime audit assertion verifying that no host environment secrets or host identity values
 * leaked into a constructed environment map.
 */
export function assertZeroHostEnvLeak(
  candidateEnv: Readonly<Record<string, string>>,
  hostInfo: {
    hostHomeDir: string;
    hostUsername?: string;
    localeMode?: LocaleMode;
    allowedScratchDirs?: readonly string[];
  },
): void {
  const localeMode: LocaleMode = hostInfo.localeMode ?? 'en_US';
  for (const [key, val] of Object.entries(candidateEnv)) {
    const upperKey = key.toUpperCase();
    if (upperKey === 'LANG' || upperKey === 'LC_ALL') {
      if (key !== 'LANG' && key !== 'LC_ALL') {
        throw new EnvIsolationError(`Leaked non-canonical locale env key: ${key}`);
      }
      if (!isAllowedPosixLocaleForMode(val, localeMode)) {
        throw new EnvIsolationError(
          localeMode === 'zh_CN'
            ? `Leaked non-aligned locale "${val}" in env var ${key} (expected zh_CN.UTF-8)`
            : `Leaked non-aligned locale "${val}" in env var ${key} (must match en_XX.UTF-8)`,
        );
      }
    } else if (FORBIDDEN_ENV_KEY_PATTERNS.some((rx) => rx.test(key))) {
      throw new EnvIsolationError(`Leaked forbidden env key: ${key}`);
    }
    if (
      hostInfo.hostHomeDir &&
      hasDisallowedHostHomeLeak(val, hostInfo.hostHomeDir, hostInfo.allowedScratchDirs)
    ) {
      throw new EnvIsolationError(`Leaked host HOME directory in env var ${key}`);
    }
    if (
      hostInfo.hostUsername &&
      (key === 'USER' || key === 'LOGNAME') &&
      val === hostInfo.hostUsername
    ) {
      throw new EnvIsolationError(`Leaked host username in env var ${key}`);
    }
    const isExplicitZhLocaleVar =
      localeMode === 'zh_CN' &&
      ((key === 'LANG' && val === 'zh_CN.UTF-8') ||
        (key === 'LC_ALL' && val === 'zh_CN.UTF-8') ||
        (key === 'LANGUAGE' && val === 'zh_CN'));
    if (!isExplicitZhLocaleVar && /^zh_/i.test(val)) {
      throw new EnvIsolationError(`Leaked non-aligned locale "${val}" in env var ${key}`);
    }
  }
}
