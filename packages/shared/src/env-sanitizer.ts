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

/**
 * Constructs a sanitized minimal environment for host-side helper processes
 * (such as the Mihomo proxy sidecar or jailed project tunnel commands)
 * without leaking host `process.env` secrets, `$HOME`, `$USER`, or host `LANG`/`TZ`.
 */
export function buildIsolatedHostToolEnv(input: HostSidecarEnvInput): Record<string, string> {
  if (!input.scratchHomeDir || input.scratchHomeDir === '/') {
    throw new EnvIsolationError('Host tool scratchHomeDir must be a dedicated non-root directory.');
  }
  const tz = input.tz ?? 'UTC';
  if (!isValidIanaTimezone(tz)) {
    throw new EnvIsolationError(`Invalid TZ "${tz}" for host tool environment.`);
  }
  const locale = input.posixLocale ?? 'en_US.UTF-8';
  if (!VALID_ENGLISH_UTF8_LOCALE.test(locale)) {
    throw new EnvIsolationError(`Invalid locale "${locale}" for host tool environment.`);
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
    HOME: input.scratchHomeDir,
    TMPDIR: `${input.scratchHomeDir}/tmp`,
    USER: 'claudedeck',
    LOGNAME: 'claudedeck',
    PATH: Array.from(new Set(basePaths)).join(':'),
    LANG: locale,
    LC_ALL: locale,
    TZ: tz,
    TERM: 'xterm-256color',
  };
}

function isHostHomeOrSubpath(value: string, hostHomeDir: string): boolean {
  const trimmedHome = hostHomeDir.trim();
  if (!trimmedHome) return false;

  const isWinStyle = /^[A-Za-z]:[\\/]/.test(trimmedHome) || trimmedHome.includes('\\');
  const isCaseInsensitive =
    isWinStyle ||
    (typeof process !== 'undefined' &&
      (process.platform === 'darwin' || process.platform === 'win32'));

  const stripTrailing = (p: string): string =>
    p === '/' || /^[A-Za-z]:[\\/]$/.test(p) ? p : p.replace(/[\\/]+$/, '');

  const cleanHome = stripTrailing(trimmedHome);
  if (!cleanHome) return false;

  const cleanVal = stripTrailing(value);
  const normHome = isWinStyle ? cleanHome.replace(/\\/g, '/') : cleanHome;
  const normVal = isWinStyle ? cleanVal.replace(/\\/g, '/') : cleanVal;
  const rawNormVal = isWinStyle ? value.replace(/\\/g, '/') : value;

  const cmpHome = isCaseInsensitive ? normHome.toLowerCase() : normHome;
  const cmpVal = isCaseInsensitive ? normVal.toLowerCase() : normVal;
  const cmpRawVal = isCaseInsensitive ? rawNormVal.toLowerCase() : rawNormVal;

  if (cmpVal === cmpHome) return true;
  if (cmpHome === '/' || /^[a-z]:\/$/i.test(cmpHome)) {
    return false;
  }
  return cmpVal.startsWith(`${cmpHome}/`) || cmpRawVal.startsWith(`${cmpHome}/`);
}

/**
 * Runtime audit assertion verifying that no host environment secrets or host identity values
 * leaked into a constructed environment map.
 */
export function assertZeroHostEnvLeak(
  candidateEnv: Readonly<Record<string, string>>,
  hostInfo: { hostHomeDir: string; hostUsername?: string; localeMode?: LocaleMode },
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
    if (hostInfo.hostHomeDir && isHostHomeOrSubpath(val, hostInfo.hostHomeDir)) {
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
