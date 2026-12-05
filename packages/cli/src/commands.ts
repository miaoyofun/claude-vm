import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';
import { buildChromiumFingerprintArgs } from '@claudedeck/fingerprint';
import { verifyExitThroughProxy } from '@claudedeck/proxy-core';
import {
  deriveProfileNetworkAllocation,
  materializeProfileBundle,
  renderFailClosedNftables,
  selectNextClaudeAccount,
} from '@claudedeck/runtime-driver';
import {
  AccountDispatchStrategySchema,
  DeckStateSchema,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  buildIsolatedHostToolEnv,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  runFleetIsolationAudit,
  toGuestMountPath,
  validateAuthorizedMount,
  type AccountDispatchStrategy,
  type AlignedGeoLocale,
  type AuthorizedMount,
  type EgressCheckResult,
  type FleetAuditOptions,
  type FleetAuditReport,
  type Profile,
} from '@claudedeck/shared';
import {
  describeBoundProxy,
  readDeckState,
  resolveDataDir,
  resolveProfileByIdOrName,
  type BoundProxySummary,
  type CliDeckState,
} from './state-reader.js';

const execFileAsync = promisify(execFile);

export const CLI_VERSION = '0.1.0';

const REDACTED_HOME_PLACEHOLDER = '<redacted-home>';
const MAX_GEO_VERIFICATION_AGE_MS = 30 * 60 * 1000;
const DOCTOR_TOOL_TIMEOUT_MS = 2500;
const UNIX_DOCTOR_BIN_DIRS: readonly string[] = [
  '/opt/homebrew/bin',
  '/usr/local/bin',
  '/usr/bin',
  '/bin',
  '/usr/sbin',
  '/sbin',
];
const WINDOWS_DOCTOR_BIN_DIRS: readonly string[] = [
  'C:\\Program Files\\Docker\\Docker\\resources\\bin',
  'C:\\Program Files\\Lima\\bin',
  'C:\\ProgramData\\chocolatey\\bin',
  'C:\\Program Files\\Git\\usr\\bin',
  'C:\\Windows\\System32',
];

function getSafeHostUsername(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

function getHomePrefixesToRedact(hostHomeDir: string): string[] {
  const prefixes = new Set<string>();
  const addPrefix = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    const cleaned = trimmed.replace(/[\\/]+$/, '');
    if (cleaned.length <= 1 || /^[A-Za-z]:$/.test(cleaned)) return;
    prefixes.add(cleaned);
  };
  const addWithResolvedAndReal = (dir: string) => {
    addPrefix(dir);
    if (path.isAbsolute(dir)) {
      const resolved = path.resolve(dir);
      addPrefix(resolved);
      try {
        addPrefix(fs.realpathSync(resolved));
      } catch {
        // homeDir may be virtual/non-existent in unit tests
      }
    }
  };

  addWithResolvedAndReal(hostHomeDir);
  addWithResolvedAndReal(os.homedir());
  return Array.from(prefixes).sort((a, b) => b.length - a.length);
}

function replaceLiteralAll(haystack: string, needle: string, replacement: string): string {
  if (!needle || needle === '/' || !haystack.includes(needle)) {
    return haystack;
  }
  return haystack.split(needle).join(replacement);
}

function safeGuestMountDisplayPath(guestAlias: string): string {
  try {
    return toGuestMountPath(guestAlias);
  } catch {
    return `/workspace/projects/${guestAlias}`;
  }
}

function redactHostHome(text: string, hostHomeDir: string): string {
  if (!text) return text;
  const prefixes = getHomePrefixesToRedact(hostHomeDir);
  let output = text;
  for (const prefix of prefixes) {
    output = replaceLiteralAll(output, prefix, REDACTED_HOME_PLACEHOLDER);
  }
  return output;
}

function redactHostPaths(
  text: string,
  hostHomeDir: string,
  mounts: readonly Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>[] = [],
): string {
  if (!text) return text;
  const replacements: Array<[string, string]> = [];
  for (const mount of mounts) {
    const guestPath = safeGuestMountDisplayPath(mount.guestAlias);
    const raw = mount.hostPath.trim().replace(/[\\/]+$/, '');
    if (raw && raw.length > 1 && !/^[A-Za-z]:$/.test(raw)) {
      replacements.push([raw, guestPath]);
      if (path.isAbsolute(raw)) {
        const resolved = path.resolve(raw).replace(/[\\/]+$/, '');
        if (resolved.length > 1) {
          replacements.push([resolved, guestPath]);
        }
        try {
          const real = fs.realpathSync(resolved).replace(/[\\/]+$/, '');
          if (real.length > 1) {
            replacements.push([real, guestPath]);
          }
        } catch {
          // ignore non-existent or dangling paths during redaction
        }
      }
    }
  }
  replacements.sort((a, b) => b[0].length - a[0].length);
  let output = text;
  for (const [needle, replacement] of replacements) {
    output = replaceLiteralAll(output, needle, replacement);
  }
  return redactHostHome(output, hostHomeDir);
}

function parseStringRecordEnv(raw: unknown): Record<string, string> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('Expected a JSON object mapping environment variable names to string values.');
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v !== 'string') {
      throw new Error(`Environment variable "${k}" must have a string value.`);
    }
    out[k] = v;
  }
  return out;
}

export interface ParsedCliArgs {
  command: string;
  positionals: string[];
  json: boolean;
  dataDir?: string;
  endpoint?: string;
  strategy?: AccountDispatchStrategy;
  proxyHost?: string;
  proxyProtocol?: 'http' | 'socks5';
  timeoutMs?: number;
  maxFiveHourPercent?: number;
  maxSevenDayPercent?: number;
  allowUnverifiedEgress: boolean;
  writeBundle: boolean;
  help: boolean;
  version: boolean;
  errors: string[];
}

export interface CliCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface CliRunOptions {
  dataDir?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  version?: string;
  verifyExitFn?: typeof verifyExitThroughProxy;
}

export interface ProfileListItem {
  id: string;
  idPrefix: string;
  name: string;
  group: string;
  runtimeMode: Profile['runtimeMode'];
  hostname: string;
  boundProxy: string;
  dedicatedMixedPort: number;
  dedicatedDnsPort: number;
  exitIp: string | null;
  countryCode: string | null;
  timezone: string | null;
  locale: string;
  accountEmail: string | null;
  fiveHourUsagePercent: number;
  sevenDayUsagePercent: number;
  autoDispatch: boolean;
  priority: number;
  status: Profile['status'];
}

export interface InspectedMountEntry {
  id: string;
  guestAlias: string;
  guestPath: string;
  hostPath: string;
  readOnly: boolean;
  valid: boolean;
  validationError: string | null;
}

export interface ProfileInspectionReport {
  profile: {
    id: string;
    idPrefix: string;
    name: string;
    group: string;
    runtimeMode: Profile['runtimeMode'];
    status: Profile['status'];
    hostname: string;
    macAddress: string;
    gatewayMacAddress: string;
    machineId: string;
    hardwareUuid: string;
    workspaceUser: string;
    workspaceHome: string;
    browserUser: string;
    browserHome: string;
    display: Profile['fingerprint']['display'];
    geo: Profile['geo'];
    proxy: {
      summary: BoundProxySummary;
      dedicatedMixedPort: number;
      dedicatedDnsPort: number;
      expectedCountryCode: string | null;
    };
    remoteVps: {
      configured: boolean;
      endpointUrl: string | null;
      pinnedCertSha256: string | null;
    };
    claudeAccount: Profile['claudeAccount'];
  };
  network: {
    slot: number;
    proxyGatewayIp: string;
    guestIp: string;
    gatewayCidr: string;
    guestCidr: string;
    workspaceVncPort: number;
    browserVncPort: number;
  };
  authorizedMounts: InspectedMountEntry[];
  bundleDir: string;
  bundleMaterialized: boolean;
  artifacts: {
    'guest-env.json': Record<string, string> | null;
    'nftables.conf': string;
    'lima-base.yaml': string;
    'chromium-flags.json': {
      executable: string;
      user: string;
      home: string;
      browserLang: string;
      acceptLanguage: string;
      args: string[];
    };
  };
  warnings: string[];
}

export type DoctorCheckStatus = 'pass' | 'warn' | 'fail';

export interface DoctorCheck {
  id: string;
  category: string;
  status: DoctorCheckStatus;
  summary: string;
  detail?: string;
}

export interface DoctorReport {
  checkedAt: string;
  ok: boolean;
  dataDir: string;
  platform: NodeJS.Platform;
  arch: string;
  nodeVersion: string;
  summary: {
    pass: number;
    warn: number;
    fail: number;
    total: number;
  };
  checks: DoctorCheck[];
}

export function formatCliHelp(version = CLI_VERSION): string {
  return [
    `ClaudeDeck CLI v${version} — Anti-Detect Profile Fleet, Isolation & Dispatch Tool`,
    '',
    'Usage:',
    '  claudedeck <command> [options]',
    '',
    'Commands:',
    '  list [--json]                              List all profiles with proxy, exit IP, TZ, locale, account quota, and status',
    '  audit [--json]                             Run cross-profile collision & Hard Invariant audit (exit 1 on critical findings)',
    '  doctor [--json] [--data-dir <path>]        Run read-only host runtime, permissions, vault, tool & fleet security diagnostics',
    '  verify <profileIdOrName> [--endpoint <url>] [--json]',
    '                                             Verify live egress through the profile dedicated mixed port (fail-closed)',
    '  inspect <profileIdOrName> [--write-bundle] [--json]',
    '                                             Inspect isolation config (read-only by default; pass --write-bundle to write files)',
    '  dispatch [--strategy balanced|priority-order] [--json]',
    '                                             Run deterministic account eligibility & quota ranking',
    '  help                                       Show this help message',
    '  --version                                  Print CLI version',
    '',
    'Global Options:',
    '  --data-dir <path>                          Override ClaudeDeck data directory (default: $CLAUDEDECK_DATA_DIR or platform app data dir)',
    '  --json                                     Emit machine-readable JSON to stdout',
    '  -h, --help                                 Show help',
    '  -v, --version                              Show version',
    '',
    'Inspect Options:',
    '  --write-bundle                             Explicitly materialize bundle files to disk (requires valid proxy, matching country, and fresh <=30m geo verification)',
    '',
    'Verify Options:',
    '  --endpoint <url>                           Override GeoIP check endpoint URL',
    '  --proxy-host <host>                        Dedicated proxy listener host (default: 127.0.0.1)',
    '  --proxy-protocol <http|socks5>             Dedicated listener protocol (default: http)',
    '  --timeout-ms <ms>                          Egress probe timeout in milliseconds',
    '',
    'Dispatch Options:',
    '  --strategy <balanced|priority-order>       Ranking strategy (default: balanced)',
    '  --max-5h <percent>                         Max 5-hour quota threshold (default: 90)',
    '  --max-7d <percent>                         Max 7-day quota threshold (default: 95)',
    '  --allow-unverified-egress                  Allow profiles without verified exit IP/TZ (still enforces proxy binding, en_XX.UTF-8 locale, and valid TZ/country when present)',
    '',
    'Environment:',
    '  CLAUDEDECK_DATA_DIR                        Path containing state.json (overrides platform default)',
    '',
  ].join('\n');
}

function parseFiniteNumberFlag(flagName: string, raw: string, errors: string[]): number | undefined {
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    errors.push(`Flag ${flagName} requires a valid number, got "${raw}".`);
    return undefined;
  }
  return num;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    command: '',
    positionals: [],
    json: false,
    allowUnverifiedEgress: false,
    writeBundle: false,
    help: false,
    version: false,
    errors: [],
  };

  let afterDoubleDash = false;

  const readFlagValue = (
    flagName: string,
    inlineValue: string | undefined,
    indexRef: { i: number },
  ): string | undefined => {
    if (inlineValue !== undefined) {
      if (inlineValue.trim() === '') {
        result.errors.push(`Flag ${flagName} requires a non-empty value.`);
        return undefined;
      }
      return inlineValue;
    }
    const next = argv[indexRef.i + 1];
    if (next === undefined || next.startsWith('-')) {
      result.errors.push(`Flag ${flagName} requires a value.`);
      return undefined;
    }
    indexRef.i += 1;
    return next;
  };

  const indexRef = { i: 0 };
  for (; indexRef.i < argv.length; indexRef.i += 1) {
    const token = argv[indexRef.i];
    if (token === undefined) continue;

    if (afterDoubleDash) {
      if (!result.command) {
        result.command = token;
      } else {
        result.positionals.push(token);
      }
      continue;
    }

    if (token === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!token.startsWith('-') || token === '-') {
      if (!result.command) {
        result.command = token.toLowerCase();
      } else {
        result.positionals.push(token);
      }
      continue;
    }

    const eqIdx = token.indexOf('=');
    const flag = eqIdx === -1 ? token : token.slice(0, eqIdx);
    const inlineValue = eqIdx === -1 ? undefined : token.slice(eqIdx + 1);

    switch (flag) {
      case '-h':
      case '--help':
        result.help = true;
        break;
      case '-v':
      case '-V':
      case '--version':
        result.version = true;
        break;
      case '--json':
        result.json = true;
        break;
      case '--allow-unverified-egress':
        result.allowUnverifiedEgress = true;
        break;
      case '--write-bundle':
        result.writeBundle = true;
        break;
      case '--data-dir': {
        const val = readFlagValue('--data-dir', inlineValue, indexRef);
        if (val !== undefined) result.dataDir = val;
        break;
      }
      case '--endpoint': {
        const val = readFlagValue('--endpoint', inlineValue, indexRef);
        if (val !== undefined) result.endpoint = val;
        break;
      }
      case '--proxy-host': {
        const val = readFlagValue('--proxy-host', inlineValue, indexRef);
        if (val !== undefined) result.proxyHost = val;
        break;
      }
      case '--proxy-protocol': {
        const val = readFlagValue('--proxy-protocol', inlineValue, indexRef);
        if (val !== undefined) {
          const lower = val.trim().toLowerCase();
          if (lower === 'http' || lower === 'socks5') {
            result.proxyProtocol = lower;
          } else {
            result.errors.push(
              `Flag --proxy-protocol must be "http" or "socks5", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--strategy': {
        const val = readFlagValue('--strategy', inlineValue, indexRef);
        if (val !== undefined) {
          const parsedStrategy = AccountDispatchStrategySchema.safeParse(val.trim());
          if (parsedStrategy.success) {
            result.strategy = parsedStrategy.data;
          } else {
            result.errors.push(
              `Flag --strategy must be "balanced" or "priority-order", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--timeout-ms': {
        const val = readFlagValue('--timeout-ms', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--timeout-ms', val, result.errors);
          if (num !== undefined) {
            if (num <= 0) {
              result.errors.push('--timeout-ms must be greater than 0.');
            } else {
              result.timeoutMs = Math.round(num);
            }
          }
        }
        break;
      }
      case '--max-5h': {
        const val = readFlagValue('--max-5h', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--max-5h', val, result.errors);
          if (num !== undefined) {
            if (num < 1 || num > 100) {
              result.errors.push('--max-5h must be between 1 and 100.');
            } else {
              result.maxFiveHourPercent = num;
            }
          }
        }
        break;
      }
      case '--max-7d': {
        const val = readFlagValue('--max-7d', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--max-7d', val, result.errors);
          if (num !== undefined) {
            if (num < 1 || num > 100) {
              result.errors.push('--max-7d must be between 1 and 100.');
            } else {
              result.maxSevenDayPercent = num;
            }
          }
        }
        break;
      }
      default:
        result.errors.push(`Unknown flag "${flag}".`);
        break;
    }
  }

  return result;
}

// ---------------------------------------------------------------------------
// Fleet Anti-Correlation & Hard Invariant Audit (delegates to @claudedeck/shared)
// ---------------------------------------------------------------------------

export function runFleetAudit(
  profiles: readonly Profile[],
  options: FleetAuditOptions = {},
): FleetAuditReport {
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const report = runFleetIsolationAudit(profiles, { homeDir: options.homeDir });
  const allMounts = profiles.flatMap((profile) => profile.authorizedMounts);

  return {
    ...report,
    findings: report.findings.map((finding) => ({
      ...finding,
      summary: redactHostPaths(finding.summary, effectiveHomeDir, allMounts),
      remediation: redactHostHome(finding.remediation, effectiveHomeDir),
    })),
  };
}

// ---------------------------------------------------------------------------
// Read-Only Host & Security Diagnostics (`claudedeck doctor`)
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function formatPosixMode(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

function isExecutableFileSync(candidatePath: string, targetPlatform: NodeJS.Platform): boolean {
  if (!candidatePath) return false;
  try {
    const stat = fs.statSync(candidatePath);
    if (!stat.isFile()) return false;
    fs.accessSync(
      candidatePath,
      targetPlatform === 'win32' ? fs.constants.R_OK : fs.constants.X_OK,
    );
    return true;
  } catch {
    return false;
  }
}

function findExecutableInDirs(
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

interface HostToolProbeResult {
  name: string;
  found: boolean;
  binaryPath: string | null;
  versionLine: string | null;
}

function isPosixGroupOrWorldWritable(dirPath: string): boolean {
  try {
    const stat = fs.statSync(dirPath);
    return ((stat.mode & 0o777) & 0o022) !== 0;
  } catch {
    return false;
  }
}

async function probeOptionalHostTools(params: {
  dataDir: string;
  platform: NodeJS.Platform;
  effectiveHomeDir: string;
}): Promise<HostToolProbeResult[]> {
  const scratchHomeDir = path.join(os.tmpdir(), 'claudedeck-doctor-scratch');
  const toolEnv = buildIsolatedHostToolEnv({ scratchHomeDir });
  const hostUsername = getSafeHostUsername();
  if (params.platform !== 'win32') {
    assertZeroHostEnvLeak(toolEnv, { hostHomeDir: params.effectiveHomeDir, hostUsername });
  }

  const isWin = params.platform === 'win32';
  const exeSuffix = isWin ? '.exe' : '';
  const standardDirs = isWin
    ? WINDOWS_DOCTOR_BIN_DIRS
    : toolEnv.PATH
      ? toolEnv.PATH.split(':').filter(Boolean)
      : UNIX_DOCTOR_BIN_DIRS;

  const dataDirMihomoDirs: string[] = [];
  if (isWin || !isPosixGroupOrWorldWritable(params.dataDir)) {
    const mihomoRootDir = path.join(params.dataDir, 'mihomo');
    const mihomoBinDir = path.join(mihomoRootDir, 'bin');
    const legacyBinDir = path.join(params.dataDir, 'bin');
    if (
      isWin ||
      (!isPosixGroupOrWorldWritable(mihomoRootDir) &&
        !isPosixGroupOrWorldWritable(mihomoBinDir))
    ) {
      dataDirMihomoDirs.push(mihomoBinDir);
    }
    if (isWin || !isPosixGroupOrWorldWritable(legacyBinDir)) {
      dataDirMihomoDirs.push(legacyBinDir);
    }
  }

  const toolSpecs: ReadonlyArray<{
    name: string;
    versionArgs: readonly string[];
    searchDirs: readonly string[];
  }> = [
    {
      name: 'mihomo',
      versionArgs: ['-v'],
      searchDirs: Array.from(new Set([...dataDirMihomoDirs, ...standardDirs])),
    },
    {
      name: 'limactl',
      versionArgs: ['--version'],
      searchDirs: standardDirs,
    },
    {
      name: 'docker',
      versionArgs: ['--version'],
      searchDirs: standardDirs,
    },
    {
      name: 'openssl',
      versionArgs: ['version'],
      searchDirs: standardDirs,
    },
  ];

  return Promise.all(
    toolSpecs.map(async (spec): Promise<HostToolProbeResult> => {
      const binaryPath = findExecutableInDirs(
        `${spec.name}${exeSuffix}`,
        spec.searchDirs,
        params.platform,
      );
      if (!binaryPath) {
        return {
          name: spec.name,
          found: false,
          binaryPath: null,
          versionLine: null,
        };
      }

      let versionLine: string | null = null;
      try {
        const { stdout, stderr } = await execFileAsync(binaryPath, [...spec.versionArgs], {
          cwd: os.tmpdir(),
          env: toolEnv,
          shell: false,
          timeout: DOCTOR_TOOL_TIMEOUT_MS,
          windowsHide: true,
        });
        const firstLine = `${stdout}\n${stderr}`
          .split(/\r?\n/)
          .map((line) => line.trim())
          .find((line) => line.length > 0);
        if (firstLine) {
          versionLine = redactHostHome(firstLine.slice(0, 120), params.effectiveHomeDir);
        }
      } catch {
        // Binary exists even if version probe exited non-zero or timed out
      }

      return {
        name: spec.name,
        found: true,
        binaryPath: redactHostHome(binaryPath, params.effectiveHomeDir),
        versionLine,
      };
    }),
  );
}

/**
 * Strictly read-only diagnostic suite (`claudedeck doctor`).
 * NEVER creates directories, `.vault.key`, or `state.json` on disk.
 */
export async function runDoctor(options: CliRunOptions = {}): Promise<DoctorReport> {
  const checkedAt = new Date().toISOString();
  const platform = options.platform ?? process.platform;
  const arch = process.arch;
  const nodeVersion = process.versions.node;
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const dataDir = resolveDataDir({
    dataDir: options.dataDir,
    env: options.env,
    platform: options.platform,
    homeDir: options.homeDir,
  });
  const displayDataDir = redactHostHome(dataDir, effectiveHomeDir);

  const checks: DoctorCheck[] = [];

  // 1. node-runtime: Node.js >= 20 + platform/arch
  const nodeMajor = Number.parseInt(nodeVersion.split('.')[0] ?? '0', 10);
  const nodeVersionOk = Number.isFinite(nodeMajor) && nodeMajor >= 20;
  checks.push({
    id: 'node-runtime',
    category: 'runtime',
    status: nodeVersionOk ? 'pass' : 'fail',
    summary: nodeVersionOk
      ? `Node.js v${nodeVersion} (${platform}/${arch}) satisfies >=20 requirement.`
      : `Node.js v${nodeVersion} (${platform}/${arch}) is below required v20.0.0.`,
    ...(!nodeVersionOk ? { detail: 'Upgrade to Node.js 20 LTS or newer.' } : {}),
  });

  // 2. data-dir: existence & tight POSIX permissions ((mode & 0o077) === 0)
  let dataDirExists = false;
  try {
    const dirStat = fs.statSync(dataDir);
    if (!dirStat.isDirectory()) {
      checks.push({
        id: 'data-dir',
        category: 'storage',
        status: 'fail',
        summary: `Data path "${displayDataDir}" exists but is not a directory.`,
      });
    } else {
      dataDirExists = true;
      if (platform !== 'win32') {
        const mode = dirStat.mode & 0o777;
        if ((mode & 0o077) !== 0) {
          checks.push({
            id: 'data-dir',
            category: 'storage',
            status: 'warn',
            summary: `Data directory "${displayDataDir}" has permissive mode ${formatPosixMode(mode)} (group/world accessible).`,
            detail: `Restrict to owner-only permissions: chmod 700 "${displayDataDir}".`,
          });
        } else {
          checks.push({
            id: 'data-dir',
            category: 'storage',
            status: 'pass',
            summary: `Data directory "${displayDataDir}" exists with tight permissions (${formatPosixMode(mode)}).`,
          });
        }
      } else {
        checks.push({
          id: 'data-dir',
          category: 'storage',
          status: 'pass',
          summary: `Data directory "${displayDataDir}" exists.`,
        });
      }
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      checks.push({
        id: 'data-dir',
        category: 'storage',
        status: 'warn',
        summary: `Data directory "${displayDataDir}" does not exist yet (read-only check; nothing created).`,
      });
    } else {
      const reason = redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
      checks.push({
        id: 'data-dir',
        category: 'storage',
        status: 'fail',
        summary: `Unable to inspect data directory "${displayDataDir}": ${reason}`,
      });
    }
  }

  // 3. state-file: readability, POSIX permissions, and strict DeckStateSchema validity
  const stateFilePath = path.join(dataDir, 'state.json');
  const displayStatePath = redactHostHome(stateFilePath, effectiveHomeDir);
  let validatedProfiles: Profile[] | null = null;
  let stateFileInvalid = false;

  if (!dataDirExists) {
    checks.push({
      id: 'state-file',
      category: 'storage',
      status: 'warn',
      summary: `State file "${displayStatePath}" not found (data directory not initialized yet).`,
    });
  } else {
    let stateStat: fs.Stats | null = null;
    try {
      stateStat = fs.lstatSync(stateFilePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        checks.push({
          id: 'state-file',
          category: 'storage',
          status: 'warn',
          summary: `State file "${displayStatePath}" does not exist yet (read-only check; nothing created).`,
        });
      } else {
        stateFileInvalid = true;
        const reason = redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
        checks.push({
          id: 'state-file',
          category: 'storage',
          status: 'fail',
          summary: `Unable to stat state file "${displayStatePath}": ${reason}`,
        });
      }
    }

    if (stateStat !== null) {
      if (stateStat.isSymbolicLink() || !stateStat.isFile()) {
        stateFileInvalid = true;
        checks.push({
          id: 'state-file',
          category: 'storage',
          status: 'fail',
          summary: `State path "${displayStatePath}" must be a regular file.`,
        });
      } else {
        let rawStateText: string | null = null;
        try {
          rawStateText = fs.readFileSync(stateFilePath, 'utf8');
        } catch (err) {
          stateFileInvalid = true;
          const reason = redactHostHome(
            err instanceof Error ? err.message : String(err),
            effectiveHomeDir,
          );
          checks.push({
            id: 'state-file',
            category: 'storage',
            status: 'fail',
            summary: `State file "${displayStatePath}" is not readable: ${reason}`,
          });
        }

        if (rawStateText !== null) {
          let parsedState: unknown;
          let jsonValid = false;
          try {
            parsedState = JSON.parse(rawStateText);
            jsonValid = true;
          } catch {
            stateFileInvalid = true;
            checks.push({
              id: 'state-file',
              category: 'storage',
              status: 'fail',
              summary: `State file "${displayStatePath}" contains invalid JSON.`,
            });
          }

          if (jsonValid) {
            const schemaResult = DeckStateSchema.safeParse(parsedState);
            if (!schemaResult.success) {
              stateFileInvalid = true;
              const firstIssue = schemaResult.error.issues[0];
              const issuePath =
                firstIssue && firstIssue.path.length > 0 ? firstIssue.path.join('.') : 'root';
              const issueMsg = redactHostHome(
                firstIssue?.message ?? 'schema validation failed',
                effectiveHomeDir,
              );
              checks.push({
                id: 'state-file',
                category: 'storage',
                status: 'fail',
                summary: `State file "${displayStatePath}" failed DeckStateSchema validation (${issuePath}: ${issueMsg}).`,
              });
            } else {
              validatedProfiles = schemaResult.data.profiles;
              const countsLabel = `${schemaResult.data.profiles.length} profiles, ${schemaResult.data.proxyNodes.length} proxy nodes, ${schemaResult.data.proxyChains.length} chains`;
              if (platform !== 'win32') {
                const mode = stateStat.mode & 0o777;
                if ((mode & 0o077) !== 0) {
                  checks.push({
                    id: 'state-file',
                    category: 'storage',
                    status: 'warn',
                    summary: `State file "${displayStatePath}" is schema-valid (${countsLabel}) but has permissive mode ${formatPosixMode(mode)}.`,
                    detail: `Restrict to owner-only permissions: chmod 600 "${displayStatePath}".`,
                  });
                } else {
                  checks.push({
                    id: 'state-file',
                    category: 'storage',
                    status: 'pass',
                    summary: `State file "${displayStatePath}" is readable, schema-valid (${countsLabel}), and tight (${formatPosixMode(mode)}).`,
                  });
                }
              } else {
                checks.push({
                  id: 'state-file',
                  category: 'storage',
                  status: 'pass',
                  summary: `State file "${displayStatePath}" is readable and schema-valid (${countsLabel}).`,
                });
              }
            }
          }
        }
      }
    }
  }

  // 4. vault-integrity: secrets.enc.json JSON structure + .vault.key 32-byte length & POSIX 0600
  const vaultFilePath = path.join(dataDir, 'secrets.enc.json');
  const keyFilePath = path.join(dataDir, '.vault.key');
  const displayVaultPath = redactHostHome(vaultFilePath, effectiveHomeDir);
  const displayKeyPath = redactHostHome(keyFilePath, effectiveHomeDir);
  const vaultFailures: string[] = [];
  const vaultWarnings: string[] = [];
  const vaultNotes: string[] = [];
  let hasVaultFile = false;
  let hasKeyFile = false;
  let hasAesGcmRecords = false;

  if (dataDirExists) {
    let vaultStat: fs.Stats | null = null;
    try {
      vaultStat = fs.lstatSync(vaultFilePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        vaultFailures.push(
          `Unable to stat "${displayVaultPath}": ${redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir)}.`,
        );
      }
    }

    if (vaultStat !== null) {
      hasVaultFile = true;
      if (vaultStat.isSymbolicLink() || !vaultStat.isFile()) {
        vaultFailures.push(`"${displayVaultPath}" must be a regular file.`);
      } else {
        if (platform !== 'win32') {
          const mode = vaultStat.mode & 0o777;
          if ((mode & 0o077) !== 0) {
            vaultWarnings.push(
              `"${displayVaultPath}" has permissive mode ${formatPosixMode(mode)} (expected 0600).`,
            );
          }
        }

        try {
          const rawVault = fs.readFileSync(vaultFilePath, 'utf8');
          const parsedVault: unknown = JSON.parse(rawVault);
          if (
            !isPlainObject(parsedVault) ||
            parsedVault.version !== 1 ||
            !isPlainObject(parsedVault.records)
          ) {
            vaultFailures.push(
              `"${displayVaultPath}" has invalid vault envelope structure (expected { version: 1, records: {} }).`,
            );
          } else {
            const entries = Object.entries(parsedVault.records);
            let malformedCount = 0;
            for (const [, record] of entries) {
              if (!isPlainObject(record)) {
                malformedCount += 1;
                continue;
              }
              if (record.scheme === 'safe-storage') {
                if (typeof record.payload !== 'string') malformedCount += 1;
              } else if (record.scheme === 'aes-256-gcm') {
                hasAesGcmRecords = true;
                if (
                  typeof record.iv !== 'string' ||
                  typeof record.tag !== 'string' ||
                  typeof record.payload !== 'string'
                ) {
                  malformedCount += 1;
                }
              } else {
                malformedCount += 1;
              }
            }

            if (malformedCount > 0) {
              vaultFailures.push(
                `"${displayVaultPath}" contains ${malformedCount} malformed secret record(s).`,
              );
            } else {
              vaultNotes.push(`secrets.enc.json valid (${entries.length} encrypted record(s))`);
            }
          }
        } catch (err) {
          const reason =
            err instanceof SyntaxError
              ? 'invalid JSON syntax'
              : redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
          vaultFailures.push(`"${displayVaultPath}" failed validation: ${reason}.`);
        }
      }
    }

    let keyStat: fs.Stats | null = null;
    try {
      keyStat = fs.lstatSync(keyFilePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        vaultFailures.push(
          `Unable to stat "${displayKeyPath}": ${redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir)}.`,
        );
      }
    }

    if (keyStat !== null) {
      hasKeyFile = true;
      if (keyStat.isSymbolicLink() || !keyStat.isFile()) {
        vaultFailures.push(`"${displayKeyPath}" must be a regular file.`);
      } else {
        if (keyStat.size !== 32) {
          vaultFailures.push(
            `Corrupted "${displayKeyPath}": expected 32 bytes, found ${keyStat.size} bytes (read-only; file left unmodified).`,
          );
        } else {
          try {
            const rawKey = fs.readFileSync(keyFilePath);
            if (rawKey.length !== 32) {
              vaultFailures.push(
                `Corrupted "${displayKeyPath}": expected 32 bytes, found ${rawKey.length} bytes (read-only; file left unmodified).`,
              );
            } else {
              vaultNotes.push('.vault.key valid (32 bytes)');
            }
          } catch (err) {
            vaultFailures.push(
              `Unable to read "${displayKeyPath}": ${redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir)}.`,
            );
          }
        }

        if (platform !== 'win32') {
          const mode = keyStat.mode & 0o777;
          if ((mode & 0o077) !== 0) {
            vaultFailures.push(
              `"${displayKeyPath}" has insecure permissions ${formatPosixMode(mode)} (expected 0600).`,
            );
          } else if (mode !== 0o600) {
            vaultWarnings.push(
              `"${displayKeyPath}" has non-standard owner mode ${formatPosixMode(mode)} (expected 0600).`,
            );
          }
        }
      }
    } else if (hasAesGcmRecords) {
      vaultFailures.push(
        `secrets.enc.json contains aes-256-gcm records but "${displayKeyPath}" is missing.`,
      );
    }
  }

  if (vaultFailures.length > 0) {
    checks.push({
      id: 'vault-integrity',
      category: 'security',
      status: 'fail',
      summary: `Secret vault integrity check failed (${vaultFailures.length} issue(s)).`,
      detail: [...vaultFailures, ...vaultWarnings].join(' '),
    });
  } else if (vaultWarnings.length > 0) {
    checks.push({
      id: 'vault-integrity',
      category: 'security',
      status: 'warn',
      summary: `Secret vault passed structure checks with ${vaultWarnings.length} warning(s).`,
      detail: [...vaultNotes, ...vaultWarnings].join('; '),
    });
  } else if (!hasVaultFile && !hasKeyFile) {
    checks.push({
      id: 'vault-integrity',
      category: 'security',
      status: 'pass',
      summary: `No local vault files present under "${displayDataDir}" (uninitialized or OS keychain-only).`,
    });
  } else {
    checks.push({
      id: 'vault-integrity',
      category: 'security',
      status: 'pass',
      summary: `Secret vault integrity verified (${vaultNotes.join(', ')}).`,
    });
  }

  // 5. host-tools: isolated probe for optional mihomo, limactl, docker, openssl (never fails if missing)
  const toolProbes = await probeOptionalHostTools({
    dataDir,
    platform,
    effectiveHomeDir,
  });
  const foundTools = toolProbes.filter((t) => t.found);
  const missingTools = toolProbes.filter((t) => !t.found);
  const toolDetail = toolProbes
    .map((tool) => {
      if (!tool.found) {
        return `${tool.name}=missing (optional)`;
      }
      const verSuffix = tool.versionLine ? ` [${tool.versionLine}]` : '';
      return `${tool.name}=${tool.binaryPath}${verSuffix}`;
    })
    .join('; ');

  checks.push({
    id: 'host-tools',
    category: 'host-tools',
    status: missingTools.length === 0 ? 'pass' : 'warn',
    summary:
      missingTools.length === 0
        ? `All ${toolProbes.length} optional host tools available (${foundTools.map((t) => t.name).join(', ')}).`
        : `Host tools: ${foundTools.length}/${toolProbes.length} available (found: ${foundTools.length > 0 ? foundTools.map((t) => t.name).join(', ') : 'none'}; missing optional: ${missingTools.map((t) => t.name).join(', ')}).`,
    detail: toolDetail,
  });

  // 6. fleet-isolation: canonical runFleetIsolationAudit when profiles exist in state.json
  if (stateFileInvalid) {
    checks.push({
      id: 'fleet-isolation',
      category: 'security',
      status: 'warn',
      summary: 'Skipped fleet isolation audit because state.json could not be validated.',
    });
  } else if (!validatedProfiles || validatedProfiles.length === 0) {
    checks.push({
      id: 'fleet-isolation',
      category: 'security',
      status: 'pass',
      summary: 'No profiles configured yet (0 profiles; audit score 100%, 0 critical findings).',
    });
  } else {
    const auditReport = runFleetAudit(validatedProfiles, { homeDir: options.homeDir });
    const criticalFindings = auditReport.findings.filter((f) => f.severity === 'critical');
    const warningFindings = auditReport.findings.filter((f) => f.severity === 'warning');

    if (criticalFindings.length > 0) {
      checks.push({
        id: 'fleet-isolation',
        category: 'security',
        status: 'fail',
        summary: `Fleet isolation audit: ${auditReport.scorePercent}% (${auditReport.passedChecks}/${auditReport.totalChecks} checks across ${auditReport.totalProfiles} profiles; ${criticalFindings.length} critical, ${warningFindings.length} warning).`,
        detail: criticalFindings.map((f) => `[${f.category}] ${f.summary}`).join(' | '),
      });
    } else if (warningFindings.length > 0) {
      checks.push({
        id: 'fleet-isolation',
        category: 'security',
        status: 'warn',
        summary: `Fleet isolation audit: ${auditReport.scorePercent}% (${auditReport.passedChecks}/${auditReport.totalChecks} checks across ${auditReport.totalProfiles} profiles; 0 critical, ${warningFindings.length} warning).`,
        detail: warningFindings.map((f) => `[${f.category}] ${f.summary}`).join(' | '),
      });
    } else {
      checks.push({
        id: 'fleet-isolation',
        category: 'security',
        status: 'pass',
        summary: `Fleet isolation audit: ${auditReport.scorePercent}% (${auditReport.passedChecks}/${auditReport.totalChecks} checks across ${auditReport.totalProfiles} profiles; 0 critical, 0 warning).`,
      });
    }
  }

  // Final defense-in-depth $HOME redaction across every check field
  const redactedChecks: DoctorCheck[] = checks.map((check) => ({
    ...check,
    summary: redactHostHome(check.summary, effectiveHomeDir),
    ...(check.detail !== undefined
      ? { detail: redactHostHome(check.detail, effectiveHomeDir) }
      : {}),
  }));

  const passCount = redactedChecks.filter((c) => c.status === 'pass').length;
  const warnCount = redactedChecks.filter((c) => c.status === 'warn').length;
  const failCount = redactedChecks.filter((c) => c.status === 'fail').length;

  return {
    checkedAt,
    ok: failCount === 0,
    dataDir: displayDataDir,
    platform,
    arch,
    nodeVersion,
    summary: {
      pass: passCount,
      warn: warnCount,
      fail: failCount,
      total: redactedChecks.length,
    },
    checks: redactedChecks,
  };
}

async function handleDoctorCommand(
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const report = await runDoctor({
    ...options,
    dataDir: args.dataDir ?? options.dataDir,
  });
  const exitCode = report.summary.fail > 0 ? 1 : 0;

  if (args.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `ClaudeDeck Doctor (${report.platform}/${report.arch}, Node v${report.nodeVersion})`,
    `Data Dir: ${report.dataDir}`,
    `Summary:  ${report.summary.pass} passed, ${report.summary.warn} warning, ${report.summary.fail} failed (${report.summary.total} checks)`,
    '',
  ];

  for (const check of report.checks) {
    lines.push(`[${check.status.toUpperCase()}] (${check.id}) ${check.summary}`);
    if (check.detail) {
      lines.push(`  Detail: ${check.detail}`);
    }
  }

  return {
    exitCode,
    stdout: redactHostHome(`${lines.join('\n')}\n`, effectiveHomeDir),
    stderr: '',
  };
}

// ---------------------------------------------------------------------------
// Formatting Helpers
// ---------------------------------------------------------------------------

function formatAsciiTable(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  const widths = headers.map((header, colIdx) => {
    let maxLen = header.length;
    for (const row of rows) {
      const cell = row[colIdx] ?? '';
      if (cell.length > maxLen) maxLen = cell.length;
    }
    return maxLen;
  });

  const formatRow = (cells: readonly string[]): string =>
    cells
      .map((cell, idx) => cell.padEnd(widths[idx] ?? cell.length))
      .join('  ')
      .trimEnd();

  const separator = widths.map((w) => '-'.repeat(w)).join('  ');

  return [formatRow(headers), separator, ...rows.map(formatRow)].join('\n');
}

function renderLimaPreviewYaml(params: {
  proxyGatewayIp: string;
  mounts: readonly InspectedMountEntry[];
  platform: NodeJS.Platform;
  arch: string;
}): string {
  const useVz = params.platform === 'darwin' && params.arch === 'arm64';
  const validMounts = params.mounts.filter((m) => m.valid);
  const lines: string[] = [
    `vmType: ${useVz ? 'vz' : 'qemu'}`,
    'os: Linux',
    `arch: ${params.arch === 'arm64' ? 'aarch64' : 'x86_64'}`,
    'cpus: 4',
    'memory: 6GiB',
    'disk: 32GiB',
    `mountType: ${useVz ? 'virtiofs' : '9p'}`,
  ];

  if (validMounts.length === 0) {
    lines.push('mounts: []');
  } else {
    lines.push('mounts:');
    for (const m of validMounts) {
      lines.push(`  - location: ${JSON.stringify(m.hostPath)}`);
      lines.push(`    mountPoint: ${JSON.stringify(m.guestPath)}`);
      lines.push(`    writable: ${m.readOnly ? 'false' : 'true'}`);
    }
  }

  lines.push(
    'ssh:',
    '  loadDotSSHPubKeys: false',
    '  forwardAgent: false',
    'containerd:',
    '  system: false',
    '  user: false',
    'hostResolver:',
    '  enabled: false',
    'dns:',
    `  - ${params.proxyGatewayIp}`,
    'env: {}',
    '',
  );

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Command Implementations
// ---------------------------------------------------------------------------

function handleListCommand(
  state: CliDeckState,
  json: boolean,
  hostHomeDir: string,
): CliCommandResult {
  const items: ProfileListItem[] = state.profiles.map((profile) => {
    const proxySummary = describeBoundProxy(profile, state);
    return {
      id: profile.id,
      idPrefix: profile.id.slice(0, 8),
      name: profile.name,
      group: profile.group,
      runtimeMode: profile.runtimeMode,
      hostname: profile.fingerprint.hostname,
      boundProxy: proxySummary.label,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
      exitIp: profile.geo.resolvedExitIp,
      countryCode: profile.geo.resolvedCountryCode,
      timezone: profile.geo.resolvedTimezone,
      locale: profile.geo.resolvedLocale,
      accountEmail: profile.claudeAccount.email,
      fiveHourUsagePercent: profile.claudeAccount.fiveHourUsagePercent,
      sevenDayUsagePercent: profile.claudeAccount.sevenDayUsagePercent,
      autoDispatch: profile.claudeAccount.autoDispatch,
      priority: profile.claudeAccount.priority,
      status: profile.status,
    };
  });

  if (json) {
    return {
      exitCode: 0,
      stdout: `${JSON.stringify(
        {
          dataDir: redactHostHome(state.dataDir, hostHomeDir),
          stateExists: state.exists,
          count: items.length,
          profiles: items,
        },
        null,
        2,
      )}\n`,
      stderr: '',
    };
  }

  if (items.length === 0) {
    const suffix = state.exists ? '' : ' (state.json not found)';
    return {
      exitCode: 0,
      stdout: `No profiles found in ${redactHostHome(state.stateFilePath, hostHomeDir)}${suffix}.\n`,
      stderr: '',
    };
  }

  const headers = [
    'ID',
    'NAME',
    'GROUP',
    'MODE',
    'HOSTNAME',
    'PROXY',
    'EXIT IP',
    'TZ',
    'LOCALE',
    'ACCOUNT (5h%)',
    'STATUS',
  ];

  const rows = items.map((item) => {
    const exitIpDisplay = item.exitIp
      ? item.countryCode
        ? `${item.exitIp} (${item.countryCode})`
        : item.exitIp
      : '-';
    const accountDisplay = `${item.accountEmail ?? '-'} (${item.fiveHourUsagePercent}%)`;
    return [
      item.idPrefix,
      item.name,
      item.group,
      item.runtimeMode,
      item.hostname,
      item.boundProxy,
      exitIpDisplay,
      item.timezone ?? 'UNVERIFIED',
      item.locale,
      accountDisplay,
      item.status,
    ];
  });

  return {
    exitCode: 0,
    stdout: `${formatAsciiTable(headers, rows)}\n`,
    stderr: '',
  };
}

function handleAuditCommand(
  state: CliDeckState,
  json: boolean,
  homeDir?: string,
): CliCommandResult {
  const report = runFleetAudit(state.profiles, { homeDir });
  const criticalCount = report.findings.filter((f) => f.severity === 'critical').length;
  const warningCount = report.findings.filter((f) => f.severity === 'warning').length;
  const infoCount = report.findings.filter((f) => f.severity === 'info').length;
  const exitCode = criticalCount > 0 ? 1 : 0;

  if (json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Fleet Isolation Audit: ${report.scorePercent}% (${report.passedChecks}/${report.totalChecks} checks passed across ${report.totalProfiles} profiles)`,
    `Findings: ${criticalCount} critical, ${warningCount} warning, ${infoCount} info`,
  ];

  if (report.findings.length === 0) {
    lines.push('All anti-correlation and Hard Invariant checks passed.');
  } else {
    lines.push('');
    for (const finding of report.findings) {
      lines.push(`[${finding.severity.toUpperCase()}] (${finding.category}) ${finding.summary}`);
      lines.push(`  Remediation: ${finding.remediation}`);
    }
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

async function handleVerifyCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const selector = args.positionals[0];
  if (!selector) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: 'Usage: claudedeck verify <profileIdOrName> [--endpoint <url>] [--json]\n',
    };
  }

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const boundProxy = describeBoundProxy(profile, state);
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  if (!boundProxy.bound || boundProxy.missingTarget) {
    const errorMsg = !boundProxy.bound
      ? `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) has no bound proxy node or chain. Bind a proxy before verifying egress.`
      : `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}". Re-bind a valid proxy before verifying egress.`;
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(
          {
            ok: false,
            profileId: profile.id,
            profileName: profile.name,
            boundProxy: boundProxy.label,
            dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
            egress: null,
            error: errorMsg,
          },
          null,
          2,
        )}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${errorMsg}\n`,
    };
  }

  const verifyFn = options.verifyExitFn ?? verifyExitThroughProxy;
  const egress: EgressCheckResult = await verifyFn({
    proxyHost,
    mixedPort: profile.proxy.dedicatedMixedPort,
    proxyProtocol: args.proxyProtocol ?? 'http',
    expectedCountryCode: profile.proxy.expectedCountryCode,
    localeMode: profile.geo.localeMode,
    timeoutMs: args.timeoutMs,
    endpointUrls: args.endpoint ? [args.endpoint] : undefined,
  });

  const exitCode = egress.ok ? 0 : 1;

  if (args.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(
        {
          ok: egress.ok,
          profileId: profile.id,
          profileName: profile.name,
          boundProxy: boundProxy.label,
          dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
          egress,
        },
        null,
        2,
      )}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Profile:        ${profile.name} (${profile.id.slice(0, 8)})`,
    `Bound Proxy:    ${boundProxy.label}`,
    `Listener:       ${proxyHost}:${profile.proxy.dedicatedMixedPort}`,
    `Status:         ${egress.ok ? 'VERIFIED' : 'FAILED (fail-closed)'}`,
  ];

  if (egress.ok) {
    const countryLabel = egress.countryCode
      ? egress.countryName
        ? `${egress.countryCode} (${egress.countryName})`
        : egress.countryCode
      : 'unknown';
    lines.push(
      `Exit IP:        ${egress.exitIp ?? '-'}`,
      `Country:        ${countryLabel}`,
      `City / ASN:     ${egress.city ?? '-'} / ${egress.asn ?? '-'}`,
      `IANA TZ:        ${egress.timezone ?? '-'}`,
      `Aligned Locale: ${egress.alignedLocale ?? '-'} (Browser: ${egress.alignedBrowserLang ?? '-'})`,
      `Latency:        ${egress.latencyMs !== null ? `${egress.latencyMs}ms` : '-'}`,
    );
  } else {
    lines.push(`Error:          ${egress.error ?? 'Unknown egress verification failure.'}`);
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

async function handleInspectCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const selector = args.positionals[0];
  if (!selector) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: 'Usage: claudedeck inspect <profileIdOrName> [--write-bundle] [--json]\n',
    };
  }

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const hostHomeDir = options.homeDir ?? os.homedir();
  const hostUsername = getSafeHostUsername();
  const platform = options.platform ?? process.platform;
  const boundProxy = describeBoundProxy(profile, state);
  const netAlloc = deriveProfileNetworkAllocation(profile.proxy.dedicatedMixedPort);
  const bundleDir = path.join(state.dataDir, 'runtimes', profile.id);
  const displayBundleDir = redactHostHome(bundleDir, hostHomeDir);
  const warnings: string[] = [];

  // Validate authorized mounts and map every alias strictly to /workspace/projects/<alias>
  const inspectedMounts: InspectedMountEntry[] = [];
  const validatedMounts: AuthorizedMount[] = [];
  const allMountsForRedaction: Array<Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>> = [];
  let allMountsValid = true;

  for (const mount of profile.authorizedMounts) {
    const guestPath = safeGuestMountDisplayPath(mount.guestAlias);
    allMountsForRedaction.push({ hostPath: mount.hostPath, guestAlias: mount.guestAlias });

    try {
      const checked = validateAuthorizedMount(
        {
          hostPath: mount.hostPath,
          guestAlias: mount.guestAlias,
          readOnly: mount.readOnly,
        },
        validatedMounts,
        {
          id: mount.id,
          homeDir: hostHomeDir,
        },
      );
      validatedMounts.push(checked);
      allMountsForRedaction.push({ hostPath: checked.hostPath, guestAlias: checked.guestAlias });
      inspectedMounts.push({
        id: checked.id,
        guestAlias: checked.guestAlias,
        guestPath,
        // Redact raw host path to guest mount path across all CLI outputs
        hostPath: guestPath,
        readOnly: checked.readOnly,
        valid: true,
        validationError: null,
      });
    } catch (err) {
      allMountsValid = false;
      const detail = redactHostPaths(
        err instanceof Error ? err.message : String(err),
        hostHomeDir,
        [mount],
      );
      warnings.push(`Mount "${mount.guestAlias}" failed validation: ${detail}`);
      inspectedMounts.push({
        id: mount.id,
        guestAlias: mount.guestAlias,
        guestPath,
        // Redact raw host path to guest mount path across all CLI outputs
        hostPath: guestPath,
        readOnly: mount.readOnly,
        valid: false,
        validationError: detail,
      });
    }
  }

  // Resolve aligned geo locale if profile has verified IANA timezone
  let alignedGeo: AlignedGeoLocale | null = null;
  if (profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)) {
    try {
      alignedGeo = resolveAlignedGeoLocale(
        {
          timezone: profile.geo.resolvedTimezone,
          countryCode: profile.geo.resolvedCountryCode,
        },
        profile.geo.localeMode,
      );
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Geo alignment failed: ${err instanceof Error ? err.message : String(err)}`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  } else {
    warnings.push(
      'Profile timezone is not yet verified from proxy exit node; guest-env.json requires verified IANA TZ before launch.',
    );
  }

  let guestEnv: Record<string, string> | null = null;
  if (alignedGeo) {
    try {
      const candidateEnv = buildIsolatedGuestEnv({
        tz: alignedGeo.tz,
        posixLocale: alignedGeo.posixLocale,
        workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
        workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
        proxyHost: netAlloc.proxyGatewayIp,
        proxyPort: profile.proxy.dedicatedMixedPort,
        proxyScheme: 'socks5h',
      });
      assertZeroHostEnvLeak(candidateEnv, { hostHomeDir, hostUsername });
      guestEnv = candidateEnv;
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Guest env isolation check failed: ${err instanceof Error ? err.message : String(err)}`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  }

  const expectedCountry = profile.proxy.expectedCountryCode?.trim().toUpperCase() || null;
  const observedCountry = profile.geo.resolvedCountryCode?.trim().toUpperCase() || null;
  const countryMatches = !expectedCountry || observedCountry === expectedCountry;

  const lastVerifiedMs = profile.geo.lastVerifiedAt
    ? Date.parse(profile.geo.lastVerifiedAt)
    : Number.NaN;
  const nowMs = Date.now();
  const geoVerificationFresh =
    Number.isFinite(lastVerifiedMs) &&
    lastVerifiedMs <= nowMs + 60_000 &&
    nowMs - lastVerifiedMs <= MAX_GEO_VERIFICATION_AGE_MS;

  if (profile.proxy.targetId === null) {
    warnings.push(
      'Profile has no bound proxy (fail-closed); skipping bundle file materialization and showing preview.',
    );
  } else if (boundProxy.missingTarget) {
    warnings.push(
      `Profile references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}" (fail-closed); skipping bundle file materialization.`,
    );
  }
  if (!countryMatches) {
    warnings.push(
      `Profile resolved country "${observedCountry ?? 'unverified'}" does not match expectedCountryCode "${expectedCountry ?? ''}"; skipping bundle file materialization.`,
    );
  }
  if (args.writeBundle && !geoVerificationFresh) {
    warnings.push(
      'Profile geo.lastVerifiedAt is missing or stale (> 30 minutes old); re-verify proxy egress before materializing bundle files with --write-bundle.',
    );
  }
  if (profile.status === 'running') {
    warnings.push(
      'Profile runtime is currently running; skipping bundle file write to avoid mutating live runtime artifacts.',
    );
  }

  let bundleMaterialized = false;
  let nftablesConf: string | null = null;
  let limaBaseYaml: string | null = null;
  let chromiumFlagsObj: ProfileInspectionReport['artifacts']['chromium-flags.json'] | null = null;
  let diskGuestEnv: Record<string, string> | null = guestEnv;

  // Strictly read-only by default: write bundle files to disk ONLY when --write-bundle is explicitly passed
  // AND every fail-closed preflight invariant holds (bound non-missing proxy, country match, fresh <=30m geo, valid mounts, stopped profile).
  if (
    args.writeBundle &&
    alignedGeo &&
    guestEnv &&
    allMountsValid &&
    profile.proxy.targetId !== null &&
    !boundProxy.missingTarget &&
    countryMatches &&
    geoVerificationFresh &&
    profile.status !== 'running'
  ) {
    try {
      const materialized = await materializeProfileBundle(
        state.dataDir,
        profile,
        alignedGeo,
        guestEnv,
        {
          hostHomeDir,
          buildChromiumArgs: buildChromiumFingerprintArgs,
        },
      );
      bundleMaterialized = true;
      nftablesConf = fs.readFileSync(materialized.nftablesPath, 'utf8');
      limaBaseYaml = fs.readFileSync(materialized.limaYamlPath, 'utf8');
      const rawMaterializedEnv: unknown = JSON.parse(
        fs.readFileSync(materialized.guestEnvPath, 'utf8'),
      );
      const parsedMaterializedEnv = parseStringRecordEnv(rawMaterializedEnv);
      assertZeroHostEnvLeak(parsedMaterializedEnv, { hostHomeDir, hostUsername });
      diskGuestEnv = parsedMaterializedEnv;
      chromiumFlagsObj = JSON.parse(
        fs.readFileSync(materialized.chromiumFlagsPath, 'utf8'),
      ) as ProfileInspectionReport['artifacts']['chromium-flags.json'];
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Could not write or verify materialized bundle on disk (${err instanceof Error ? err.message : String(err)}); showing computed isolation preview.`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  }

  // Inspect existing on-disk bundle (safely wrapped in try/catch) or compute deterministic preview
  if (!bundleMaterialized) {
    const existingNftPath = path.join(bundleDir, 'nftables.conf');
    const existingLimaPath = path.join(bundleDir, 'lima-base.yaml');
    const existingGuestEnvPath = path.join(bundleDir, 'guest-env.json');
    const existingChromiumPath = path.join(bundleDir, 'chromium-flags.json');

    if (fs.existsSync(existingNftPath)) {
      try {
        nftablesConf = fs.readFileSync(existingNftPath, 'utf8');
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk nftables.conf: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingLimaPath)) {
      try {
        limaBaseYaml = fs.readFileSync(existingLimaPath, 'utf8');
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk lima-base.yaml: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingGuestEnvPath)) {
      try {
        const rawDiskEnv: unknown = JSON.parse(fs.readFileSync(existingGuestEnvPath, 'utf8'));
        const parsedDiskEnv = parseStringRecordEnv(rawDiskEnv);
        assertZeroHostEnvLeak(parsedDiskEnv, { hostHomeDir, hostUsername });
        diskGuestEnv = parsedDiskEnv;
      } catch (err) {
        diskGuestEnv = null;
        warnings.push(
          redactHostPaths(
            `On-disk guest-env.json failed isolation check: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingChromiumPath)) {
      try {
        chromiumFlagsObj = JSON.parse(
          fs.readFileSync(existingChromiumPath, 'utf8'),
        ) as ProfileInspectionReport['artifacts']['chromium-flags.json'];
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk chromium-flags.json: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
  }

  if (nftablesConf === null) {
    nftablesConf = renderFailClosedNftables({
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      proxyPort: profile.proxy.dedicatedMixedPort,
      dnsPort: profile.proxy.dedicatedDnsPort,
    });
  }

  if (limaBaseYaml === null) {
    limaBaseYaml = renderLimaPreviewYaml({
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      mounts: inspectedMounts,
      platform,
      arch: process.arch,
    });
  }

  const redactedLimaBaseYaml = redactHostPaths(
    limaBaseYaml,
    hostHomeDir,
    allMountsForRedaction,
  );

  if (chromiumFlagsObj === null) {
    const previewBrowserLang = alignedGeo?.browserLang ?? profile.geo.resolvedBrowserLang;
    const previewAcceptLanguage =
      alignedGeo?.acceptLanguage ??
      (previewBrowserLang === 'en-US'
        ? 'en-US,en;q=0.9'
        : `${previewBrowserLang},en-US;q=0.9,en;q=0.8`);
    const previewTz = alignedGeo?.tz ?? 'UTC';
    const baseArgs = buildChromiumFingerprintArgs(profile.fingerprint, {
      tz: previewTz,
      browserLang: previewBrowserLang,
    });
    const proxyFlag = `--proxy-server=socks5://${netAlloc.proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
    const resolverFlag = '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1';
    chromiumFlagsObj = {
      executable: '/usr/bin/chromium',
      user: profile.fingerprint.guestUsers.browserUser,
      home: profile.fingerprint.guestUsers.browserHome,
      browserLang: previewBrowserLang,
      acceptLanguage: previewAcceptLanguage,
      args: Array.from(new Set([proxyFlag, resolverFlag, ...baseArgs])),
    };
  }

  const report: ProfileInspectionReport = {
    profile: {
      id: profile.id,
      idPrefix: profile.id.slice(0, 8),
      name: profile.name,
      group: profile.group,
      runtimeMode: profile.runtimeMode,
      status: profile.status,
      hostname: profile.fingerprint.hostname,
      macAddress: profile.fingerprint.macAddress,
      gatewayMacAddress: profile.fingerprint.gatewayMacAddress,
      machineId: profile.fingerprint.machineId,
      hardwareUuid: profile.fingerprint.hardwareUuid,
      workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
      workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
      browserUser: profile.fingerprint.guestUsers.browserUser,
      browserHome: profile.fingerprint.guestUsers.browserHome,
      display: profile.fingerprint.display,
      geo: profile.geo,
      proxy: {
        summary: boundProxy,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
        expectedCountryCode: profile.proxy.expectedCountryCode,
      },
      // Sanitized: NEVER expose credentialSecretId
      remoteVps: {
        configured: profile.remoteVps !== null,
        endpointUrl: profile.remoteVps?.endpointUrl ?? null,
        pinnedCertSha256: profile.remoteVps?.pinnedCertSha256 ?? null,
      },
      claudeAccount: profile.claudeAccount,
    },
    network: {
      slot: netAlloc.slot,
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      guestIp: netAlloc.guestIp,
      gatewayCidr: netAlloc.gatewayCidr,
      guestCidr: netAlloc.guestCidr,
      workspaceVncPort: netAlloc.workspaceVncPort,
      browserVncPort: netAlloc.browserVncPort,
    },
    authorizedMounts: inspectedMounts,
    bundleDir: displayBundleDir,
    bundleMaterialized,
    artifacts: {
      'guest-env.json': diskGuestEnv,
      'nftables.conf': nftablesConf,
      'lima-base.yaml': redactedLimaBaseYaml,
      'chromium-flags.json': chromiumFlagsObj,
    },
    warnings,
  };

  if (args.json) {
    return {
      exitCode: 0,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Profile Inspection: ${profile.name} (${profile.id})`,
    `Mode:         ${profile.runtimeMode} | Status: ${profile.status} | Group: ${profile.group}`,
    `Identity:     hostname=${profile.fingerprint.hostname} mac=${profile.fingerprint.macAddress} user=${profile.fingerprint.guestUsers.workspaceUser}`,
    `Proxy:        ${boundProxy.label} (mixed=127.0.0.1:${profile.proxy.dedicatedMixedPort}, dns=127.0.0.1:${profile.proxy.dedicatedDnsPort})`,
    `Subnet /30:   slot=${netAlloc.slot} gateway=${netAlloc.gatewayCidr} guest=${netAlloc.guestCidr}`,
    `Geo / Locale: ip=${profile.geo.resolvedExitIp ?? 'unverified'} tz=${profile.geo.resolvedTimezone ?? 'UNVERIFIED'} locale=${profile.geo.resolvedLocale}`,
    `Bundle Dir:   ${displayBundleDir} (${bundleMaterialized ? 'materialized' : 'preview'})`,
    '',
    'Authorized Project Mounts:',
  ];

  if (inspectedMounts.length === 0) {
    lines.push('  (none — strict zero-host-mount isolation)');
  } else {
    for (const m of inspectedMounts) {
      const modeLabel = m.readOnly ? 'ro' : 'rw';
      const statusLabel = m.valid ? 'OK' : `INVALID: ${m.validationError}`;
      lines.push(`  - ${m.guestPath} <- ${m.hostPath} [${modeLabel}] (${statusLabel})`);
    }
  }

  if (warnings.length > 0) {
    lines.push('', 'Warnings:');
    for (const w of warnings) {
      lines.push(`  ! ${w}`);
    }
  }

  lines.push(
    '',
    '--- guest-env.json ---',
    diskGuestEnv ? JSON.stringify(diskGuestEnv, null, 2) : '(unavailable until proxy IANA TZ is verified)',
    '',
    '--- nftables.conf ---',
    nftablesConf.trimEnd(),
    '',
    '--- lima-base.yaml ---',
    redactedLimaBaseYaml.trimEnd(),
    '',
    '--- chromium-flags.json ---',
    JSON.stringify(chromiumFlagsObj, null, 2),
  );

  return {
    exitCode: 0,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

function handleDispatchCommand(state: CliDeckState, args: ParsedCliArgs): CliCommandResult {
  const decision = selectNextClaudeAccount(state.profiles, {
    strategy: args.strategy ?? 'balanced',
    requireVerifiedEgress: !args.allowUnverifiedEgress,
    ...(args.maxFiveHourPercent !== undefined
      ? { maxFiveHourPercent: args.maxFiveHourPercent }
      : {}),
    ...(args.maxSevenDayPercent !== undefined
      ? { maxSevenDayPercent: args.maxSevenDayPercent }
      : {}),
  });

  const exitCode = decision.selectedProfileId !== null ? 0 : 1;

  if (args.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(decision, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Dispatch Strategy: ${decision.strategy}`,
    `Selected Profile:  ${decision.selectedProfileName ? `${decision.selectedProfileName} (${decision.selectedProfileId?.slice(0, 8)})` : 'NONE'}`,
    `Reason:            ${decision.reason}`,
  ];

  if (decision.rankedCandidates.length > 0) {
    lines.push('', 'Ranked Eligible Candidates:');
    const headers = ['RANK', 'ID', 'NAME', 'SCORE', 'PRIORITY', '5h%', '7d%', 'EXIT IP', 'TZ'];
    const rows = decision.rankedCandidates.map((c, idx) => [
      String(idx + 1),
      c.profileId.slice(0, 8),
      c.profileName,
      String(c.score),
      String(c.priority),
      `${c.fiveHourUsagePercent}%`,
      `${c.sevenDayUsagePercent}%`,
      c.exitIp ?? '-',
      c.timezone ?? '-',
    ]);
    lines.push(formatAsciiTable(headers, rows));
  }

  if (decision.skippedProfiles.length > 0) {
    lines.push('', 'Skipped Profiles:');
    for (const s of decision.skippedProfiles) {
      lines.push(`  - ${s.profileName} (${s.profileId.slice(0, 8)}): ${s.reason}`);
    }
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

/**
 * Pure, testable CLI command runner that parses arguments, reads state.json without
 * exposing secrets, executes the requested subcommand, and returns `{ exitCode, stdout, stderr }`.
 */
export async function runCliCommand(
  argv: readonly string[],
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const version = options.version ?? CLI_VERSION;
  const parsed = parseCliArgs(argv);

  if (parsed.errors.length > 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `${parsed.errors.join('\n')}\nRun "claudedeck --help" for usage.\n`,
    };
  }

  if (parsed.version || parsed.command === 'version') {
    if (parsed.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify({ name: 'claudedeck', version })}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 0,
      stdout: `claudedeck v${version}\n`,
      stderr: '',
    };
  }

  if (parsed.help || !parsed.command || parsed.command === 'help') {
    return {
      exitCode: 0,
      stdout: formatCliHelp(version),
      stderr: '',
    };
  }

  const supportedCommands = new Set(['list', 'audit', 'doctor', 'verify', 'inspect', 'dispatch']);
  if (!supportedCommands.has(parsed.command)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unknown command "${parsed.command}". Run "claudedeck --help" for available commands.\n`,
    };
  }

  if (parsed.command === 'doctor') {
    return handleDoctorCommand(parsed, options);
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  let state: CliDeckState;
  try {
    state = readDeckState({
      dataDir: parsed.dataDir ?? options.dataDir,
      env: options.env,
      platform: options.platform,
      homeDir: options.homeDir,
    });
  } catch (err) {
    const errMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${errMsg}\n`,
    };
  }

  switch (parsed.command) {
    case 'list':
      return handleListCommand(state, parsed.json, effectiveHomeDir);
    case 'audit':
      return handleAuditCommand(state, parsed.json, options.homeDir);
    case 'verify':
      return handleVerifyCommand(state, parsed, options);
    case 'inspect':
      return handleInspectCommand(state, parsed, options);
    case 'dispatch':
      return handleDispatchCommand(state, parsed);
    default:
      return {
        exitCode: 2,
        stdout: '',
        stderr: `Unknown command "${parsed.command}".\n`,
      };
  }
}
