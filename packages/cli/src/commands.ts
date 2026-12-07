import { execFile, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { buildChromiumFingerprintArgs } from '@claudedeck/fingerprint';
import {
  MihomoSidecarManager,
  createProfileProxyFetch,
  loadTranslatorCoreModule,
  verifyExitThroughProxy,
  type FetchLike,
  type TranslatorCoreConfig,
  type TranslatorCoreSource,
} from '@claudedeck/proxy-core';
import {
  ProfileRuntimeManager,
  buildClaudeCodeLaunchCommand,
  deriveProfileNetworkAllocation,
  detectLimactlBinary,
  materializeProfileBundle,
  renderFailClosedNftables,
  selectNextClaudeAccount,
  type GuestFileEntry,
  type GuestFileExchangeRoot,
  type GuestPackageInfoResult,
  type LimaExecCommandFn,
  type ListGuestFilesResult,
  type ManageProfileSnapshotsResult,
  type ProfileSnapshotAction,
  type ProfileSnapshotMetadata,
  type UpgradeGuestPackagesResult,
} from '@claudedeck/runtime-driver';
import {
  AccountDispatchStrategySchema,
  DeckStateSchema,
  MAX_BACKUP_PAYLOAD_BYTES,
  ProxyNodeSchema,
  SCRYPT_N_V3,
  TranslationDirectionSchema,
  TranslationSettingsSchema,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  buildIsolatedHostToolEnv,
  decryptProfileBackupEnvelope,
  encryptProfileBackupEnvelope,
  inspectProfileBackupEnvelope,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  resolveEffectiveDisplayScale,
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
  type ProxyChain,
  type ProxyNode,
  type SupportedBackupVersion,
  type TranslationDirection,
  type TranslationSettings,
} from '@claudedeck/shared';
import {
  describeBoundProxy,
  readDeckState,
  resolveDataDir,
  resolveProfileByIdOrName,
  type BoundProxySummary,
  type CliDeckState,
  type SanitizedProxyNode,
} from './state-reader.js';

const execFileAsync = promisify(execFile);

const FALLBACK_CLI_VERSION = '0.2.0';

function resolveCliPackageVersion(): string {
  try {
    const packageJsonPath = fileURLToPath(new URL('../package.json', import.meta.url));
    const raw = fs.readFileSync(packageJsonPath, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'version' in parsed &&
      typeof (parsed as { version?: unknown }).version === 'string'
    ) {
      const candidate = (parsed as { version: string }).version.trim();
      if (candidate.length > 0) {
        return candidate;
      }
    }
  } catch {
    // Fall back if package.json is unavailable in a standalone bundle
  }
  return FALLBACK_CLI_VERSION;
}

export const CLI_VERSION: string = resolveCliPackageVersion();
export const DEFAULT_VERIFY_CONCURRENCY = 3;
export const MIN_VERIFY_CONCURRENCY = 1;
export const MAX_VERIFY_CONCURRENCY = 6;

const REDACTED_HOME_PLACEHOLDER = '<redacted-home>';
const MAX_GEO_VERIFICATION_AGE_MS = 30 * 60 * 1000;
const DOCTOR_TOOL_TIMEOUT_MS = 2500;
const MAX_PASSPHRASE_FILE_BYTES = 4096;
const ENV_VAR_NAME_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;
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

export function replaceLiteralAll(haystack: string, needle: string, replacement: string): string {
  if (!haystack || !needle || /^[\\/]+$/.test(needle) || /^[A-Za-z]:[\\/]*$/.test(needle)) {
    return haystack;
  }
  const parts = needle.split(/([\\/]+)/);
  const patternBody = parts
    .map((part) => {
      if (!part) return '';
      if (/^[\\/]+$/.test(part)) {
        return part.length >= 2 ? '[/\\\\]{2,}' : '(?:\\\\\\\\|\\\\/|[/\\\\])';
      }
      return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('');
  if (!patternBody) {
    return haystack;
  }
  const regex = new RegExp(patternBody, 'gi');
  return haystack.replace(regex, () => replacement);
}

function safeGuestMountDisplayPath(guestAlias: string): string {
  try {
    return toGuestMountPath(guestAlias);
  } catch {
    return `/workspace/projects/${guestAlias}`;
  }
}

export function redactHostHome(text: string, hostHomeDir: string): string {
  if (!text) return text;
  const prefixes = getHomePrefixesToRedact(hostHomeDir);
  let output = text;
  for (const prefix of prefixes) {
    output = replaceLiteralAll(output, prefix, REDACTED_HOME_PLACEHOLDER);
  }
  return output;
}

export function redactHostPaths(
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
  preDoubleDashPositionals: string[];
  passthroughArgs: string[];
  hadDoubleDash: boolean;
  json: boolean;
  dataDir?: string;
  endpoint?: string;
  strategy?: AccountDispatchStrategy;
  proxyHost?: string;
  proxyProtocol?: 'http' | 'socks5';
  timeoutMs?: number;
  all: boolean;
  concurrency?: number;
  outFile?: string;
  inFile?: string;
  profiles: string[];
  passphraseFile?: string;
  passphraseEnv?: string;
  maxFiveHourPercent?: number;
  maxSevenDayPercent?: number;
  allowUnverifiedEgress: boolean;
  writeBundle: boolean;
  force: boolean;
  dryRun: boolean;
  yes: boolean;
  includeBrowserCache: boolean;
  direction?: TranslationDirection;
  engine?: string;
  noTranslateInput: boolean;
  noTranslateOutput: boolean;
  bilingual: boolean;
  root?: GuestFileExchangeRoot;
  subpath?: string;
  guestFileName?: string;
  snapshotId?: string;
  label?: string;
  proxyProfile?: string;
  checkOnly: boolean;
  noDesktop: boolean;
  noCode: boolean;
  help: boolean;
  version: boolean;
  errors: string[];
}

export interface CliCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface GuestClaudeExecRequest {
  profile: Profile;
  prompt: string;
  binary: string;
  args: readonly string[];
  env: Record<string, string>;
  timeoutMs: number;
}

export type CliExecGuestClaudeFn = (
  request: GuestClaudeExecRequest,
) => Promise<{ stdout: string; stderr?: string; exitCode?: number } | string>;

export type CliExecFileFn = (
  binary: string,
  args: readonly string[],
  options: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    timeout?: number;
    windowsHide?: boolean;
  },
) => Promise<{ stdout: string; stderr: string; exitCode?: number }>;

export type CliSpawnInteractiveFn = (
  binary: string,
  args: readonly string[],
  options: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    stdio: 'inherit';
    windowsHide?: boolean;
  },
) => Promise<{ exitCode: number }>;

export interface CliRunOptions {
  dataDir?: string;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  tmpDir?: string;
  version?: string;
  nodeVersion?: string;
  limaHomeDir?: string;
  limaVmName?: string;
  limactlPath?: string;
  autoExecLima?: boolean;
  limaCommandRunner?: LimaExecCommandFn;
  mihomoBinaryPath?: string;
  runtimeManager?: ProfileRuntimeManager;
  doctorBinDirs?: readonly string[];
  windowsSystem32Dir?: string;
  verifyExitFn?: typeof verifyExitThroughProxy;
  probeProxyPortFn?: (host: string, port: number, timeoutMs: number) => Promise<boolean>;
  translatorTlsCa?: string | Buffer | ReadonlyArray<string | Buffer>;
  translatorFetchOverride?: FetchLike;
  allowPrivateTestUpstream?: boolean;
  execGuestClaudeImpl?: CliExecGuestClaudeFn;
  execFileImpl?: CliExecFileFn;
  spawnImpl?: CliSpawnInteractiveFn;
}

export interface InspectedDisplaySummary {
  screenWidth: number;
  screenHeight: number;
  pixelRatio: Profile['fingerprint']['display']['pixelRatio'];
  effectiveScaleFactor: ReturnType<typeof resolveEffectiveDisplayScale>;
  customConfigured: boolean;
}

export interface ProfileListItem {
  id: string;
  idPrefix: string;
  name: string;
  group: string;
  runtimeMode: Profile['runtimeMode'];
  hostname: string;
  display: InspectedDisplaySummary;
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
    display: InspectedDisplaySummary;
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
  claudeCodeLaunchCmd: string | null;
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

export type BatchVerifyProfileStatus = 'verified' | 'failed' | 'skipped';

export interface BatchVerifyProfileEntry {
  profileId: string;
  idPrefix: string;
  profileName: string;
  boundProxy: string;
  dedicatedMixedPort: number;
  expectedCountryCode: string | null;
  localeMode: Profile['geo']['localeMode'];
  status: BatchVerifyProfileStatus;
  exitIp: string | null;
  countryCode: string | null;
  timezone: string | null;
  alignedLocale: string | null;
  alignedBrowserLang: string | null;
  latencyMs: number | null;
  reason: string | null;
  egress: EgressCheckResult | null;
}

export interface BatchVerifyReport {
  ok: boolean;
  checkedAt: string;
  dataDir: string;
  concurrency: number;
  total: number;
  verifiedCount: number;
  failedCount: number;
  skippedCount: number;
  results: BatchVerifyProfileEntry[];
}

export interface BackupVerifiedProfileSummary {
  id: string;
  idPrefix: string;
  name: string;
  runtimeMode: Profile['runtimeMode'];
  localeMode: Profile['geo']['localeMode'];
  mountCount: number;
}

export interface BackupExportReport {
  ok: true;
  version: 3;
  count: number;
  byteLength: number;
  outputPath: string;
  profiles: Array<{ id: string; idPrefix: string; name: string }>;
}

export interface BackupVerifyReport {
  ok: true;
  inputPath: string;
  format: string;
  version: SupportedBackupVersion;
  kdf: 'scrypt';
  scryptN: number;
  cipher: 'aes-256-gcm';
  byteLength: number;
  exportedAt: string;
  count: number;
  profiles: BackupVerifiedProfileSummary[];
}

export type PruneItemCategory =
  | 'orphaned-runtime'
  | 'stale-mihomo'
  | 'stale-temp'
  | 'browser-cache'
  | 'orphaned-partition';

export interface PruneReportItem {
  category: PruneItemCategory;
  path: string;
  kind: 'file' | 'directory';
  bytes: number;
  pruned: boolean;
}

export interface PruneReport {
  ok: boolean;
  dryRun: boolean;
  dataDir: string;
  includeBrowserCache: boolean;
  prunedCount: number;
  reclaimedBytes: number;
  items: PruneReportItem[];
  skippedSymlinks?: string[];
  error?: string;
}

export interface CliTranslateReport {
  ok: boolean;
  profileId: string;
  profileName: string;
  dedicatedMixedPort: number;
  direction: TranslationDirection;
  engine: string;
  coreSource?: TranslatorCoreSource;
  originalText: string;
  text: string;
  translated: boolean;
  skipped: boolean;
  protectedCount: number;
  warnings: Array<{ engine: string; error: string }>;
  error?: string;
}

export interface CliAskReport {
  ok: boolean;
  exitCode: number;
  profileId: string;
  profileName: string;
  dedicatedMixedPort: number;
  engine: string;
  bilingual: boolean;
  inputTranslated: boolean;
  outputTranslated: boolean;
  originalPrompt: string;
  effectivePrompt: string;
  rawOutput: string;
  translatedOutput: string | null;
  output: string;
  stderr: string;
  error?: string;
}

export interface CliExecReport {
  ok: boolean;
  exitCode: number;
  profileId: string;
  profileName: string;
  dedicatedMixedPort: number;
  command: string[];
  stdout: string;
  stderr: string;
  error?: string;
}

export interface CliFilesReport {
  ok: boolean;
  profileId: string;
  profileName: string;
  root: GuestFileExchangeRoot;
  subpath: string;
  jailRoot: string;
  count: number;
  entries: GuestFileEntry[];
  error?: string;
}

export interface CliPullReport {
  ok: boolean;
  profileId: string;
  profileName: string;
  root: GuestFileExchangeRoot;
  relativePath: string;
  outputPath: string;
  bytesWritten: number;
  sha256: string;
  error?: string;
}

export interface CliPushReport {
  ok: boolean;
  profileId: string;
  profileName: string;
  root: GuestFileExchangeRoot;
  sourcePath: string;
  guestPath: string;
  bytesWritten: number;
  error?: string;
}

export interface CliSnapshotReport {
  ok: boolean;
  action: ProfileSnapshotAction;
  profileId: string;
  profileName: string;
  snapshot: ProfileSnapshotMetadata | null;
  snapshots: ProfileSnapshotMetadata[];
  error?: string;
}

export interface CliUpgradeGuestReport {
  ok: boolean;
  checkOnly: boolean;
  profileId: string;
  profileName: string;
  dedicatedMixedPort: number;
  proxyUrl: string;
  proxyExitIp: string | null;
  proxyCountryCode: string | null;
  packageInfo?: GuestPackageInfoResult;
  upgradeResult?: UpgradeGuestPackagesResult;
  error?: string;
}

export function formatCliHelp(version = CLI_VERSION): string {
  return [
    `Claude-VM CLI v${version} — Anti-Detect Profile Fleet, Isolation & Dispatch Tool`,
    '',
    'Usage:',
    '  claude-vm <command> [options]',
    '',
    'Commands:',
    '  list [--json]                              List all profiles with proxy, exit IP, TZ, locale, account quota, and status',
    '  audit [--json]                             Run cross-profile collision & Hard Invariant audit (exit 1 on critical findings)',
    '  doctor [--json] [--data-dir <path>]        Run read-only host runtime, permissions, vault, tool & fleet security diagnostics',
    '  verify <profileIdOrName> [--endpoint <url>] [--json]',
    '                                             Verify live egress through the profile dedicated mixed port (fail-closed)',
    '  verify --all [--concurrency 1..6] [--endpoint <url>] [--json]',
    '                                             Verify live egress across all bound profiles in parallel (default concurrency: 3)',
    '  translate <profileIdOrName> [--direction input|output] [--engine <engine>] [--json] -- <text...>',
    '                                             Translate text via profile dedicated proxy preserving code, paths, flags & ANSI',
    '  ask <profileIdOrName> [--engine <engine>] [--no-translate-input] [--no-translate-output] [--bilingual] [--json] -- <prompt...>',
    '                                             Non-TUI bidirectional Claude Code prompt wrapper inside isolated profile namespace',
    '  shell <profileIdOrName> [-- <claudeArgs...>]',
    '                                             Enter profile clean-room Claude Code shell (fail-closed proxy check, untouched PTY)',
    '  exec <profileIdOrName> [--json] -- <cmd> [args...]',
    '                                             Execute command inside profile clean-room namespace (shell: false, untouched PTY)',
    '  files <profileIdOrName> [--root downloads|workspace] [--subpath <dir>] [--json]',
    '                                             List jailed guest files inside profile Downloads or workspace root',
    '  pull <profileIdOrName> <guestRelativePath> [--out <hostFilePath>] [--root downloads|workspace] [--json]',
    '                                             Pull a jailed guest file to host (mode 0600, SHA-256 verified, rejects sensitive paths)',
    '  push <profileIdOrName> <hostFilePath> [--root downloads|workspace] [--name <guestFileName>] [--json]',
    '                                             Push a regular non-symlink host file into profile Downloads or workspace root',
    '  snapshot <list|create|restore|delete> <profileIdOrName> [--id <snapshotId>] [--label <label>] [--json]',
    '                                             Manage stopped profile home checkpoints (list, create, restore, delete)',
    '  upgrade-guest --proxy-profile <profileIdOrName> [--check-only] [--no-desktop] [--no-code] [--json]',
    '                                             Verify egress via temporary Mihomo sidecar & check or upgrade guest Claude packages',
    '  prune [--dry-run] [--yes] [--include-browser-cache] [--data-dir <path>] [--json]',
    '                                             Preview or reclaim orphaned runtimes, stale Mihomo/temp dirs & optional browser caches',
    '  backup export --out <file> [--profile <idOrName>]... (--passphrase-file <path> | --passphrase-env <VAR>) [--json]',
    '                                             Export sanitized profiles into a v3 (.cdeck) encrypted backup (mode 0600, atomic write)',
    '  backup verify --in <file> (--passphrase-file <path> | --passphrase-env <VAR>) [--json]',
    '                                             Read-only decrypt & schema verification of a v1/v2/v3 (.cdeck) backup file',
    '  inspect <profileIdOrName> [--write-bundle [--force]] [--json]',
    '                                             Inspect isolation config (read-only by default; pass --write-bundle to write files)',
    '  dispatch [--strategy balanced|priority-order] [--json]',
    '                                             Run deterministic account eligibility & quota ranking',
    '  help                                       Show this help message',
    '  --version                                  Print CLI version',
    '',
    'Global Options:',
    '  --data-dir <path>                          Override Claude-VM data directory (default: $CLAUDE_VM_DATA_DIR or platform app data dir)',
    '  --json                                     Emit machine-readable JSON to stdout',
    '  -h, --help                                 Show help',
    '  -v, --version                              Show version',
    '',
    'Translation & Clean-Room Execution Options:',
    '  --direction <input|output>                 Translation direction: input (zh->en) or output (en->zh-CN, default: output)',
    '  --engine <engine>                          Translation engine override (e.g. google, deepseek, ollama, deepl, azure, channel:<id>)',
    '  --no-translate-input                       Send prompt verbatim to guest Claude Code without host input translation',
    '  --no-translate-output                      Return guest Claude Code stdout verbatim without host output translation',
    '  --bilingual                                Print both English original and Chinese translation in claude-vm ask',
    '',
    'File Exchange, Snapshot & Guest Upgrade Options:',
    '  --root <downloads|workspace>               Guest jailed root for files/pull/push (default: downloads)',
    '  --subpath <dir>                            Relative directory inside guest root for claude-vm files',
    '  --name <guestFileName>                     Destination filename inside guest root for claude-vm push',
    '  --id <snapshotId>                          Snapshot identifier (snap-...) for snapshot create/restore/delete',
    '  --label <label>                            Human-readable checkpoint label for snapshot create',
    '  --proxy-profile <profileIdOrName>          Profile whose dedicated proxy routes claude-vm upgrade-guest',
    '  --check-only                               Check installed & latest guest Claude versions without upgrading',
    '  --no-desktop                               Skip upgrading Claude Desktop during claude-vm upgrade-guest',
    '  --no-code                                  Skip upgrading Claude Code CLI during claude-vm upgrade-guest',
    '',
    'Prune Options:',
    '  --dry-run                                  Preview reclaimable bytes without deleting anything (default unless --yes is passed)',
    '  --yes                                      Execute deletion of orphaned runtimes, stale temp files, and selected caches',
    '  --include-browser-cache                    Include regenerable Chromium caches in stopped Partitions/claudedeck-p-* and orphaned partitions',
    '',
    'Inspect Options:',
    '  --write-bundle                             Explicitly materialize bundle files to disk (requires valid proxy, matching country, and fresh <=30m geo verification)',
    '  --force                                    Overwrite an existing runtime bundle directory when combined with --write-bundle',
    '',
    'Verify Options:',
    '  --all                                      Verify all profiles in state.json (unbound profiles skipped; missing targets or mismatches exit 1)',
    '  --concurrency <1..6>                       Max concurrent egress checks for verify --all (default: 3)',
    '  --endpoint <url>                           Override GeoIP check endpoint URL',
    '  --proxy-host <host>                        Dedicated proxy listener host (default: 127.0.0.1)',
    '  --proxy-protocol <http|socks5>             Dedicated listener protocol (default: http)',
    '  --timeout-ms <ms>                          Egress probe timeout in milliseconds',
    '',
    'Backup Options (raw --passphrase CLI flag is forbidden for security):',
    '  --out <file>                               Output .cdeck path for backup export (rejects symlinks; written atomically with 0600)',
    '  --in <file>                                Input .cdeck path for backup verify (read-only; rejects symlinks & files >16 MiB)',
    '  --profile <idOrName>                       Filter profile(s) to export (repeatable; defaults to all profiles)',
    '  --passphrase-file <path>                   Read backup passphrase from a regular non-symlink file (trims single trailing newline)',
    '  --passphrase-env <VAR>                     Read backup passphrase from environment variable <VAR>',
    '',
    'Dispatch Options:',
    '  --strategy <balanced|priority-order>       Ranking strategy (default: balanced)',
    '  --max-5h <percent>                         Max 5-hour quota threshold (default: 90)',
    '  --max-7d <percent>                         Max 7-day quota threshold (default: 95)',
    '  --allow-unverified-egress                  Allow profiles without verified exit IP/TZ (still enforces proxy binding, en_XX.UTF-8 locale, and valid TZ/country when present)',
    '',
    'Environment:',
    '  CLAUDE_VM_DATA_DIR / CLAUDEDECK_DATA_DIR   Path containing state.json (overrides platform default)',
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
    preDoubleDashPositionals: [],
    passthroughArgs: [],
    hadDoubleDash: false,
    json: false,
    all: false,
    profiles: [],
    allowUnverifiedEgress: false,
    writeBundle: false,
    force: false,
    dryRun: false,
    yes: false,
    includeBrowserCache: false,
    noTranslateInput: false,
    noTranslateOutput: false,
    bilingual: false,
    checkOnly: false,
    noDesktop: false,
    noCode: false,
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
        result.passthroughArgs.push(token);
      }
      continue;
    }

    if (token === '--') {
      afterDoubleDash = true;
      result.hadDoubleDash = true;
      continue;
    }

    if (!token.startsWith('-') || token === '-') {
      if (!result.command) {
        result.command = token.toLowerCase();
      } else {
        result.positionals.push(token);
        result.preDoubleDashPositionals.push(token);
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
      case '--all':
        result.all = true;
        break;
      case '--allow-unverified-egress':
        result.allowUnverifiedEgress = true;
        break;
      case '--write-bundle':
        result.writeBundle = true;
        break;
      case '--force':
        result.force = true;
        break;
      case '--dry-run':
        result.dryRun = true;
        break;
      case '--yes':
        result.yes = true;
        break;
      case '--include-browser-cache':
        result.includeBrowserCache = true;
        break;
      case '--no-translate-input':
        result.noTranslateInput = true;
        break;
      case '--no-translate-output':
        result.noTranslateOutput = true;
        break;
      case '--bilingual':
        result.bilingual = true;
        break;
      case '--direction': {
        const val = readFlagValue('--direction', inlineValue, indexRef);
        if (val !== undefined) {
          const parsedDir = TranslationDirectionSchema.safeParse(val.trim().toLowerCase());
          if (parsedDir.success) {
            result.direction = parsedDir.data;
          } else {
            result.errors.push(
              `Flag --direction must be "input" or "output", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--engine': {
        const val = readFlagValue('--engine', inlineValue, indexRef);
        if (val !== undefined) {
          const trimmedEngine = val.trim();
          if (trimmedEngine.length === 0 || trimmedEngine.length > 80) {
            result.errors.push('Flag --engine must be 1..80 characters.');
          } else {
            result.engine = trimmedEngine;
          }
        }
        break;
      }
      case '--concurrency': {
        const val = readFlagValue('--concurrency', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--concurrency', val, result.errors);
          if (num !== undefined) {
            if (!Number.isInteger(num) || num < MIN_VERIFY_CONCURRENCY || num > MAX_VERIFY_CONCURRENCY) {
              result.errors.push(
                `--concurrency must be an integer between ${MIN_VERIFY_CONCURRENCY} and ${MAX_VERIFY_CONCURRENCY}.`,
              );
            } else {
              result.concurrency = num;
            }
          }
        }
        break;
      }
      case '--out': {
        const val = readFlagValue('--out', inlineValue, indexRef);
        if (val !== undefined) result.outFile = val;
        break;
      }
      case '--in': {
        const val = readFlagValue('--in', inlineValue, indexRef);
        if (val !== undefined) result.inFile = val;
        break;
      }
      case '--profile': {
        const val = readFlagValue('--profile', inlineValue, indexRef);
        if (val !== undefined) result.profiles.push(val);
        break;
      }
      case '--passphrase-file': {
        const val = readFlagValue('--passphrase-file', inlineValue, indexRef);
        if (val !== undefined) result.passphraseFile = val;
        break;
      }
      case '--passphrase-env': {
        const val = readFlagValue('--passphrase-env', inlineValue, indexRef);
        if (val !== undefined) result.passphraseEnv = val;
        break;
      }
      case '--passphrase': {
        // Immediately abort argument parsing without echoing any subsequent token (e.g. a
        // hyphen-prefixed passphrase like "--passphrase -MySecret123") into error messages.
        result.errors.length = 0;
        result.errors.push(
          'Flag --passphrase is forbidden because CLI arguments leak into process lists (ps aux) and shell history. Use --passphrase-file <path> or --passphrase-env <VAR> instead.',
        );
        return result;
      }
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
      case '--root': {
        const val = readFlagValue('--root', inlineValue, indexRef);
        if (val !== undefined) {
          const lower = val.trim().toLowerCase();
          if (lower === 'downloads' || lower === 'workspace') {
            result.root = lower;
          } else {
            result.errors.push(
              `Flag --root must be "downloads" or "workspace", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--subpath': {
        const val = readFlagValue('--subpath', inlineValue, indexRef);
        if (val !== undefined) {
          result.subpath = val;
        }
        break;
      }
      case '--name': {
        const val = readFlagValue('--name', inlineValue, indexRef);
        if (val !== undefined) {
          result.guestFileName = val;
        }
        break;
      }
      case '--id': {
        const val = readFlagValue('--id', inlineValue, indexRef);
        if (val !== undefined) {
          result.snapshotId = val;
        }
        break;
      }
      case '--label': {
        const val = readFlagValue('--label', inlineValue, indexRef);
        if (val !== undefined) {
          result.label = val;
        }
        break;
      }
      case '--proxy-profile': {
        const val = readFlagValue('--proxy-profile', inlineValue, indexRef);
        if (val !== undefined) {
          result.proxyProfile = val;
        }
        break;
      }
      case '--check-only':
        result.checkOnly = true;
        break;
      case '--no-desktop':
        result.noDesktop = true;
        break;
      case '--no-code':
        result.noCode = true;
        break;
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

function toAuditProxyNodes(nodes: readonly SanitizedProxyNode[]): ProxyNode[] {
  return nodes.map((node) => ({
    id: node.id,
    name: node.name,
    sourceId: node.sourceId,
    protocol: node.protocol,
    server: node.server,
    port: node.port,
    tls: node.tls,
    ...(node.sni !== undefined ? { sni: node.sni } : {}),
    skipCertVerify: node.skipCertVerify,
    transport: node.transport,
    outboundConfig: {},
    secretRefId: null,
    latencyMs: node.latencyMs,
    lastError: node.lastError,
    verifiedExitIp: null,
    verifiedCountryCode: null,
    verifiedTimezone: null,
  }));
}

export function runFleetAudit(
  profiles: readonly Profile[],
  options: FleetAuditOptions = {},
): FleetAuditReport {
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const report = runFleetIsolationAudit(profiles, {
    homeDir: options.homeDir,
    platform: options.platform,
    proxyNodes: options.proxyNodes,
    proxyChains: options.proxyChains,
  });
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
  if (process.platform === 'win32') {
    return false;
  }
  try {
    const stat = fs.statSync(dirPath);
    return ((stat.mode & 0o777) & 0o022) !== 0;
  } catch {
    return false;
  }
}

function resolveSafeManagedLimaBinDirs(
  dataDir: string | undefined,
  platform: NodeJS.Platform,
): string[] {
  if (!dataDir || dataDir.trim().length === 0) {
    return [];
  }
  const isWin = platform === 'win32';
  const resolvedDataDir = path.resolve(dataDir);
  if (!isWin && isPosixGroupOrWorldWritable(resolvedDataDir)) {
    return [];
  }
  const limaRootDir = path.join(resolvedDataDir, 'lima');
  const limaBinDir = path.join(limaRootDir, 'bin');
  try {
    const binStat = fs.statSync(limaBinDir);
    if (!binStat.isDirectory()) {
      return [];
    }
  } catch {
    return [];
  }
  if (
    !isWin &&
    (isPosixGroupOrWorldWritable(limaRootDir) || isPosixGroupOrWorldWritable(limaBinDir))
  ) {
    return [];
  }
  return [limaBinDir];
}

interface WslStatusProbeResult {
  found: boolean;
  ok: boolean;
  binaryPath: string | null;
  statusLine: string | null;
}

async function runDoctorToolExec(
  binaryPath: string,
  args: readonly string[],
  toolEnv: Record<string, string>,
  execFileOverride?: CliExecFileFn,
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  if (execFileOverride) {
    const res = await execFileOverride(binaryPath, args, {
      cwd: os.tmpdir(),
      env: toolEnv,
      shell: false,
      timeout: DOCTOR_TOOL_TIMEOUT_MS,
      windowsHide: true,
    });
    return {
      stdout: res.stdout,
      stderr: res.stderr,
      exitCode: res.exitCode ?? 0,
    };
  }
  const { stdout, stderr } = await execFileAsync(binaryPath, [...args], {
    cwd: os.tmpdir(),
    env: toolEnv,
    shell: false,
    timeout: DOCTOR_TOOL_TIMEOUT_MS,
    windowsHide: true,
  });
  return {
    stdout: typeof stdout === 'string' ? stdout : String(stdout),
    stderr: typeof stderr === 'string' ? stderr : String(stderr),
    exitCode: 0,
  };
}

function buildDoctorIsolatedToolEnv(
  platform: NodeJS.Platform,
  effectiveHomeDir: string,
): Record<string, string> {
  const isWin = platform === 'win32';
  const scratchHomeDir =
    isWin && process.platform !== 'win32' && /^[A-Za-z]:[\\/]/.test(effectiveHomeDir)
      ? `${effectiveHomeDir.replace(/[\\/]+$/, '')}\\AppData\\Local\\Temp\\claudedeck-doctor-scratch`
      : path.join(os.tmpdir(), 'claudedeck-doctor-scratch');
  const toolEnv = buildIsolatedHostToolEnv({
    scratchHomeDir,
    platform,
  });
  const hostUsername = getSafeHostUsername();
  assertZeroHostEnvLeak(toolEnv, {
    hostHomeDir: effectiveHomeDir,
    hostUsername,
    allowedScratchDirs: [scratchHomeDir],
  });
  return toolEnv;
}

async function probeWindowsWslStatus(params: {
  platform: NodeJS.Platform;
  effectiveHomeDir: string;
  toolEnv: Record<string, string>;
  windowsSystem32Dir?: string;
  doctorBinDirs?: readonly string[];
  execFileImpl?: CliExecFileFn;
}): Promise<WslStatusProbeResult> {
  const sys32Dir = params.windowsSystem32Dir ?? 'C:\\Windows\\System32';
  const searchDirs = Array.from(
    new Set([sys32Dir, ...(params.doctorBinDirs ?? []), ...WINDOWS_DOCTOR_BIN_DIRS]),
  );
  const wslPath = findExecutableInDirs('wsl.exe', searchDirs, params.platform);
  if (!wslPath) {
    return {
      found: false,
      ok: false,
      binaryPath: null,
      statusLine: null,
    };
  }

  const displayBin = redactHostHome(wslPath, params.effectiveHomeDir);
  try {
    const res = await runDoctorToolExec(wslPath, ['--status'], params.toolEnv, params.execFileImpl);
    const cleaned = `${res.stdout}\n${res.stderr}`.replace(/\0/g, '');
    const firstLine = cleaned
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0);
    const statusLine = firstLine
      ? redactHostHome(firstLine.slice(0, 140), params.effectiveHomeDir)
      : null;
    return {
      found: true,
      ok: res.exitCode === 0,
      binaryPath: displayBin,
      statusLine,
    };
  } catch (err) {
    const rawDetail = err instanceof Error ? err.message : String(err);
    const cleaned = rawDetail.replace(/\0/g, '').trim();
    return {
      found: true,
      ok: false,
      binaryPath: displayBin,
      statusLine: cleaned ? redactHostHome(cleaned.slice(0, 140), params.effectiveHomeDir) : null,
    };
  }
}

async function probeOptionalHostTools(params: {
  dataDir: string;
  platform: NodeJS.Platform;
  effectiveHomeDir: string;
  toolEnv: Record<string, string>;
  doctorBinDirs?: readonly string[];
  execFileImpl?: CliExecFileFn;
}): Promise<HostToolProbeResult[]> {
  const isWin = params.platform === 'win32';
  const exeSuffix = isWin ? '.exe' : '';
  const standardDirs =
    params.doctorBinDirs ??
    (isWin
      ? WINDOWS_DOCTOR_BIN_DIRS
      : params.toolEnv.PATH
        ? params.toolEnv.PATH.split(':').filter(Boolean)
        : UNIX_DOCTOR_BIN_DIRS);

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
  const dataDirLimaDirs = resolveSafeManagedLimaBinDirs(params.dataDir, params.platform);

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
      searchDirs: Array.from(new Set([...dataDirLimaDirs, ...standardDirs])),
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
        const { stdout, stderr } = await runDoctorToolExec(
          binaryPath,
          spec.versionArgs,
          params.toolEnv,
          params.execFileImpl,
        );
        const firstLine = `${stdout}\n${stderr}`
          .replace(/\0/g, '')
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
  const rawNodeVersion = (options.nodeVersion ?? process.versions.node).trim().replace(/^v/i, '');
  const nodeVersion = rawNodeVersion || process.versions.node;
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const dataDir = resolveDataDir({
    dataDir: options.dataDir,
    env: options.env,
    platform: options.platform,
    homeDir: options.homeDir,
  });
  const displayDataDir = redactHostHome(dataDir, effectiveHomeDir);

  const checks: DoctorCheck[] = [];

  // 1. node-runtime: Node.js >= 22 + platform/arch
  const nodeMajor = Number.parseInt(nodeVersion.split('.')[0] ?? '0', 10);
  const nodeVersionOk = Number.isFinite(nodeMajor) && nodeMajor >= 22;
  checks.push({
    id: 'node-runtime',
    category: 'runtime',
    status: nodeVersionOk ? 'pass' : 'fail',
    summary: nodeVersionOk
      ? `Node.js v${nodeVersion} (${platform}/${arch}) satisfies >=22 requirement.`
      : `Node.js v${nodeVersion} (${platform}/${arch}) is below required v22.0.0.`,
    ...(!nodeVersionOk ? { detail: 'Upgrade to Node.js 22 LTS or newer.' } : {}),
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
  let validatedProxyNodes: ProxyNode[] | undefined;
  let validatedProxyChains: ProxyChain[] | undefined;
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
              validatedProxyNodes = schemaResult.data.proxyNodes.map((n) => ({
                ...n,
                outboundConfig: {},
                secretRefId: null,
              }));
              validatedProxyChains = schemaResult.data.proxyChains;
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

  // 5. host-tools (+ win32 wsl.exe --status): isolated probe for optional mihomo, limactl, docker, openssl (never fails if missing)
  const doctorToolEnv = buildDoctorIsolatedToolEnv(platform, effectiveHomeDir);
  const toolProbes = await probeOptionalHostTools({
    dataDir,
    platform,
    effectiveHomeDir,
    toolEnv: doctorToolEnv,
    doctorBinDirs: options.doctorBinDirs,
    execFileImpl: options.execFileImpl,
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

  if (platform === 'win32') {
    const wslProbe = await probeWindowsWslStatus({
      platform,
      effectiveHomeDir,
      toolEnv: doctorToolEnv,
      windowsSystem32Dir: options.windowsSystem32Dir,
      doctorBinDirs: options.doctorBinDirs,
      execFileImpl: options.execFileImpl,
    });
    if (!wslProbe.found) {
      checks.push({
        id: 'wsl-runtime',
        category: 'runtime',
        status: 'warn',
        summary: 'WSL2 (wsl.exe) not found in Windows System32 (optional until launching local-vm/WSL2 profiles).',
        detail: 'Run "wsl --install" in an elevated PowerShell session to enable WSL2.',
      });
    } else if (wslProbe.ok) {
      checks.push({
        id: 'wsl-runtime',
        category: 'runtime',
        status: 'pass',
        summary: `WSL2 status verified via ${wslProbe.binaryPath}.`,
        ...(wslProbe.statusLine ? { detail: wslProbe.statusLine } : {}),
      });
    } else {
      checks.push({
        id: 'wsl-runtime',
        category: 'runtime',
        status: 'warn',
        summary: `WSL2 binary present (${wslProbe.binaryPath}) but "wsl.exe --status" returned non-zero.`,
        ...(wslProbe.statusLine ? { detail: wslProbe.statusLine } : {}),
      });
    }
  }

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
    const auditReport = runFleetAudit(validatedProfiles, {
      homeDir: options.homeDir,
      platform,
      proxyNodes: validatedProxyNodes,
      proxyChains: validatedProxyChains,
    });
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
    `Claude-VM Doctor (${report.platform}/${report.arch}, Node v${report.nodeVersion})`,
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

export function renderLimaPreviewYaml(params: {
  proxyGatewayIp: string;
  mounts: readonly InspectedMountEntry[];
  platform: NodeJS.Platform;
  arch: string;
}): string {
  const isArm64 = params.arch === 'arm64' || params.arch === 'aarch64';
  const limaArch = isArm64 ? 'aarch64' : 'x86_64';
  const useVz = params.platform === 'darwin' && isArm64;
  const validMounts = params.mounts.filter((m) => m.valid);
  const lines: string[] = [
    `vmType: ${useVz ? 'vz' : 'qemu'}`,
    'os: Linux',
    `arch: ${limaArch}`,
    'images:',
    '  - location: https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-arm64-daily.qcow2',
    '    arch: aarch64',
    '  - location: https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-amd64-daily.qcow2',
    '    arch: x86_64',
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

function buildDisplaySummary(
  display: Profile['fingerprint']['display'],
): InspectedDisplaySummary {
  const effectiveScaleFactor = resolveEffectiveDisplayScale(display);
  return {
    screenWidth: display.screenWidth,
    screenHeight: display.screenHeight,
    pixelRatio: display.pixelRatio,
    effectiveScaleFactor,
    customConfigured: Boolean(display.customConfigured),
  };
}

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
      display: buildDisplaySummary(profile.fingerprint.display),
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
  options: Pick<CliRunOptions, 'homeDir' | 'platform'> = {},
): CliCommandResult {
  const report = runFleetAudit(state.profiles, {
    homeDir: options.homeDir,
    platform: options.platform,
    proxyNodes: toAuditProxyNodes(state.proxyNodes),
    proxyChains: state.proxyChains,
  });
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

async function verifySingleProfileForBatch(params: {
  profile: Profile;
  state: CliDeckState;
  args: ParsedCliArgs;
  proxyHost: string;
  proxyProtocol: 'http' | 'socks5';
  effectiveHomeDir: string;
  verifyFn: typeof verifyExitThroughProxy;
}): Promise<BatchVerifyProfileEntry> {
  const { profile, state, args, proxyHost, proxyProtocol, effectiveHomeDir, verifyFn } = params;
  const boundProxy = describeBoundProxy(profile, state);

  const baseEntry = {
    profileId: profile.id,
    idPrefix: profile.id.slice(0, 8),
    profileName: profile.name,
    boundProxy: boundProxy.label,
    dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
    expectedCountryCode: profile.proxy.expectedCountryCode,
    localeMode: profile.geo.localeMode,
  };

  if (!boundProxy.bound) {
    return {
      ...baseEntry,
      status: 'skipped',
      exitIp: null,
      countryCode: null,
      timezone: null,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: null,
      reason: 'Unbound proxy (no proxy node or chain configured).',
      egress: null,
    };
  }

  if (boundProxy.missingTarget) {
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: null,
      countryCode: null,
      timezone: null,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: null,
      reason: `Fail-closed: bound proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}" is missing.`,
      egress: null,
    };
  }

  let egress: EgressCheckResult;
  try {
    egress = await verifyFn({
      proxyHost,
      mixedPort: profile.proxy.dedicatedMixedPort,
      proxyProtocol,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
      timeoutMs: args.timeoutMs,
      endpointUrls: args.endpoint ? [args.endpoint] : undefined,
    });
  } catch (err) {
    const safeError = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: null,
      countryCode: null,
      timezone: null,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: null,
      reason: safeError,
      egress: null,
    };
  }

  if (!egress.ok) {
    const safeError = redactHostHome(
      egress.error ?? 'Egress verification failed (fail-closed).',
      effectiveHomeDir,
    );
    const safeEgress: EgressCheckResult = {
      ...egress,
      error: safeError,
    };
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: safeEgress.exitIp,
      countryCode: safeEgress.countryCode,
      timezone: safeEgress.timezone,
      alignedLocale: safeEgress.alignedLocale,
      alignedBrowserLang: safeEgress.alignedBrowserLang,
      latencyMs: safeEgress.latencyMs,
      reason: safeError,
      egress: safeEgress,
    };
  }

  // Defense-in-depth country guard + canonical IANA TZ / English locale alignment
  const expectedCc = profile.proxy.expectedCountryCode?.trim().toUpperCase() ?? null;
  const observedCc = egress.countryCode?.trim().toUpperCase() ?? null;
  if (expectedCc && observedCc !== expectedCc) {
    const mismatchMsg = `Exit country mismatch: expected "${expectedCc}", but proxy exited in "${observedCc ?? 'UNKNOWN'}"${egress.exitIp ? ` (IP ${egress.exitIp})` : ''}.`;
    const failedEgress: EgressCheckResult = {
      ...egress,
      ok: false,
      alignedLocale: null,
      alignedBrowserLang: null,
      error: mismatchMsg,
    };
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: failedEgress.exitIp,
      countryCode: observedCc,
      timezone: failedEgress.timezone,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: failedEgress.latencyMs,
      reason: mismatchMsg,
      egress: failedEgress,
    };
  }
  if (observedCc !== null && !/^[A-Z]{2}$/.test(observedCc)) {
    const invalidCcMsg = `Invalid ISO-3166-1 alpha-2 country code from GeoIP endpoint: "${observedCc}".`;
    const failedEgress: EgressCheckResult = {
      ...egress,
      ok: false,
      alignedLocale: null,
      alignedBrowserLang: null,
      error: invalidCcMsg,
    };
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: failedEgress.exitIp,
      countryCode: null,
      timezone: failedEgress.timezone,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: failedEgress.latencyMs,
      reason: invalidCcMsg,
      egress: failedEgress,
    };
  }

  try {
    const aligned = resolveAlignedGeoLocale(
      {
        timezone: egress.timezone,
        countryCode: observedCc,
      },
      profile.geo.localeMode,
    );
    const verifiedEgress: EgressCheckResult = {
      ...egress,
      ok: true,
      countryCode: observedCc,
      timezone: aligned.tz,
      alignedLocale: aligned.posixLocale,
      alignedBrowserLang: aligned.browserLang,
      error: null,
    };
    return {
      ...baseEntry,
      status: 'verified',
      exitIp: verifiedEgress.exitIp,
      countryCode: verifiedEgress.countryCode,
      timezone: aligned.tz,
      alignedLocale: aligned.posixLocale,
      alignedBrowserLang: aligned.browserLang,
      latencyMs: verifiedEgress.latencyMs,
      reason: null,
      egress: verifiedEgress,
    };
  } catch (err) {
    const alignError = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    const failedEgress: EgressCheckResult = {
      ...egress,
      ok: false,
      alignedLocale: null,
      alignedBrowserLang: null,
      error: alignError,
    };
    return {
      ...baseEntry,
      status: 'failed',
      exitIp: failedEgress.exitIp,
      countryCode: observedCc,
      timezone: failedEgress.timezone,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: failedEgress.latencyMs,
      reason: alignError,
      egress: failedEgress,
    };
  }
}

export interface VerifiedProfileGeoPatch {
  resolvedExitIp: string | null;
  resolvedCountryCode: string | null;
  resolvedCity: string | null;
  resolvedAsn: string | null;
  resolvedTimezone: string;
  resolvedLocale: Profile['geo']['resolvedLocale'];
  resolvedBrowserLang: Profile['geo']['resolvedBrowserLang'];
  lastVerifiedAt: string;
}

async function writeStateFileAtomic0600(targetPath: string, serialized: string): Promise<void> {
  const assertRegularOrMissing = async () => {
    try {
      const existingStat = await fs.promises.lstat(targetPath);
      if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
        throw new Error('Refusing to write state file to symlink or non-regular file.');
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  };

  await assertRegularOrMissing();

  const tmpPath = `${targetPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    await fs.promises.writeFile(tmpPath, serialized, { mode: 0o600 });
    if (process.platform !== 'win32') {
      await fs.promises.chmod(tmpPath, 0o600);
    }
    await assertRegularOrMissing();
    await fs.promises.rename(tmpPath, targetPath);
  } catch (err) {
    await fs.promises.rm(tmpPath, { force: true }).catch(() => undefined);
    throw err;
  }
}

export async function persistVerifiedGeoPatchesToStateFile(
  stateFilePath: string,
  patchesByProfileId: ReadonlyMap<string, VerifiedProfileGeoPatch>,
): Promise<void> {
  if (patchesByProfileId.size === 0 || !fs.existsSync(stateFilePath)) {
    return;
  }
  const st = await fs.promises.lstat(stateFilePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('Refusing to persist verified geo state to symlink or non-regular state file.');
  }

  const rawText = await fs.promises.readFile(stateFilePath, 'utf8');
  const parsed: unknown = JSON.parse(rawText);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return;
  }
  const stateObj = parsed as Record<string, unknown>;
  if (!Array.isArray(stateObj.profiles)) {
    return;
  }

  let modified = false;
  stateObj.profiles = stateObj.profiles.map((item: unknown) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      return item;
    }
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === 'string' ? rec.id : '';
    const patch = patchesByProfileId.get(id);
    if (!patch) {
      return item;
    }
    const prevGeo =
      typeof rec.geo === 'object' && rec.geo !== null && !Array.isArray(rec.geo)
        ? (rec.geo as Record<string, unknown>)
        : {};
    modified = true;
    return {
      ...rec,
      geo: {
        ...prevGeo,
        resolvedExitIp: patch.resolvedExitIp,
        resolvedCountryCode: patch.resolvedCountryCode,
        resolvedCity: patch.resolvedCity,
        resolvedAsn: patch.resolvedAsn,
        resolvedTimezone: patch.resolvedTimezone,
        resolvedLocale: patch.resolvedLocale,
        resolvedBrowserLang: patch.resolvedBrowserLang,
        lastVerifiedAt: patch.lastVerifiedAt,
      },
      updatedAt: patch.lastVerifiedAt,
    };
  });

  if (!modified) {
    return;
  }

  const validatedState = DeckStateSchema.parse(stateObj);
  const serialized = `${JSON.stringify(validatedState, null, 2)}\n`;
  const backupFilePath = `${stateFilePath}.bak`;

  if (DeckStateSchema.safeParse(parsed).success) {
    await writeStateFileAtomic0600(backupFilePath, rawText);
  }
  await writeStateFileAtomic0600(stateFilePath, serialized);
  await writeStateFileAtomic0600(backupFilePath, serialized);
}

async function handleVerifyAllCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const displayDataDir = redactHostHome(state.dataDir, effectiveHomeDir);
  const requestedConcurrency = args.concurrency ?? DEFAULT_VERIFY_CONCURRENCY;
  const concurrency = Math.max(
    MIN_VERIFY_CONCURRENCY,
    Math.min(MAX_VERIFY_CONCURRENCY, Math.trunc(requestedConcurrency)),
  );
  const proxyHost = args.proxyHost ?? '127.0.0.1';
  const proxyProtocol = args.proxyProtocol ?? 'http';
  const verifyFn = options.verifyExitFn ?? verifyExitThroughProxy;
  const checkedAt = new Date().toISOString();

  const results: BatchVerifyProfileEntry[] = new Array<BatchVerifyProfileEntry>(
    state.profiles.length,
  );
  let cursor = 0;

  const workerCount = Math.min(concurrency, state.profiles.length);
  const workers: Array<Promise<void>> = [];
  for (let w = 0; w < workerCount; w += 1) {
    workers.push(
      (async () => {
        while (cursor < state.profiles.length) {
          const idx = cursor;
          cursor += 1;
          const profile = state.profiles[idx];
          if (!profile) break;
          results[idx] = await verifySingleProfileForBatch({
            profile,
            state,
            args,
            proxyHost,
            proxyProtocol,
            effectiveHomeDir,
            verifyFn,
          });
        }
      })(),
    );
  }
  await Promise.all(workers);

  if (state.exists) {
    const patches = new Map<string, VerifiedProfileGeoPatch>();
    for (const entry of results) {
      if (
        entry &&
        entry.status === 'verified' &&
        entry.egress &&
        entry.timezone &&
        entry.alignedLocale &&
        entry.alignedBrowserLang
      ) {
        patches.set(entry.profileId, {
          resolvedExitIp: entry.egress.exitIp ?? null,
          resolvedCountryCode: entry.countryCode ?? entry.egress.countryCode ?? null,
          resolvedCity: entry.egress.city ?? null,
          resolvedAsn: entry.egress.asn ?? null,
          resolvedTimezone: entry.timezone,
          resolvedLocale: entry.alignedLocale as Profile['geo']['resolvedLocale'],
          resolvedBrowserLang: entry.alignedBrowserLang as Profile['geo']['resolvedBrowserLang'],
          lastVerifiedAt: entry.egress.checkedAt || checkedAt,
        });
      }
    }
    if (patches.size > 0) {
      await persistVerifiedGeoPatchesToStateFile(state.stateFilePath, patches);
    }
  }

  const verifiedCount = results.filter((r) => r.status === 'verified').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const skippedCount = results.filter((r) => r.status === 'skipped').length;
  const ok = failedCount === 0;
  const exitCode = ok ? 0 : 1;

  const report: BatchVerifyReport = {
    ok,
    checkedAt,
    dataDir: displayDataDir,
    concurrency,
    total: results.length,
    verifiedCount,
    failedCount,
    skippedCount,
    results,
  };

  if (args.json) {
    return {
      exitCode,
      stdout: redactHostHome(`${JSON.stringify(report, null, 2)}\n`, effectiveHomeDir),
      stderr: '',
    };
  }

  const lines: string[] = [
    `Batch Egress Verification (concurrency=${concurrency}, dataDir=${displayDataDir})`,
    `Summary: ${verifiedCount} verified, ${skippedCount} skipped, ${failedCount} failed (${results.length} total)`,
  ];

  if (results.length === 0) {
    const suffix = state.exists ? '' : ' (state.json not found)';
    lines.push(
      `No profiles found in ${redactHostHome(state.stateFilePath, effectiveHomeDir)}${suffix}.`,
    );
  } else {
    lines.push('');
    const headers = [
      'PROFILE',
      'STATUS',
      'EXIT IP',
      'COUNTRY',
      'ALIGNED TZ',
      'ALIGNED LOCALE',
      'LATENCY / REASON',
    ];
    const rows = results.map((entry) => {
      const detail =
        entry.status === 'verified'
          ? entry.latencyMs !== null
            ? `${entry.latencyMs}ms`
            : 'ok'
          : (entry.reason ?? '-');
      return [
        entry.profileName,
        entry.status.toUpperCase(),
        entry.exitIp ?? '-',
        entry.countryCode ?? '-',
        entry.timezone ?? '-',
        entry.alignedLocale ?? '-',
        detail,
      ];
    });
    lines.push(formatAsciiTable(headers, rows));
  }

  return {
    exitCode,
    stdout: redactHostHome(`${lines.join('\n')}\n`, effectiveHomeDir),
    stderr: '',
  };
}

async function handleVerifyCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  if (args.all && args.positionals.length > 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Cannot combine --all with a profile selector.\nUsage: claude-vm verify (<profileIdOrName> | --all [--concurrency 1..6]) [--endpoint <url>] [--json]\n',
    };
  }

  if (args.all) {
    return handleVerifyAllCommand(state, args, options);
  }

  const selector = args.positionals[0];
  if (!selector) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Usage: claude-vm verify (<profileIdOrName> | --all [--concurrency 1..6]) [--endpoint <url>] [--json]\n',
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
  let egress: EgressCheckResult = await verifyFn({
    proxyHost,
    mixedPort: profile.proxy.dedicatedMixedPort,
    proxyProtocol: args.proxyProtocol ?? 'http',
    expectedCountryCode: profile.proxy.expectedCountryCode,
    localeMode: profile.geo.localeMode,
    timeoutMs: args.timeoutMs,
    endpointUrls: args.endpoint ? [args.endpoint] : undefined,
  });

  if (egress.ok) {
    const expectedCc = profile.proxy.expectedCountryCode?.trim().toUpperCase() ?? null;
    const observedCc = egress.countryCode?.trim().toUpperCase() ?? null;
    if (expectedCc && observedCc !== expectedCc) {
      egress = {
        ...egress,
        ok: false,
        alignedLocale: null,
        alignedBrowserLang: null,
        error: `Exit country mismatch: expected "${expectedCc}", but proxy exited in "${observedCc ?? 'UNKNOWN'}"${egress.exitIp ? ` (IP ${egress.exitIp})` : ''}.`,
      };
    } else {
      try {
        const aligned = resolveAlignedGeoLocale(
          {
            timezone: egress.timezone,
            countryCode: observedCc,
          },
          profile.geo.localeMode,
        );
        const verifiedAt = egress.checkedAt || new Date().toISOString();
        egress = {
          ...egress,
          ok: true,
          countryCode: observedCc,
          timezone: aligned.tz,
          alignedLocale: aligned.posixLocale,
          alignedBrowserLang: aligned.browserLang,
          checkedAt: verifiedAt,
          error: null,
        };
        if (state.exists) {
          const patches = new Map<string, VerifiedProfileGeoPatch>([
            [
              profile.id,
              {
                resolvedExitIp: egress.exitIp ?? null,
                resolvedCountryCode: observedCc,
                resolvedCity: egress.city ?? null,
                resolvedAsn: egress.asn ?? null,
                resolvedTimezone: aligned.tz,
                resolvedLocale: aligned.posixLocale,
                resolvedBrowserLang: aligned.browserLang,
                lastVerifiedAt: verifiedAt,
              },
            ],
          ]);
          await persistVerifiedGeoPatchesToStateFile(state.stateFilePath, patches);
        }
      } catch (err) {
        egress = {
          ...egress,
          ok: false,
          alignedLocale: null,
          alignedBrowserLang: null,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  }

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
      stderr: 'Usage: claude-vm inspect <profileIdOrName> [--write-bundle [--force]] [--json]\n',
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
        localeMode: profile.geo.localeMode,
        workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
        workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
        proxyHost: netAlloc.proxyGatewayIp,
        proxyPort: profile.proxy.dedicatedMixedPort,
        proxyScheme: 'socks5h',
      });
      assertZeroHostEnvLeak(candidateEnv, {
        hostHomeDir,
        hostUsername,
        localeMode: profile.geo.localeMode,
      });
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
  const existingBootstrapEnvPath = path.join(bundleDir, 'bootstrap.env');
  const hasExistingRuntimeBundle =
    fs.existsSync(existingBootstrapEnvPath) ||
    fs.existsSync(path.join(bundleDir, 'lima-base.yaml')) ||
    fs.existsSync(path.join(bundleDir, 'launch-manifest.json')) ||
    fs.existsSync(path.join(bundleDir, 'namespace.pid')) ||
    fs.existsSync(path.join(bundleDir, 'nftables.conf'));

  let preservedHostProxyUpstream: string | undefined;
  if (fs.existsSync(existingBootstrapEnvPath)) {
    try {
      const bootRaw = fs.readFileSync(existingBootstrapEnvPath, 'utf8');
      const upstreamMatch = /^HOST_PROXY_UPSTREAM=([^\r\n]+)$/m.exec(bootRaw);
      if (upstreamMatch?.[1]) {
        preservedHostProxyUpstream = upstreamMatch[1].trim();
      }
    } catch {
      // ignore unreadable existing bootstrap.env
    }
  }

  if (profile.status === 'running') {
    warnings.push(
      'Profile runtime is currently running; skipping bundle file write to avoid mutating live runtime artifacts.',
    );
  } else if (args.writeBundle && hasExistingRuntimeBundle && !args.force) {
    warnings.push(
      `Existing runtime bundle directory detected at ${displayBundleDir}; refusing to clobber live/existing Lima runtime bundle without --force.`,
    );
  }

  let bundleMaterialized = false;
  let nftablesConf: string | null = null;
  let limaBaseYaml: string | null = null;
  let chromiumFlagsObj: ProfileInspectionReport['artifacts']['chromium-flags.json'] | null = null;
  let diskGuestEnv: Record<string, string> | null = guestEnv;

  // Strictly read-only by default: write bundle files to disk ONLY when --write-bundle is explicitly passed
  // AND every fail-closed preflight invariant holds (bound non-missing proxy, country match, fresh <=30m geo, valid mounts, stopped profile, and --force when an existing bundle dir exists).
  if (
    args.writeBundle &&
    alignedGeo &&
    guestEnv &&
    allMountsValid &&
    profile.proxy.targetId !== null &&
    !boundProxy.missingTarget &&
    countryMatches &&
    geoVerificationFresh &&
    profile.status !== 'running' &&
    (!hasExistingRuntimeBundle || args.force)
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
          ...(preservedHostProxyUpstream
            ? { hostProxyUpstream: preservedHostProxyUpstream }
            : {}),
        },
      );
      bundleMaterialized = true;
      nftablesConf = fs.readFileSync(materialized.nftablesPath, 'utf8');
      limaBaseYaml = fs.readFileSync(materialized.limaYamlPath, 'utf8');
      const rawMaterializedEnv: unknown = JSON.parse(
        fs.readFileSync(materialized.guestEnvPath, 'utf8'),
      );
      const parsedMaterializedEnv = parseStringRecordEnv(rawMaterializedEnv);
      assertZeroHostEnvLeak(parsedMaterializedEnv, {
        hostHomeDir,
        hostUsername,
        localeMode: profile.geo.localeMode,
      });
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
        assertZeroHostEnvLeak(parsedDiskEnv, {
          hostHomeDir,
          hostUsername,
          localeMode: profile.geo.localeMode,
        });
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

  const displaySummary = buildDisplaySummary(profile.fingerprint.display);

  if (chromiumFlagsObj === null) {
    const previewBrowserLang = alignedGeo?.browserLang ?? profile.geo.resolvedBrowserLang;
    const previewAcceptLanguage =
      alignedGeo?.acceptLanguage ??
      (previewBrowserLang === 'en-US'
        ? 'en-US,en;q=0.9'
        : `${previewBrowserLang},en-US;q=0.9,en;q=0.8`);
    const previewTz = alignedGeo?.tz ?? 'UTC';
    const normalizedFingerprint: Profile['fingerprint'] = {
      ...profile.fingerprint,
      display: {
        ...profile.fingerprint.display,
        pixelRatio: displaySummary.effectiveScaleFactor,
      },
    };
    const baseArgs = buildChromiumFingerprintArgs(normalizedFingerprint, {
      tz: previewTz,
      browserLang: previewBrowserLang,
    });
    const proxyFlag = `--proxy-server=socks5://${netAlloc.proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
    const proxyBypassFlag = '--proxy-bypass-list=<-loopback>';
    const passwordStoreFlag = '--password-store=basic';
    const resolverFlag = `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE ${netAlloc.proxyGatewayIp}`;
    chromiumFlagsObj = {
      executable: '/usr/bin/chromium',
      user: profile.fingerprint.guestUsers.browserUser,
      home: profile.fingerprint.guestUsers.browserHome,
      browserLang: previewBrowserLang,
      acceptLanguage: previewAcceptLanguage,
      args: Array.from(
        new Set([proxyFlag, proxyBypassFlag, passwordStoreFlag, resolverFlag, ...baseArgs]),
      ),
    };
  }

  let claudeCodeLaunchCmd: string | null = null;
  if (profile.runtimeMode === 'local-vm' || profile.runtimeMode === 'local-container') {
    try {
      const limaDirs = resolveCliLimaDirectories(options, platform);
      const managedLimaBinDirs = resolveSafeManagedLimaBinDirs(state.dataDir, platform);
      const limactlBin =
        options.limactlPath ??
        detectLimactlBinary({ platform, extraBinDirs: managedLimaBinDirs }) ??
        (platform === 'win32' ? 'limactl.exe' : 'limactl');
      const vmName = options.limaVmName ?? DEFAULT_CLI_LIMA_VM_NAME;
      const rawLaunchCmd = buildClaudeCodeLaunchCommand({
        limaHomeDir: limaDirs.limaHome,
        limactlPath: limactlBin,
        vmName,
        profileStateDir: `/var/lib/claudedeck/${profile.id}`,
      });
      claudeCodeLaunchCmd = redactHostHome(rawLaunchCmd, hostHomeDir);
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Could not build claudeCodeLaunchCmd: ${err instanceof Error ? err.message : String(err)}`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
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
      display: displaySummary,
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
    claudeCodeLaunchCmd,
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
    `Display:      ${displaySummary.screenWidth}x${displaySummary.screenHeight} (pixelRatio=${displaySummary.pixelRatio}, effectiveScaleFactor=${displaySummary.effectiveScaleFactor}, customConfigured=${displaySummary.customConfigured})`,
    `Proxy:        ${boundProxy.label} (mixed=127.0.0.1:${profile.proxy.dedicatedMixedPort}, dns=127.0.0.1:${profile.proxy.dedicatedDnsPort})`,
    `Subnet /30:   slot=${netAlloc.slot} gateway=${netAlloc.gatewayCidr} guest=${netAlloc.guestCidr}`,
    `Geo / Locale: ip=${profile.geo.resolvedExitIp ?? 'unverified'} tz=${profile.geo.resolvedTimezone ?? 'UNVERIFIED'} locale=${profile.geo.resolvedLocale}`,
    `Bundle Dir:   ${displayBundleDir} (${bundleMaterialized ? 'materialized' : 'preview'})`,
    `Claude Shell: ${claudeCodeLaunchCmd ?? `(not applicable for ${profile.runtimeMode})`}`,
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

// ---------------------------------------------------------------------------
// Encrypted `.cdeck` Backup Export & Read-Only Verify (`claudedeck backup`)
// ---------------------------------------------------------------------------

class BackupUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BackupUsageError';
  }
}

function sanitizeBackupError(
  err: unknown,
  effectiveHomeDir: string,
  passphrase?: string,
): string {
  let msg = err instanceof Error ? err.message : String(err);
  if (passphrase && passphrase.length > 0) {
    msg = msg.split(passphrase).join('<redacted-secret>');
  }
  return redactHostHome(msg, effectiveHomeDir);
}

function readRegularFileBoundedNoFollow(params: {
  filePath: string;
  label: string;
  maxBytes: number;
  effectiveHomeDir: string;
}): Buffer {
  const resolved = path.resolve(params.filePath);
  const displayPath = redactHostHome(resolved, params.effectiveHomeDir);

  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(resolved);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new Error(`${params.label} "${displayPath}" does not exist.`);
    }
    throw new Error(
      `Unable to stat ${params.label.toLowerCase()} "${displayPath}": ${redactHostHome(err instanceof Error ? err.message : String(err), params.effectiveHomeDir)}`,
    );
  }

  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing to read ${params.label.toLowerCase()} from symbolic link "${displayPath}".`);
  }
  if (!lstat.isFile()) {
    throw new Error(`${params.label} "${displayPath}" must be a regular file.`);
  }
  if (lstat.size > params.maxBytes) {
    throw new Error(
      `${params.label} "${displayPath}" exceeds maximum allowed size (${params.maxBytes} bytes).`,
    );
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(resolved, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new Error(
        `Refusing to read ${params.label.toLowerCase()} from symbolic link "${displayPath}".`,
      );
    }
    throw new Error(
      `Unable to open ${params.label.toLowerCase()} "${displayPath}": ${redactHostHome(err instanceof Error ? err.message : String(err), params.effectiveHomeDir)}`,
    );
  }

  try {
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new Error(`${params.label} "${displayPath}" must be a regular file.`);
    }
    if (fdStat.size > params.maxBytes) {
      throw new Error(
        `${params.label} "${displayPath}" exceeds maximum allowed size (${params.maxBytes} bytes).`,
      );
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const chunkSize = Math.min(64 * 1024, Math.max(1024, params.maxBytes));
    const scratch = Buffer.allocUnsafe(chunkSize);
    for (;;) {
      const bytesRead = fs.readSync(fd, scratch, 0, scratch.length, null);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      if (totalBytes > params.maxBytes) {
        throw new Error(
          `${params.label} "${displayPath}" exceeds maximum allowed size (${params.maxBytes} bytes).`,
        );
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    scratch.fill(0);
    return Buffer.concat(chunks, totalBytes);
  } finally {
    fs.closeSync(fd);
  }
}

function loadBackupPassphrase(
  args: ParsedCliArgs,
  options: CliRunOptions,
  effectiveHomeDir: string,
): string {
  const hasFile = args.passphraseFile !== undefined;
  const hasEnv = args.passphraseEnv !== undefined;

  if (hasFile && hasEnv) {
    throw new BackupUsageError(
      'Specify either --passphrase-file <path> or --passphrase-env <VAR>, not both.',
    );
  }
  if (!hasFile && !hasEnv) {
    throw new BackupUsageError(
      'A passphrase source is required: specify --passphrase-file <path> or --passphrase-env <VAR>.',
    );
  }

  if (hasEnv) {
    const envName = args.passphraseEnv!.trim();
    if (!ENV_VAR_NAME_REGEX.test(envName)) {
      throw new BackupUsageError(`Invalid environment variable name "${envName}" for --passphrase-env.`);
    }
    const envMap = options.env ?? process.env;
    const raw = envMap[envName];
    if (typeof raw !== 'string' || raw.length === 0) {
      throw new Error(`Passphrase environment variable "${envName}" is not set or empty.`);
    }
    return raw;
  }

  const rawBuf = readRegularFileBoundedNoFollow({
    filePath: args.passphraseFile!,
    label: 'Passphrase file',
    maxBytes: MAX_PASSPHRASE_FILE_BYTES,
    effectiveHomeDir,
  });
  try {
    const trimmed = rawBuf.toString('utf8').replace(/\r?\n$/, '');
    if (trimmed.length === 0) {
      const displayPath = redactHostHome(path.resolve(args.passphraseFile!), effectiveHomeDir);
      throw new Error(`Passphrase file "${displayPath}" is empty.`);
    }
    return trimmed;
  } finally {
    rawBuf.fill(0);
  }
}

function assertOutputTargetNotSymlink(resolvedOut: string, displayOut: string): void {
  let existing: fs.Stats | null = null;
  try {
    existing = fs.lstatSync(resolvedOut);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      throw err;
    }
  }
  if (existing !== null) {
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to write backup to symbolic link "${displayOut}".`);
    }
    if (!existing.isFile()) {
      throw new Error(`Backup output path "${displayOut}" exists and is not a regular file.`);
    }
  }
}

function writeBackupAtomic0600(
  outFile: string,
  payload: string,
  effectiveHomeDir: string,
): { resolvedOut: string; displayOut: string; byteLength: number } {
  const resolvedOut = path.resolve(outFile);
  const displayOut = redactHostHome(resolvedOut, effectiveHomeDir);

  assertOutputTargetNotSymlink(resolvedOut, displayOut);

  const parentDir = path.dirname(resolvedOut);
  if (!fs.existsSync(parentDir)) {
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  } else {
    const parentStat = fs.statSync(parentDir);
    if (!parentStat.isDirectory()) {
      throw new Error(
        `Backup parent path "${redactHostHome(parentDir, effectiveHomeDir)}" is not a directory.`,
      );
    }
  }

  const tmpName = `.claudedeck-backup-${process.pid}-${crypto.randomBytes(8).toString('hex')}.tmp`;
  const tmpPath = path.join(parentDir, tmpName);
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  const payloadBuf = Buffer.from(payload, 'utf8');
  let fd: number | null = null;
  let tmpCreated = false;

  try {
    fd = fs.openSync(tmpPath, openFlags, 0o600);
    tmpCreated = true;

    let offset = 0;
    while (offset < payloadBuf.length) {
      const written = fs.writeSync(fd, payloadBuf, offset, payloadBuf.length - offset);
      offset += written;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, 0o600);
    }

    assertOutputTargetNotSymlink(resolvedOut, displayOut);
    fs.renameSync(tmpPath, resolvedOut);
    tmpCreated = false;

    return {
      resolvedOut,
      displayOut,
      byteLength: payloadBuf.length,
    };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure during cleanup
      }
    }
    if (tmpCreated) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore unlink failure during cleanup
      }
    }
  }
}

function handleBackupExportCommand(
  args: ParsedCliArgs,
  options: CliRunOptions,
  effectiveHomeDir: string,
): CliCommandResult {
  if (args.positionals.length > 1) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Usage: claude-vm backup export --out <file> [--profile <idOrName>]... (--passphrase-file <path> | --passphrase-env <VAR>) [--json]\n',
    };
  }
  if (!args.outFile) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Missing required flag --out <file>.\nUsage: claude-vm backup export --out <file> [--profile <idOrName>]... (--passphrase-file <path> | --passphrase-env <VAR>) [--json]\n',
    };
  }

  const displayOutPath = redactHostHome(path.resolve(args.outFile), effectiveHomeDir);
  let passphrase: string | undefined;

  try {
    passphrase = loadBackupPassphrase(args, options, effectiveHomeDir);

    const state = readDeckState({
      dataDir: args.dataDir ?? options.dataDir,
      env: options.env,
      platform: options.platform,
      homeDir: options.homeDir,
    });

    let selectedProfiles: Profile[];
    if (args.profiles.length > 0) {
      const seenIds = new Set<string>();
      selectedProfiles = [];
      for (const selector of args.profiles) {
        const resolved = resolveProfileByIdOrName(state.profiles, selector);
        if (!seenIds.has(resolved.id)) {
          seenIds.add(resolved.id);
          selectedProfiles.push(resolved);
        }
      }
    } else {
      selectedProfiles = state.profiles;
    }

    if (selectedProfiles.length === 0) {
      throw new Error('No profiles found to export.');
    }

    const encrypted = encryptProfileBackupEnvelope(selectedProfiles, passphrase);
    const written = writeBackupAtomic0600(args.outFile, encrypted.payload, effectiveHomeDir);

    const report: BackupExportReport = {
      ok: true,
      version: encrypted.version,
      count: encrypted.count,
      byteLength: written.byteLength,
      outputPath: written.displayOut,
      profiles: selectedProfiles.map((p) => ({
        id: p.id,
        idPrefix: p.id.slice(0, 8),
        name: p.name,
      })),
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: redactHostHome(`${JSON.stringify(report, null, 2)}\n`, effectiveHomeDir),
        stderr: '',
      };
    }

    const lines: string[] = [
      'Encrypted Backup Exported',
      `Output Path: ${report.outputPath}`,
      `Format:      claudedeck-backup v${report.version} (scrypt N=${SCRYPT_N_V3}, aes-256-gcm)`,
      `Profiles:    ${report.count}`,
      `Size:        ${report.byteLength} bytes`,
    ];

    return {
      exitCode: 0,
      stdout: redactHostHome(`${lines.join('\n')}\n`, effectiveHomeDir),
      stderr: '',
    };
  } catch (err) {
    const isUsage = err instanceof BackupUsageError;
    const safeError = sanitizeBackupError(err, effectiveHomeDir, passphrase);
    if (isUsage) {
      return {
        exitCode: 2,
        stdout: '',
        stderr: `${safeError}\n`,
      };
    }
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(
          {
            ok: false,
            outputPath: displayOutPath,
            error: safeError,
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
      stderr: `${safeError}\n`,
    };
  }
}

function handleBackupVerifyCommand(
  args: ParsedCliArgs,
  options: CliRunOptions,
  effectiveHomeDir: string,
): CliCommandResult {
  if (args.positionals.length > 1) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Usage: claude-vm backup verify --in <file> (--passphrase-file <path> | --passphrase-env <VAR>) [--json]\n',
    };
  }
  if (!args.inFile) {
    return {
      exitCode: 2,
      stdout: '',
      stderr:
        'Missing required flag --in <file>.\nUsage: claude-vm backup verify --in <file> (--passphrase-file <path> | --passphrase-env <VAR>) [--json]\n',
    };
  }

  const displayInPath = redactHostHome(path.resolve(args.inFile), effectiveHomeDir);
  let passphrase: string | undefined;

  try {
    passphrase = loadBackupPassphrase(args, options, effectiveHomeDir);

    const rawBuf = readRegularFileBoundedNoFollow({
      filePath: args.inFile,
      label: 'Backup file',
      maxBytes: MAX_BACKUP_PAYLOAD_BYTES,
      effectiveHomeDir,
    });
    const rawPayload = rawBuf.toString('utf8');

    const header = inspectProfileBackupEnvelope(rawPayload);
    const decrypted = decryptProfileBackupEnvelope(rawPayload, passphrase);

    const profiles: BackupVerifiedProfileSummary[] = decrypted.profiles.map((p) => ({
      id: p.id,
      idPrefix: p.id.slice(0, 8),
      name: p.name,
      runtimeMode: p.runtimeMode,
      localeMode: p.geo.localeMode,
      mountCount: p.authorizedMounts.length,
    }));

    const report: BackupVerifyReport = {
      ok: true,
      inputPath: displayInPath,
      format: header.format,
      version: decrypted.version,
      kdf: header.kdf,
      scryptN: header.scryptN,
      cipher: header.cipher,
      byteLength: header.byteLength,
      exportedAt: decrypted.exportedAt,
      count: profiles.length,
      profiles,
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: redactHostHome(`${JSON.stringify(report, null, 2)}\n`, effectiveHomeDir),
        stderr: '',
      };
    }

    const lines: string[] = [
      'Backup Verification: VERIFIED',
      `Input Path:  ${report.inputPath}`,
      `Format:      ${report.format} v${report.version} (${report.kdf} N=${report.scryptN}, ${report.cipher})`,
      `Exported At: ${report.exportedAt}`,
      `Size:        ${report.byteLength} bytes`,
      `Profiles:    ${report.count}`,
      '',
    ];

    const headers = ['ID', 'NAME', 'MODE', 'LOCALE MODE', 'MOUNTS'];
    const rows = profiles.map((p) => [
      p.idPrefix,
      p.name,
      p.runtimeMode,
      p.localeMode,
      String(p.mountCount),
    ]);
    lines.push(formatAsciiTable(headers, rows));

    return {
      exitCode: 0,
      stdout: redactHostHome(`${lines.join('\n')}\n`, effectiveHomeDir),
      stderr: '',
    };
  } catch (err) {
    const isUsage = err instanceof BackupUsageError;
    const safeError = sanitizeBackupError(err, effectiveHomeDir, passphrase);
    if (isUsage) {
      return {
        exitCode: 2,
        stdout: '',
        stderr: `${safeError}\n`,
      };
    }
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(
          {
            ok: false,
            inputPath: displayInPath,
            error: safeError,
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
      stderr: `${safeError}\n`,
    };
  }
}

function handleBackupCommand(
  args: ParsedCliArgs,
  options: CliRunOptions,
): CliCommandResult {
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const subcommand = args.positionals[0]?.trim().toLowerCase();

  if (subcommand === 'export') {
    return handleBackupExportCommand(args, options, effectiveHomeDir);
  }
  if (subcommand === 'verify') {
    return handleBackupVerifyCommand(args, options, effectiveHomeDir);
  }

  return {
    exitCode: 2,
    stdout: '',
    stderr: [
      subcommand ? `Unknown backup subcommand "${subcommand}".` : 'Missing backup subcommand (expected "export" or "verify").',
      'Usage:',
      '  claude-vm backup export --out <file> [--profile <idOrName>]... (--passphrase-file <path> | --passphrase-env <VAR>) [--json]',
      '  claude-vm backup verify --in <file> (--passphrase-file <path> | --passphrase-env <VAR>) [--json]',
      '',
    ].join('\n'),
  };
}

// ---------------------------------------------------------------------------
// Storage & Cache Hygiene (`claude-vm prune`)
// ---------------------------------------------------------------------------

const ACTIVE_PRUNE_BLOCKING_STATUSES: ReadonlySet<Profile['status']> = new Set([
  'running',
  'provisioning',
  'verifying_egress',
  'stopping',
]);

const TMP_PRUNE_PREFIXES = [
  'claudedeck-mihomo-runtime',
  'claudedeck-mihomo-home',
  'claudedeck-scratch',
  'claude-vm-electron-cache',
] as const;

const ELECTRON_PARTITION_PREFIX = 'claudedeck-p-';

const REGENERABLE_BROWSER_CACHE_SUBDIRS = [
  'Cache',
  'Code Cache',
  'GPUCache',
  'DawnGraphiteCache',
  'DawnWebGPUCache',
] as const;

interface RawPruneCandidate {
  category: PruneItemCategory;
  rawPath: string;
  displayPath: string;
  kind: 'file' | 'directory';
  bytes: number;
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB (${bytes} B)`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB (${bytes} B)`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB (${bytes} B)`;
}

function isSameUserProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function computePathBytesNoFollow(targetPath: string): Promise<number> {
  let st: fs.Stats;
  try {
    st = await fs.promises.lstat(targetPath);
  } catch {
    return 0;
  }
  if (st.isSymbolicLink()) {
    return 0;
  }
  if (st.isFile()) {
    return st.size;
  }
  if (!st.isDirectory()) {
    return 0;
  }

  let children: string[];
  try {
    children = await fs.promises.readdir(targetPath);
  } catch {
    return 0;
  }

  let total = 0;
  for (const child of children) {
    total += await computePathBytesNoFollow(path.join(targetPath, child));
  }
  return total;
}

const PRUNE_PID_FILENAMES = ['mihomo.pid', 'runtime.pid', 'namespace.pid', 'lock.pid'] as const;

async function hasLiveElectronSingletonLock(dirPath: string): Promise<boolean> {
  const singletonLockPath = path.join(dirPath, 'SingletonLock');
  let lockStat: fs.Stats;
  try {
    lockStat = await fs.promises.lstat(singletonLockPath);
  } catch {
    return false;
  }

  const matchesLiveLockToken = (rawToken: string): boolean => {
    const trimmed = rawToken.trim();
    if (!trimmed) return false;
    if (/^\d+$/.test(trimmed)) {
      return isSameUserProcessAlive(Number.parseInt(trimmed, 10));
    }
    const dashIdx = trimmed.lastIndexOf('-');
    if (dashIdx > 0) {
      const lockHost = trimmed.slice(0, dashIdx);
      const pidStr = trimmed.slice(dashIdx + 1);
      if (/^\d+$/.test(pidStr)) {
        const lockPid = Number.parseInt(pidStr, 10);
        if (lockHost === os.hostname() && isSameUserProcessAlive(lockPid)) {
          return true;
        }
      }
    }
    return false;
  };

  try {
    if (lockStat.isSymbolicLink()) {
      const linkTarget = await fs.promises.readlink(singletonLockPath);
      return matchesLiveLockToken(linkTarget);
    }
    if (lockStat.isFile() && lockStat.size > 0 && lockStat.size <= 256) {
      const rawContent = await fs.promises.readFile(singletonLockPath, 'utf8');
      return matchesLiveLockToken(rawContent);
    }
  } catch {
    return false;
  }
  return false;
}

async function hasLiveDirectoryPidFile(dirPath: string): Promise<boolean> {
  for (const pidFileName of PRUNE_PID_FILENAMES) {
    const pidFilePath = path.join(dirPath, pidFileName);
    try {
      const pidStat = await fs.promises.lstat(pidFilePath);
      if (!pidStat.isSymbolicLink() && pidStat.isFile() && pidStat.size > 0 && pidStat.size <= 64) {
        const rawPid = (await fs.promises.readFile(pidFilePath, 'utf8')).trim();
        const parsedPid = Number.parseInt(rawPid, 10);
        if (/^\d+$/.test(rawPid) && isSameUserProcessAlive(parsedPid)) {
          return true;
        }
      }
    } catch {
      // Ignore missing/unreadable pid file
    }
  }
  return false;
}

async function isDirectoryLockedByLiveRuntime(dirPath: string): Promise<boolean> {
  if (await hasLiveElectronSingletonLock(dirPath)) {
    return true;
  }
  if (await hasLiveDirectoryPidFile(dirPath)) {
    return true;
  }
  return false;
}

async function isTempEntryActive(
  entryPath: string,
  entryName: string,
  entryStat: fs.Stats,
  env: NodeJS.ProcessEnv,
): Promise<boolean> {
  const pidToken = String(process.pid);
  if (entryName.endsWith(`-${pidToken}`) || entryName.includes(`-${pidToken}-`)) {
    return true;
  }

  const activeEnvDirs = [
    env.CLAUDE_VM_ELECTRON_CACHE_DIR,
    env.CLAUDEDECK_MIHOMO_RUNTIME_DIR,
    env.CLAUDEDECK_MIHOMO_HOME_DIR,
  ];
  for (const rawDir of activeEnvDirs) {
    if (rawDir && path.resolve(rawDir) === path.resolve(entryPath)) {
      return true;
    }
  }

  if (!entryStat.isDirectory()) {
    return false;
  }

  return isDirectoryLockedByLiveRuntime(entryPath);
}

export interface RunPruneOptions extends CliRunOptions {
  dryRun?: boolean;
  includeBrowserCache?: boolean;
}

export async function runPrune(options: RunPruneOptions = {}): Promise<PruneReport> {
  const dryRun = options.dryRun ?? true;
  const includeBrowserCache = options.includeBrowserCache ?? false;
  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const env = options.env ?? process.env;
  const dataDir = resolveDataDir({
    dataDir: options.dataDir,
    env: options.env,
    platform: options.platform,
    homeDir: options.homeDir,
  });
  const displayDataDir = redactHostHome(dataDir, effectiveHomeDir);
  const skippedSymlinks: string[] = [];

  const failReport = (rawMessage: string): PruneReport => ({
    ok: false,
    dryRun,
    dataDir: displayDataDir,
    includeBrowserCache,
    prunedCount: 0,
    reclaimedBytes: 0,
    items: [],
    skippedSymlinks,
    error: redactHostHome(rawMessage, effectiveHomeDir),
  });

  // 1. Validate dataDir via lstat (never follow symlink dataDir)
  let dataDirExists = false;
  try {
    const dataDirStat = await fs.promises.lstat(dataDir);
    if (dataDirStat.isSymbolicLink()) {
      return failReport(`Refusing to prune symbolic link data directory "${displayDataDir}".`);
    }
    if (!dataDirStat.isDirectory()) {
      return failReport(`Refusing to prune: data path "${displayDataDir}" is not a directory.`);
    }
    dataDirExists = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      return failReport(
        `Unable to inspect data directory "${displayDataDir}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // 2. Load <dataDir>/state.json (if present) via lstat and check active profiles
  const knownProfileIds = new Set<string>();
  if (dataDirExists) {
    const stateFilePath = path.join(dataDir, 'state.json');
    const displayStatePath = redactHostHome(stateFilePath, effectiveHomeDir);
    let stateStat: fs.Stats | null = null;
    try {
      stateStat = await fs.promises.lstat(stateFilePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        return failReport(
          `Unable to inspect state file "${displayStatePath}": ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    if (stateStat !== null) {
      if (stateStat.isSymbolicLink()) {
        return failReport(`Refusing to prune: state file "${displayStatePath}" is a symbolic link.`);
      }
      if (!stateStat.isFile()) {
        return failReport(`Refusing to prune: state path "${displayStatePath}" is not a regular file.`);
      }

      let profiles: Profile[];
      try {
        const rawText = await fs.promises.readFile(stateFilePath, 'utf8');
        const parsedJson: unknown = JSON.parse(rawText);
        const validated = DeckStateSchema.parse(parsedJson);
        profiles = validated.profiles;
      } catch (err) {
        return failReport(
          `Refusing to prune because "${displayStatePath}" could not be validated: ${err instanceof Error ? err.message : String(err)}`,
        );
      }

      const activeProfiles = profiles.filter((p) => ACTIVE_PRUNE_BLOCKING_STATUSES.has(p.status));
      if (activeProfiles.length > 0) {
        const activeSummary = activeProfiles.map((p) => `${p.name} (${p.status})`).join(', ');
        return failReport(
          `Refusing to prune while ${activeProfiles.length} profile(s) are active: ${activeSummary}. Stop all active profiles before running "claude-vm prune".`,
        );
      }

      for (const profile of profiles) {
        knownProfileIds.add(profile.id);
      }
    }
  }

  const candidates: RawPruneCandidate[] = [];

  const recordCandidate = async (
    category: PruneItemCategory,
    entryPath: string,
    st: fs.Stats,
  ): Promise<void> => {
    const kind: 'file' | 'directory' = st.isDirectory() ? 'directory' : 'file';
    const bytes = st.isFile() ? st.size : await computePathBytesNoFollow(entryPath);
    candidates.push({
      category,
      rawPath: entryPath,
      displayPath: redactHostHome(entryPath, effectiveHomeDir),
      kind,
      bytes,
    });
  };

  // Scan 1: <dataDir>/runtimes/<entry> where <entry> is not in state.profiles IDs
  if (dataDirExists) {
    const runtimesDir = path.join(dataDir, 'runtimes');
    let runtimesStat: fs.Stats | null = null;
    try {
      runtimesStat = await fs.promises.lstat(runtimesDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        return failReport(
          `Unable to inspect runtimes directory "${redactHostHome(runtimesDir, effectiveHomeDir)}": ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    if (runtimesStat !== null) {
      if (runtimesStat.isSymbolicLink()) {
        skippedSymlinks.push(redactHostHome(runtimesDir, effectiveHomeDir));
      } else if (runtimesStat.isDirectory()) {
        const entries = (await fs.promises.readdir(runtimesDir)).sort();
        for (const entry of entries) {
          if (knownProfileIds.has(entry)) continue;
          const entryPath = path.join(runtimesDir, entry);
          let entryStat: fs.Stats;
          try {
            entryStat = await fs.promises.lstat(entryPath);
          } catch {
            continue;
          }
          if (entryStat.isSymbolicLink()) {
            skippedSymlinks.push(redactHostHome(entryPath, effectiveHomeDir));
            continue;
          }
          if (entryStat.isDirectory() && (await isDirectoryLockedByLiveRuntime(entryPath))) {
            continue;
          }
          if (entryStat.isDirectory() || entryStat.isFile()) {
            await recordCandidate('orphaned-runtime', entryPath, entryStat);
          }
        }
      }
    }

    // Scan 2: <dataDir>/mihomo/*.tmp and leftover stale *.yaml files / instance-* dirs
    const mihomoDir = path.join(dataDir, 'mihomo');
    let mihomoStat: fs.Stats | null = null;
    try {
      mihomoStat = await fs.promises.lstat(mihomoDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        return failReport(
          `Unable to inspect mihomo directory "${redactHostHome(mihomoDir, effectiveHomeDir)}": ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    if (mihomoStat !== null) {
      if (mihomoStat.isSymbolicLink()) {
        skippedSymlinks.push(redactHostHome(mihomoDir, effectiveHomeDir));
      } else if (mihomoStat.isDirectory()) {
        const mihomoRootActive = await hasLiveDirectoryPidFile(mihomoDir);
        const entries = (await fs.promises.readdir(mihomoDir)).sort();
        for (const entry of entries) {
          const isTmp = entry.endsWith('.tmp');
          const isYaml = entry.endsWith('.yaml');
          const isInstance = entry.startsWith('instance-');
          if (!isTmp && !isYaml && !isInstance) continue;
          if (mihomoRootActive && (isTmp || isYaml)) continue;

          const entryPath = path.join(mihomoDir, entry);
          let entryStat: fs.Stats;
          try {
            entryStat = await fs.promises.lstat(entryPath);
          } catch {
            continue;
          }
          if (entryStat.isSymbolicLink()) {
            skippedSymlinks.push(redactHostHome(entryPath, effectiveHomeDir));
            continue;
          }
          if (isInstance && entryStat.isDirectory()) {
            if (await isDirectoryLockedByLiveRuntime(entryPath)) {
              continue;
            }
            await recordCandidate('stale-mihomo', entryPath, entryStat);
          } else if (isYaml && entryStat.isFile()) {
            await recordCandidate('stale-mihomo', entryPath, entryStat);
          } else if (isTmp && (entryStat.isFile() || entryStat.isDirectory())) {
            if (entryStat.isDirectory() && (await isDirectoryLockedByLiveRuntime(entryPath))) {
              continue;
            }
            await recordCandidate('stale-mihomo', entryPath, entryStat);
          }
        }
      }
    }
  }

  // Scan 3: os.tmpdir() entries owned by process.getuid?.() matching known Claude-VM temp prefixes
  const scanTmpDir = options.tmpDir ?? os.tmpdir();
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  let tmpEntries: string[] | null = null;
  if (options.tmpDir !== undefined) {
    try {
      const tmpRootStat = await fs.promises.lstat(scanTmpDir);
      if (tmpRootStat.isSymbolicLink()) {
        skippedSymlinks.push(redactHostHome(scanTmpDir, effectiveHomeDir));
      } else if (tmpRootStat.isDirectory()) {
        tmpEntries = (await fs.promises.readdir(scanTmpDir)).sort();
      }
    } catch {
      tmpEntries = null;
    }
  } else {
    try {
      tmpEntries = (await fs.promises.readdir(scanTmpDir)).sort();
    } catch {
      tmpEntries = null;
    }
  }

  if (tmpEntries !== null) {
    for (const entry of tmpEntries) {
      if (!TMP_PRUNE_PREFIXES.some((prefix) => entry.startsWith(prefix))) {
        continue;
      }
      const entryPath = path.join(scanTmpDir, entry);
      let entryStat: fs.Stats;
      try {
        entryStat = await fs.promises.lstat(entryPath);
      } catch {
        continue;
      }
      if (currentUid !== undefined && entryStat.uid !== currentUid) {
        continue;
      }
      if (entryStat.isSymbolicLink()) {
        skippedSymlinks.push(redactHostHome(entryPath, effectiveHomeDir));
        continue;
      }
      if (!entryStat.isDirectory() && !entryStat.isFile()) {
        continue;
      }
      if (await isTempEntryActive(entryPath, entry, entryStat, env)) {
        continue;
      }
      await recordCandidate('stale-temp', entryPath, entryStat);
    }
  }

  // Scan 4: Optional Electron Partitions dir adjacent to <dataDir>
  // Never touches Cookies, Local Storage, IndexedDB, state.json, or secrets.enc.json!
  if (includeBrowserCache) {
    const resolvedDataDir = path.resolve(dataDir);
    const parentDir = path.dirname(resolvedDataDir);
    const rootDir = path.parse(resolvedDataDir).root;
    const electronAppLocked =
      parentDir !== resolvedDataDir &&
      parentDir !== rootDir &&
      (await hasLiveElectronSingletonLock(parentDir));
    if (parentDir !== resolvedDataDir && parentDir !== rootDir && !electronAppLocked) {
      const partitionsDir = path.join(parentDir, 'Partitions');
      let partitionsStat: fs.Stats | null = null;
      try {
        partitionsStat = await fs.promises.lstat(partitionsDir);
      } catch {
        partitionsStat = null;
      }

      if (partitionsStat !== null) {
        if (partitionsStat.isSymbolicLink()) {
          skippedSymlinks.push(redactHostHome(partitionsDir, effectiveHomeDir));
        } else if (partitionsStat.isDirectory()) {
          const partEntries = (await fs.promises.readdir(partitionsDir)).sort();
          for (const partEntry of partEntries) {
            if (!partEntry.startsWith(ELECTRON_PARTITION_PREFIX)) continue;
            const partitionProfileId = partEntry.slice(ELECTRON_PARTITION_PREFIX.length);
            if (!partitionProfileId) continue;

            const partPath = path.join(partitionsDir, partEntry);
            let partStat: fs.Stats;
            try {
              partStat = await fs.promises.lstat(partPath);
            } catch {
              continue;
            }
            if (partStat.isSymbolicLink()) {
              skippedSymlinks.push(redactHostHome(partPath, effectiveHomeDir));
              continue;
            }
            if (!partStat.isDirectory()) continue;
            if (await isDirectoryLockedByLiveRuntime(partPath)) continue;

            if (!knownProfileIds.has(partitionProfileId)) {
              // Orphaned partition of a deleted profile
              await recordCandidate('orphaned-partition', partPath, partStat);
            } else {
              // Stopped profile: ONLY regenerable Chromium cache subdirectories
              for (const cacheSubdir of REGENERABLE_BROWSER_CACHE_SUBDIRS) {
                const cachePath = path.join(partPath, cacheSubdir);
                let cacheStat: fs.Stats;
                try {
                  cacheStat = await fs.promises.lstat(cachePath);
                } catch {
                  continue;
                }
                if (cacheStat.isSymbolicLink()) {
                  skippedSymlinks.push(redactHostHome(cachePath, effectiveHomeDir));
                  continue;
                }
                if (cacheStat.isDirectory() || cacheStat.isFile()) {
                  await recordCandidate('browser-cache', cachePath, cacheStat);
                }
              }
            }
          }
        }
      }
    }
  }

  const reportItems: PruneReportItem[] = [];
  let prunedCount = 0;
  let reclaimedBytes = 0;

  for (const candidate of candidates) {
    if (dryRun) {
      reclaimedBytes += candidate.bytes;
      reportItems.push({
        category: candidate.category,
        path: candidate.displayPath,
        kind: candidate.kind,
        bytes: candidate.bytes,
        pruned: false,
      });
      continue;
    }

    // Re-check lstat immediately prior to deletion to prevent TOCTOU symlink swaps
    let preDeleteStat: fs.Stats;
    try {
      preDeleteStat = await fs.promises.lstat(candidate.rawPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        continue;
      }
      return failReport(
        `Unable to stat "${candidate.displayPath}" before deletion: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (preDeleteStat.isSymbolicLink()) {
      skippedSymlinks.push(candidate.displayPath);
      continue;
    }

    try {
      if (preDeleteStat.isDirectory()) {
        await fs.promises.rm(candidate.rawPath, { recursive: true, force: false });
      } else {
        await fs.promises.unlink(candidate.rawPath);
      }
      prunedCount += 1;
      reclaimedBytes += candidate.bytes;
      reportItems.push({
        category: candidate.category,
        path: candidate.displayPath,
        kind: candidate.kind,
        bytes: candidate.bytes,
        pruned: true,
      });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        continue;
      }
      return failReport(
        `Failed to remove "${candidate.displayPath}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return {
    ok: true,
    dryRun,
    dataDir: displayDataDir,
    includeBrowserCache,
    prunedCount,
    reclaimedBytes,
    items: reportItems,
    ...(skippedSymlinks.length > 0 ? { skippedSymlinks } : {}),
  };
}

async function handlePruneCommand(
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm prune [--dry-run] [--yes] [--include-browser-cache] [--data-dir <path>] [--json]\n';
  if (args.positionals.length > 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unexpected argument "${args.positionals[0]}".\n${usageLine}`,
    };
  }
  if (args.dryRun && args.yes) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Cannot combine --dry-run and --yes.\n${usageLine}`,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const dryRun = !args.yes;
  const report = await runPrune({
    ...options,
    dataDir: args.dataDir ?? options.dataDir,
    dryRun,
    includeBrowserCache: args.includeBrowserCache,
  });

  if (!report.ok) {
    if (args.json) {
      return {
        exitCode: 1,
        stdout: redactHostHome(`${JSON.stringify(report, null, 2)}\n`, effectiveHomeDir),
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: redactHostHome(`${report.error ?? 'Prune failed.'}\n`, effectiveHomeDir),
    };
  }

  if (args.json) {
    return {
      exitCode: 0,
      stdout: redactHostHome(`${JSON.stringify(report, null, 2)}\n`, effectiveHomeDir),
      stderr: '',
    };
  }

  const modeBanner = report.dryRun ? 'DRY RUN (no files deleted)' : 'EXECUTED';
  const bytesLabel = report.dryRun ? 'Reclaimable' : 'Reclaimed';
  const lines: string[] = [
    `Claude-VM Storage & Cache Prune — ${modeBanner}`,
    `Data Dir:      ${report.dataDir}`,
    `Browser Cache: ${report.includeBrowserCache ? 'included' : 'excluded (pass --include-browser-cache to include)'}`,
    `Items Found:   ${report.items.length}`,
    `Pruned Count:  ${report.prunedCount}`,
    `${bytesLabel}:   ${formatByteSize(report.reclaimedBytes)}`,
  ];

  if (report.items.length === 0) {
    lines.push('', 'Storage is clean — no orphaned runtimes or stale cache artifacts found.');
  } else {
    lines.push('');
    for (const item of report.items) {
      const actionTag = item.pruned ? 'PRUNED' : 'DRY-RUN';
      lines.push(`[${actionTag}] (${item.category}) ${item.path} — ${formatByteSize(item.bytes)}`);
    }
    if (report.dryRun) {
      lines.push('', 'Pass "--yes" to permanently delete the items listed above.');
    }
  }

  if (report.skippedSymlinks && report.skippedSymlinks.length > 0) {
    lines.push('', 'Skipped Symbolic Links (never followed):');
    for (const sym of report.skippedSymlinks) {
      lines.push(`  ! ${sym}`);
    }
  }

  return {
    exitCode: 0,
    stdout: redactHostHome(`${lines.join('\n')}\n`, effectiveHomeDir),
    stderr: '',
  };
}

// ---------------------------------------------------------------------------
// Host Proxy Reachability, Translator Core & Clean-Room Guest Execution
// (`claude-vm translate`, `claude-vm ask`, `claude-vm shell`, `claude-vm exec`)
// ---------------------------------------------------------------------------

const DEFAULT_CLI_LIMA_VM_NAME = 'claudedeck-base';
const DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS = 1500;
const DEFAULT_GUEST_EXEC_TIMEOUT_MS = 180_000;
const SAFE_CLI_VM_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;
const SAFE_CLI_PROFILE_ID_REGEX = /^[0-9a-fA-F-]{8,64}$/;
const SAFE_CLI_GUEST_USER_REGEX = /^[a-z][a-z0-9_]{2,23}$/;
const SAFE_CLI_GUEST_HOME_REGEX = /^\/home\/[a-zA-Z][a-zA-Z0-9._-]{0,62}$/;
const SAFE_CLI_NETNS_REGEX = /^cd_prof_[0-9a-fA-F]{8}$/;

const GUEST_NAMESPACE_EXEC_SCRIPT = [
  'set -euo pipefail',
  'PROFILE_ID="$1"',
  'NETNS_NAME="$2"',
  'WRAPPER_PATH="$3"',
  'WS_USER="$4"',
  'WS_HOME="$5"',
  'TZ_IANA="$6"',
  'POSIX_LOCALE="$7"',
  'PROXY_HTTP_URL="$8"',
  'PROXY_SOCKS_URL="$9"',
  'shift 9',
  'if [[ "${1:-}" == "--" ]]; then shift; fi',
  'if [[ "$#" -eq 0 ]]; then',
  '  echo "Error: Missing command to execute inside isolated profile namespace." >&2',
  '  exit 2',
  'fi',
  'if [[ ! -x "${WRAPPER_PATH}" ]]; then',
  '  echo "Error: Isolated profile clean-room wrapper not found (${WRAPPER_PATH}); start the profile first." >&2',
  '  exit 1',
  'fi',
  'NS_PID_FILE="/run/claudedeck/${PROFILE_ID}/namespace.pid"',
  'if [[ ! -f "${NS_PID_FILE}" && -f "/var/lib/claudedeck/${PROFILE_ID}/namespace.pid" ]]; then',
  '  NS_PID_FILE="/var/lib/claudedeck/${PROFILE_ID}/namespace.pid"',
  'fi',
  'if [[ ! -f "${NS_PID_FILE}" ]]; then',
  '  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2',
  '  exit 1',
  'fi',
  'PARENT_PID="$(cat "${NS_PID_FILE}" 2>/dev/null || true)"',
  'CHILD_PID=""',
  'if [[ "${PARENT_PID}" =~ ^[0-9]+$ ]]; then',
  '  CHILD_PID="$(ps -o pid= --ppid "${PARENT_PID}" 2>/dev/null | awk \'NR==1{print $1}\' || true)"',
  'fi',
  'if [[ ! "${CHILD_PID}" =~ ^[0-9]+$ ]] || ! kill -0 "${CHILD_PID}" 2>/dev/null; then',
  '  echo "Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace." >&2',
  '  exit 1',
  'fi',
  'EXPECTED_NETNS="$(stat -Lc \'%d:%i\' "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"',
  'TARGET_NETNS="$(stat -Lc \'%d:%i\' "/proc/${CHILD_PID}/ns/net" 2>/dev/null || true)"',
  'if [[ -z "${EXPECTED_NETNS}" || "${EXPECTED_NETNS}" != "${TARGET_NETNS}" ]]; then',
  '  echo "Error: Isolated profile namespace netns verification failed; refusing fail-open execution in root namespace." >&2',
  '  exit 1',
  'fi',
  'CLEAN_PATH="/usr/local/libexec/desktop-helpers:${WS_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"',
  'exec nsenter --target "${CHILD_PID}" --ipc --mount --uts --net --pid -- \\',
  '  runuser -u "${WS_USER}" -- env -i \\',
  '    HOME="${WS_HOME}" \\',
  '    USER="${WS_USER}" \\',
  '    LOGNAME="${WS_USER}" \\',
  '    SHELL="/bin/bash" \\',
  '    TERM="xterm-256color" \\',
  '    PATH="${CLEAN_PATH}" \\',
  '    TZ="${TZ_IANA}" \\',
  '    LANG="${POSIX_LOCALE}" \\',
  '    LC_ALL="${POSIX_LOCALE}" \\',
  '    HTTP_PROXY="${PROXY_HTTP_URL}" \\',
  '    HTTPS_PROXY="${PROXY_HTTP_URL}" \\',
  '    ALL_PROXY="${PROXY_SOCKS_URL}" \\',
  '    http_proxy="${PROXY_HTTP_URL}" \\',
  '    https_proxy="${PROXY_HTTP_URL}" \\',
  '    all_proxy="${PROXY_SOCKS_URL}" \\',
  '    NO_PROXY="127.0.0.1,localhost" \\',
  '    no_proxy="127.0.0.1,localhost" \\',
  '    bash -c \'START_DIR="${HOME}/workspace"; if [[ ! -L "${START_DIR}" ]]; then mkdir -p "${START_DIR}" 2>/dev/null || true; fi; if [[ -d /workspace/projects ]]; then shopt -s nullglob; proj_dirs=(); for entry in /workspace/projects/*; do if [[ -d "${entry}" && ! -L "${entry}" ]]; then proj_dirs+=("${entry}"); fi; done; shopt -u nullglob; if (( ${#proj_dirs[@]} == 1 )); then START_DIR="${proj_dirs[0]}"; elif (( ${#proj_dirs[@]} >= 2 )); then START_DIR="/workspace/projects"; fi; fi; cd -- "${START_DIR}" && exec "$@"\' -- "$@"',
].join('\n');

function defaultProbeTcpPortReachable(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    let settled = false;
    const finish = (reachable: boolean): void => {
      if (settled) return;
      settled = true;
      sock.removeAllListeners();
      sock.destroy();
      resolve(reachable);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once('connect', () => finish(true));
    sock.once('error', () => finish(false));
  });
}

function resolveCliLimaDirectories(
  options: CliRunOptions,
  platform: NodeJS.Platform,
): { rootDir: string; limaHome: string } {
  if (options.limaHomeDir && options.limaHomeDir.trim().length > 0) {
    const resolved = path.resolve(options.limaHomeDir.trim());
    const baseName = path.basename(resolved).toLowerCase();
    if (baseName === 'lima') {
      return {
        rootDir: path.dirname(resolved),
        limaHome: resolved,
      };
    }
    return {
      rootDir: resolved,
      limaHome: path.join(resolved, 'lima'),
    };
  }
  if (platform === 'darwin') {
    const uid = typeof process.getuid === 'function' ? String(process.getuid()) : 'user';
    const rootDir = `/Users/Shared/.claude-vm-lima-${uid}`;
    return {
      rootDir,
      limaHome: path.join(rootDir, 'lima'),
    };
  }
  const dirName =
    typeof process.getuid === 'function'
      ? `claudedeck-lima-home-${String(process.getuid())}`
      : 'claudedeck-lima-home';
  const rootDir = path.join(options.tmpDir ?? os.tmpdir(), dirName);
  return {
    rootDir,
    limaHome: path.join(rootDir, 'lima'),
  };
}

async function prepareCliLimaDirectories(
  options: CliRunOptions,
  platform: NodeJS.Platform,
): Promise<{ rootDir: string; limaHome: string }> {
  const { rootDir, limaHome } = resolveCliLimaDirectories(options, platform);
  const tmpDir = path.join(rootDir, 'tmp');
  const ensureSafeOwnedLimaDir = async (dirPath: string, label: string): Promise<void> => {
    await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });
    const st = await fs.promises.lstat(dirPath);
    if (
      st.isSymbolicLink() ||
      !st.isDirectory() ||
      (typeof process.getuid === 'function' && st.uid !== process.getuid())
    ) {
      throw new Error(
        `Security violation: ${label} is a symbolic link, non-directory, or owned by another user.`,
      );
    }
    await fs.promises.chmod(dirPath, 0o700);
  };
  await ensureSafeOwnedLimaDir(rootDir, 'Lima root directory');
  await ensureSafeOwnedLimaDir(limaHome, 'Lima home directory');
  await ensureSafeOwnedLimaDir(tmpDir, 'Lima scratch tmp directory');
  return { rootDir, limaHome };
}

async function buildCleanLimaHostEnv(params: {
  options: CliRunOptions;
  platform: NodeJS.Platform;
  effectiveHomeDir: string;
  profile: Profile;
  dataDir?: string;
}): Promise<{ limaEnv: Record<string, string>; limaHome: string }> {
  const { rootDir, limaHome } = await prepareCliLimaDirectories(params.options, params.platform);
  const candidateTz =
    params.profile.geo.resolvedTimezone && isValidIanaTimezone(params.profile.geo.resolvedTimezone)
      ? params.profile.geo.resolvedTimezone
      : 'UTC';
  const candidateLocale = isAllowedPosixLocaleForMode(params.profile.geo.resolvedLocale, 'en_US')
    ? params.profile.geo.resolvedLocale
    : 'en_US.UTF-8';

  const effectiveDataDir =
    params.dataDir ??
    resolveDataDir({
      dataDir: params.options.dataDir,
      env: params.options.env,
      platform: params.platform,
      homeDir: params.effectiveHomeDir,
    });
  const managedLimaBinDirs = resolveSafeManagedLimaBinDirs(effectiveDataDir, params.platform);

  const baseEnv = buildIsolatedHostToolEnv({
    scratchHomeDir: rootDir,
    tz: candidateTz,
    posixLocale: candidateLocale,
    platform: params.platform,
    ...(managedLimaBinDirs.length > 0 ? { extraPathDirs: managedLimaBinDirs } : {}),
  });
  const limaEnv: Record<string, string> = {
    ...baseEnv,
    LIMA_HOME: limaHome,
  };
  const hostUsername = getSafeHostUsername();
  assertZeroHostEnvLeak(limaEnv, {
    hostHomeDir: params.effectiveHomeDir,
    hostUsername,
    allowedScratchDirs: [rootDir, limaHome, ...managedLimaBinDirs],
  });
  return { limaEnv, limaHome };
}

function assertSafeCliGuestTargets(
  profile: Profile,
  vmName: string,
): { safeProfileId: string; safeVmName: string } {
  const safeProfileId = profile.id.trim();
  if (!SAFE_CLI_PROFILE_ID_REGEX.test(safeProfileId)) {
    throw new Error(`Invalid profile UUID "${profile.id}".`);
  }
  const safeVmName = vmName.trim();
  if (!SAFE_CLI_VM_NAME_REGEX.test(safeVmName)) {
    throw new Error(`Invalid Lima VM name "${vmName}".`);
  }
  return { safeProfileId, safeVmName };
}

function resolveLimactlBinaryOrFail(
  options: CliRunOptions,
  platform: NodeJS.Platform,
  hasInjectedRunner: boolean,
  dataDir?: string,
): string {
  if (options.limactlPath && options.limactlPath.trim().length > 0) {
    const trimmed = options.limactlPath.trim();
    if (trimmed.startsWith('-') || trimmed.includes('\0') || trimmed.includes('\n')) {
      throw new Error('Invalid limactl binary path.');
    }
    return trimmed;
  }
  const effectiveDataDir =
    dataDir ??
    resolveDataDir({
      dataDir: options.dataDir,
      env: options.env,
      platform,
      homeDir: options.homeDir,
    });
  const managedLimaBinDirs = resolveSafeManagedLimaBinDirs(effectiveDataDir, platform);
  const detected = detectLimactlBinary({ platform, extraBinDirs: managedLimaBinDirs });
  if (detected) {
    return detected;
  }
  if (hasInjectedRunner) {
    return platform === 'win32' ? 'limactl.exe' : 'limactl';
  }
  throw new Error(
    'limactl binary not found in managed <dataDir>/lima/bin or standard safe paths (/opt/homebrew/bin, /usr/local/bin, /usr/bin). Install Lima before running guest shell/exec/ask commands.',
  );
}

function isLoopback11434OllamaEngine(engine: string, settings: TranslationSettings): boolean {
  if (engine.trim().toLowerCase() !== 'ollama') {
    return false;
  }
  if (!settings.allowLocalOllama) {
    return false;
  }
  const rawHost = settings.ollamaApiHost.trim() || 'http://127.0.0.1:11434/v1';
  try {
    const parsed = new URL(rawHost);
    if (parsed.protocol !== 'http:') {
      return false;
    }
    const hostname = parsed.hostname.toLowerCase();
    if (hostname !== '127.0.0.1' && hostname !== 'localhost') {
      return false;
    }
    const port = parsed.port ? Number(parsed.port) : 80;
    return port === 11434;
  } catch {
    return false;
  }
}

async function verifyProfileProxyReadyFailClosed(params: {
  profile: Profile;
  state: CliDeckState;
  proxyHost: string;
  probeTimeoutMs: number;
  bypassTcpProbeForLoopbackOllama?: boolean;
  options: CliRunOptions;
}): Promise<{ ok: true; reachable: boolean } | { ok: false; error: string }> {
  const { profile, state, proxyHost, probeTimeoutMs, options } = params;
  const boundProxy = describeBoundProxy(profile, state);

  if (!boundProxy.bound || profile.proxy.targetId === null) {
    return {
      ok: false,
      error: `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) has no bound proxy node or chain. Direct host or guest network egress is forbidden.`,
    };
  }
  if (boundProxy.missingTarget) {
    return {
      ok: false,
      error: `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}". Re-bind a valid proxy first.`,
    };
  }
  if (!Number.isInteger(profile.proxy.dedicatedMixedPort) || profile.proxy.dedicatedMixedPort <= 0) {
    return {
      ok: false,
      error: `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) does not have a valid dedicatedMixedPort.`,
    };
  }

  const probeFn = options.probeProxyPortFn ?? defaultProbeTcpPortReachable;
  if (params.bypassTcpProbeForLoopbackOllama) {
    const reachable = await probeFn(proxyHost, profile.proxy.dedicatedMixedPort, probeTimeoutMs);
    return { ok: true, reachable };
  }

  const reachable = await probeFn(proxyHost, profile.proxy.dedicatedMixedPort, probeTimeoutMs);
  if (!reachable) {
    return {
      ok: false,
      error: `Fail-closed: Dedicated proxy listener ${proxyHost}:${profile.proxy.dedicatedMixedPort} for profile "${profile.name}" (${profile.id.slice(0, 8)}) is unreachable. Start the profile proxy before running this command.`,
    };
  }

  return { ok: true, reachable: true };
}

function readOptionalHostTranslatorEnvKey(
  env: NodeJS.ProcessEnv,
  primaryKey: string,
): string | undefined {
  const raw = env[primaryKey];
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function scrubTranslatorSecretsFromError(
  rawMessage: string,
  secrets: ReadonlyArray<string | undefined>,
  effectiveHomeDir: string,
  mounts: readonly Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>[] = [],
): string {
  let out = rawMessage;
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      out = out.split(secret).join('<redacted-secret>');
    }
  }
  return redactHostPaths(out, effectiveHomeDir, mounts);
}

async function createCliTranslatorRuntime(params: {
  profile: Profile;
  settings: TranslationSettings;
  proxyHost: string;
  proxyReachable: boolean;
  effectiveEngine: string;
  direction: TranslationDirection;
  timeoutMs?: number;
  effectiveHomeDir: string;
  platform: NodeJS.Platform;
  options: CliRunOptions;
}) {
  const env = params.options.env ?? process.env;
  const deepseekApiKey = readOptionalHostTranslatorEnvKey(env, 'CLAUDE_VM_DEEPSEEK_API_KEY');
  const deeplApiKey = readOptionalHostTranslatorEnvKey(env, 'CLAUDE_VM_DEEPL_API_KEY');
  const azureApiKey = readOptionalHostTranslatorEnvKey(env, 'CLAUDE_VM_AZURE_API_KEY');
  const ollamaApiKey = readOptionalHostTranslatorEnvKey(env, 'CLAUDE_VM_OLLAMA_API_KEY');

  const loadedCore = await loadTranslatorCoreModule({
    externalCorePath: params.settings.externalCorePath ?? undefined,
    homeDir: params.effectiveHomeDir,
    env: params.options.env,
    platform: params.platform,
  });

  const parsedGlossary = loadedCore.exports.parseGlossary(params.settings.glossaryText);
  const translatorConfig: TranslatorCoreConfig = {
    defaultEngine: params.effectiveEngine,
    targetLang: params.direction === 'input' ? 'en' : 'zh-CN',
    deepseekApiHost: params.settings.deepseekApiHost,
    deepseekModel: params.settings.deepseekModel,
    deepseekCustomPrompt: params.settings.deepseekCustomPrompt,
    ...(deepseekApiKey !== undefined ? { deepseekApiKey } : {}),
    ollamaApiHost: params.settings.ollamaApiHost,
    ollamaModel: params.settings.ollamaModel,
    ...(ollamaApiKey !== undefined ? { ollamaApiKey } : {}),
    azureRegion: params.settings.azureRegion,
    azureMonthlyCharLimit: params.settings.azureMonthlyCharLimit,
    ...(azureApiKey !== undefined ? { azureApiKey } : {}),
    deeplApiHost: params.settings.deeplApiHost,
    ...(deeplApiKey !== undefined ? { deeplApiKey } : {}),
    dailyUsageEnabled: params.settings.dailyUsageEnabled,
    dailyCharLimit: params.settings.dailyCharLimit,
    dailyTokenLimit: params.settings.dailyTokenLimit,
    glossary: parsedGlossary.entries,
  };

  const proxyFetch: FetchLike =
    params.options.translatorFetchOverride ??
    createProfileProxyFetch({
      getMixedPort: () => (params.proxyReachable ? params.profile.proxy.dedicatedMixedPort : null),
      proxyHost: params.proxyHost,
      allowLocalOllama: params.settings.allowLocalOllama,
      ollamaApiHost: params.settings.ollamaApiHost,
      ...(params.timeoutMs !== undefined ? { requestTimeoutMs: params.timeoutMs } : {}),
      allowPrivateTestUpstream: params.options.allowPrivateTestUpstream,
      ca: params.options.translatorTlsCa,
    });

  const core = loadedCore.createTranslatorCore({
    fetch: proxyFetch,
    requireProxyFetch: true,
    getConfig: () => translatorConfig,
    ...(params.timeoutMs !== undefined
      ? { requestTimeoutMs: params.timeoutMs, aiTimeoutMs: params.timeoutMs }
      : {}),
  });

  return {
    core,
    coreSource: loadedCore.source,
    secretsToScrub: [deepseekApiKey, deeplApiKey, azureApiKey, ollamaApiKey] as const,
  };
}

async function runHostChildExecFile(
  binary: string,
  args: readonly string[],
  execOpts: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    timeout: number;
    windowsHide: boolean;
  },
  execFileOverride?: CliExecFileFn,
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  if (execFileOverride) {
    const res = await execFileOverride(binary, args, execOpts);
    return {
      stdout: res.stdout,
      stderr: res.stderr,
      exitCode: res.exitCode ?? 0,
    };
  }
  return new Promise((resolve, reject) => {
    execFile(
      binary,
      [...args],
      {
        ...execOpts,
        maxBuffer: 16 * 1024 * 1024,
      },
      (err, stdout, stderr) => {
        const outStr = typeof stdout === 'string' ? stdout : String(stdout ?? '');
        const errStr = typeof stderr === 'string' ? stderr : String(stderr ?? '');
        if (!err) {
          resolve({ stdout: outStr, stderr: errStr, exitCode: 0 });
          return;
        }
        const execErr = err as NodeJS.ErrnoException & {
          code?: string | number;
          killed?: boolean;
          signal?: NodeJS.Signals | null;
        };
        if (typeof execErr.code === 'number') {
          resolve({ stdout: outStr, stderr: errStr, exitCode: execErr.code });
          return;
        }
        reject(err);
      },
    );
  });
}

async function runHostInteractiveSpawn(
  binary: string,
  args: readonly string[],
  spawnOpts: {
    cwd: string;
    env: Record<string, string>;
    shell: false;
    stdio: 'inherit';
    windowsHide: boolean;
  },
  spawnOverride?: CliSpawnInteractiveFn,
): Promise<{ exitCode: number }> {
  if (spawnOverride) {
    return spawnOverride(binary, args, spawnOpts);
  }
  return new Promise((resolve, reject) => {
    const child = spawn(binary, [...args], spawnOpts);
    child.once('error', reject);
    child.once('close', (code, signal) => {
      if (typeof code === 'number') {
        resolve({ exitCode: code });
        return;
      }
      resolve({ exitCode: signal ? 1 : 0 });
    });
  });
}

async function handleTranslateCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm translate <profileIdOrName> [--direction input|output] [--engine <engine>] [--json] -- <text...>\n';
  const selector = args.preDoubleDashPositionals[0];
  const textTokens = [...args.preDoubleDashPositionals.slice(1), ...args.passthroughArgs];
  const rawText = textTokens.join(' ');

  if (!selector || textTokens.length === 0 || rawText.trim().length === 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const settings = state.translationSettings ?? TranslationSettingsSchema.parse({});
  const direction: TranslationDirection =
    args.direction ?? (/[\u3400-\u9fff]/u.test(rawText) ? 'input' : 'output');
  const effectiveEngine = (args.engine ?? settings.engine ?? 'google').trim();
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  const probeTimeoutMs = Math.min(
    Math.max(args.timeoutMs ?? DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS, 100),
    10_000,
  );
  const bypassForOllama = isLoopback11434OllamaEngine(effectiveEngine, settings);
  const proxyGate = await verifyProfileProxyReadyFailClosed({
    profile,
    state,
    proxyHost,
    probeTimeoutMs,
    bypassTcpProbeForLoopbackOllama: bypassForOllama,
    options,
  });

  if (!proxyGate.ok) {
    const safeErr = redactHostPaths(proxyGate.error, effectiveHomeDir, profile.authorizedMounts);
    if (args.json) {
      const failReport: CliTranslateReport = {
        ok: false,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        direction,
        engine: effectiveEngine,
        originalText: rawText,
        text: rawText,
        translated: false,
        skipped: false,
        protectedCount: 0,
        warnings: [],
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }

  let secretsToScrub: ReadonlyArray<string | undefined> = [];
  try {
    const runtime = await createCliTranslatorRuntime({
      profile,
      settings,
      proxyHost,
      proxyReachable: proxyGate.reachable,
      effectiveEngine,
      direction,
      timeoutMs: args.timeoutMs,
      effectiveHomeDir,
      platform,
      options,
    });
    secretsToScrub = runtime.secretsToScrub;

    const richRes = await runtime.core.translateRichText(rawText, {
      direction,
      engine: effectiveEngine,
      protectCode: true,
    });

    const report: CliTranslateReport = {
      ok: true,
      profileId: profile.id,
      profileName: profile.name,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      direction,
      engine: richRes.engine === 'none' ? effectiveEngine : richRes.engine,
      coreSource: runtime.coreSource,
      originalText: rawText,
      text: richRes.text,
      translated: richRes.translated,
      skipped: richRes.skipped,
      protectedCount: richRes.protectedCount,
      warnings: (richRes.warnings ?? []).map((w) => ({
        engine: w.engine,
        error: scrubTranslatorSecretsFromError(
          w.error,
          secretsToScrub,
          effectiveHomeDir,
          profile.authorizedMounts,
        ),
      })),
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const formattedText = richRes.text.endsWith('\n') ? richRes.text : `${richRes.text}\n`;
    return {
      exitCode: 0,
      stdout: formattedText,
      stderr: '',
    };
  } catch (err) {
    const safeErr = scrubTranslatorSecretsFromError(
      err instanceof Error ? err.message : String(err),
      secretsToScrub,
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliTranslateReport = {
        ok: false,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        direction,
        engine: effectiveEngine,
        originalText: rawText,
        text: rawText,
        translated: false,
        skipped: false,
        protectedCount: 0,
        warnings: [],
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }
}

async function handleAskCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm ask <profileIdOrName> [--engine <engine>] [--no-translate-input] [--no-translate-output] [--bilingual] [--json] -- <prompt...>\n';
  const selector = args.preDoubleDashPositionals[0];
  const promptTokens = [...args.preDoubleDashPositionals.slice(1), ...args.passthroughArgs];
  const originalPrompt = promptTokens.join(' ');

  if (!selector || promptTokens.length === 0 || originalPrompt.trim().length === 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const settings = state.translationSettings ?? TranslationSettingsSchema.parse({});
  const effectiveEngine = (args.engine ?? settings.engine ?? 'google').trim();
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  const emitAskFailure = (rawError: string, secrets: ReadonlyArray<string | undefined> = []): CliCommandResult => {
    const safeErr = scrubTranslatorSecretsFromError(
      rawError,
      secrets,
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliAskReport = {
        ok: false,
        exitCode: 1,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        engine: effectiveEngine,
        bilingual: args.bilingual,
        inputTranslated: false,
        outputTranslated: false,
        originalPrompt,
        effectivePrompt: originalPrompt,
        rawOutput: '',
        translatedOutput: null,
        output: '',
        stderr: '',
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  };

  // Strictly enforce fail-closed TCP reachability on 127.0.0.1:<dedicatedMixedPort> before touching guest VM!
  const probeTimeoutMs = Math.min(
    Math.max(args.timeoutMs ?? DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS, 100),
    10_000,
  );
  const proxyGate = await verifyProfileProxyReadyFailClosed({
    profile,
    state,
    proxyHost,
    probeTimeoutMs,
    bypassTcpProbeForLoopbackOllama: false,
    options,
  });
  if (!proxyGate.ok) {
    return emitAskFailure(proxyGate.error);
  }

  let secretsToScrub: ReadonlyArray<string | undefined> = [];
  try {
    const needTranslator = !args.noTranslateInput || !args.noTranslateOutput;
    const translatorRuntime = needTranslator
      ? await createCliTranslatorRuntime({
          profile,
          settings,
          proxyHost,
          proxyReachable: true,
          effectiveEngine,
          direction: 'output',
          timeoutMs: args.timeoutMs,
          effectiveHomeDir,
          platform,
          options,
        })
      : null;
    if (translatorRuntime) {
      secretsToScrub = translatorRuntime.secretsToScrub;
    }

    // 1. Host-side input translation (zh -> en), preserving fenced/inline code, paths, flags, $ENV & ANSI
    let effectivePrompt = originalPrompt;
    let inputTranslated = false;
    if (!args.noTranslateInput && translatorRuntime) {
      const inRes = await translatorRuntime.core.translateRichText(originalPrompt, {
        direction: 'input',
        engine: effectiveEngine,
        protectCode: true,
      });
      effectivePrompt = inRes.text;
      inputTranslated = inRes.translated;
    }

    // 2. Non-interactive `claude -p -- <effectivePrompt>` inside isolated profile namespace (`shell: false`, zero translation keys!)
    const vmName = options.limaVmName ?? DEFAULT_CLI_LIMA_VM_NAME;
    const { safeProfileId, safeVmName } = assertSafeCliGuestTargets(profile, vmName);
    const hasInjectedGuestRunner =
      options.execGuestClaudeImpl !== undefined || options.execFileImpl !== undefined;
    const limactlBin = resolveLimactlBinaryOrFail(
      options,
      platform,
      hasInjectedGuestRunner,
      state.dataDir,
    );
    const { limaEnv } = await buildCleanLimaHostEnv({
      options,
      platform,
      effectiveHomeDir,
      profile,
      dataDir: state.dataDir,
    });
    const wrapperPath = `/var/lib/claudedeck/${safeProfileId}/bin/claudedeck-code-shell`;
    const guestArgs: readonly string[] = [
      'shell',
      '--workdir',
      '/',
      safeVmName,
      '--',
      'sudo',
      '-n',
      wrapperPath,
      '-p',
      '--',
      effectivePrompt,
    ];
    const guestTimeoutMs = args.timeoutMs ?? DEFAULT_GUEST_EXEC_TIMEOUT_MS;

    let rawStdout: string;
    let rawStderr = '';
    let guestExitCode = 0;

    if (options.execGuestClaudeImpl) {
      const injectedOut = await options.execGuestClaudeImpl({
        profile,
        prompt: effectivePrompt,
        binary: limactlBin,
        args: guestArgs,
        env: limaEnv,
        timeoutMs: guestTimeoutMs,
      });
      if (typeof injectedOut === 'string') {
        rawStdout = injectedOut;
      } else {
        rawStdout = injectedOut.stdout;
        rawStderr = injectedOut.stderr ?? '';
        guestExitCode = injectedOut.exitCode ?? 0;
      }
    } else {
      const execRes = await runHostChildExecFile(
        limactlBin,
        guestArgs,
        {
          cwd: os.tmpdir(),
          env: limaEnv,
          shell: false,
          timeout: guestTimeoutMs,
          windowsHide: true,
        },
        options.execFileImpl,
      );
      rawStdout = execRes.stdout;
      rawStderr = execRes.stderr;
      guestExitCode = execRes.exitCode;
    }

    const safeRawOutput = redactHostPaths(rawStdout, effectiveHomeDir, profile.authorizedMounts);
    const safeStderr = redactHostPaths(rawStderr, effectiveHomeDir, profile.authorizedMounts);

    // 3. Host-side output translation (en -> zh-CN) unless --no-translate-output
    let translatedOutput: string | null = null;
    let outputTranslated = false;
    if (!args.noTranslateOutput && translatorRuntime && safeRawOutput.trim().length > 0) {
      const outRes = await translatorRuntime.core.translateRichText(safeRawOutput, {
        direction: 'output',
        engine: effectiveEngine,
        protectCode: true,
      });
      translatedOutput = outRes.text;
      outputTranslated = outRes.translated;
    }

    let finalOutput = safeRawOutput;
    if (
      args.bilingual &&
      translatedOutput !== null &&
      outputTranslated &&
      translatedOutput.trim() !== safeRawOutput.trim()
    ) {
      const rawTrimmed = safeRawOutput.replace(/\n+$/, '');
      const zhTrimmed = translatedOutput.replace(/\n+$/, '');
      finalOutput = `${rawTrimmed}\n\n--- [中文译文] ---\n${zhTrimmed}\n`;
    } else if (!args.noTranslateOutput && translatedOutput !== null) {
      finalOutput =
        safeRawOutput.endsWith('\n') && !translatedOutput.endsWith('\n')
          ? `${translatedOutput}\n`
          : translatedOutput;
    }

    const ok = guestExitCode === 0;
    const report: CliAskReport = {
      ok,
      exitCode: guestExitCode,
      profileId: profile.id,
      profileName: profile.name,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      engine: effectiveEngine,
      bilingual: args.bilingual,
      inputTranslated,
      outputTranslated,
      originalPrompt,
      effectivePrompt,
      rawOutput: safeRawOutput,
      translatedOutput,
      output: finalOutput,
      stderr: safeStderr,
      ...(!ok && safeStderr.trim().length > 0 ? { error: safeStderr.trim() } : {}),
    };

    if (args.json) {
      return {
        exitCode: guestExitCode,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const normalizedStdout =
      finalOutput.length > 0 && !finalOutput.endsWith('\n') ? `${finalOutput}\n` : finalOutput;
    const normalizedStderr =
      safeStderr.length > 0 && !safeStderr.endsWith('\n') ? `${safeStderr}\n` : safeStderr;

    return {
      exitCode: guestExitCode,
      stdout: normalizedStdout,
      stderr: normalizedStderr,
    };
  } catch (err) {
    return emitAskFailure(err instanceof Error ? err.message : String(err), secretsToScrub);
  }
}

async function handleShellCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const usageLine = 'Usage: claude-vm shell <profileIdOrName> [-- <claudeArgs...>]\n';
  const selector = args.preDoubleDashPositionals[0];
  if (!selector || args.preDoubleDashPositionals.length > 1) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir)}\n`,
    };
  }

  const probeTimeoutMs = Math.min(
    Math.max(args.timeoutMs ?? DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS, 100),
    10_000,
  );
  const proxyGate = await verifyProfileProxyReadyFailClosed({
    profile,
    state,
    proxyHost,
    probeTimeoutMs,
    options,
  });
  if (!proxyGate.ok) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${redactHostPaths(proxyGate.error, effectiveHomeDir, profile.authorizedMounts)}\n`,
    };
  }

  try {
    const vmName = options.limaVmName ?? DEFAULT_CLI_LIMA_VM_NAME;
    const { safeProfileId, safeVmName } = assertSafeCliGuestTargets(profile, vmName);
    const limactlBin = resolveLimactlBinaryOrFail(
      options,
      platform,
      options.spawnImpl !== undefined,
      state.dataDir,
    );
    const { limaEnv } = await buildCleanLimaHostEnv({
      options,
      platform,
      effectiveHomeDir,
      profile,
      dataDir: state.dataDir,
    });
    const wrapperPath = `/var/lib/claudedeck/${safeProfileId}/bin/claudedeck-code-shell`;
    const spawnArgs: readonly string[] = [
      'shell',
      '--workdir',
      '/',
      safeVmName,
      '--',
      'sudo',
      '-n',
      wrapperPath,
      ...args.passthroughArgs,
    ];

    const spawned = await runHostInteractiveSpawn(
      limactlBin,
      spawnArgs,
      {
        cwd: os.tmpdir(),
        env: limaEnv,
        shell: false,
        stdio: 'inherit',
        windowsHide: false,
      },
      options.spawnImpl,
    );

    return {
      exitCode: spawned.exitCode,
      stdout: '',
      stderr: '',
    };
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${redactHostPaths(err instanceof Error ? err.message : String(err), effectiveHomeDir, profile.authorizedMounts)}\n`,
    };
  }
}

async function handleExecCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const usageLine = 'Usage: claude-vm exec <profileIdOrName> [--json] -- <cmd> [args...]\n';
  const selector = args.preDoubleDashPositionals[0];
  if (!selector || (args.hadDoubleDash && args.preDoubleDashPositionals.length > 1)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const cmdTokens = args.hadDoubleDash
    ? args.passthroughArgs
    : args.preDoubleDashPositionals.slice(1);
  if (cmdTokens.length === 0 || !cmdTokens[0] || cmdTokens[0].trim().length === 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(err instanceof Error ? err.message : String(err), effectiveHomeDir);
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  const emitExecFailure = (rawError: string): CliCommandResult => {
    const safeErr = redactHostPaths(rawError, effectiveHomeDir, profile.authorizedMounts);
    if (args.json) {
      const failReport: CliExecReport = {
        ok: false,
        exitCode: 1,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        command: [...cmdTokens],
        stdout: '',
        stderr: '',
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  };

  const probeTimeoutMs = Math.min(
    Math.max(args.timeoutMs ?? DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS, 100),
    10_000,
  );
  const proxyGate = await verifyProfileProxyReadyFailClosed({
    profile,
    state,
    proxyHost,
    probeTimeoutMs,
    options,
  });
  if (!proxyGate.ok) {
    return emitExecFailure(proxyGate.error);
  }

  try {
    const vmName = options.limaVmName ?? DEFAULT_CLI_LIMA_VM_NAME;
    const { safeProfileId, safeVmName } = assertSafeCliGuestTargets(profile, vmName);
    const hasInjectedRunner =
      options.execFileImpl !== undefined || options.spawnImpl !== undefined;
    const limactlBin = resolveLimactlBinaryOrFail(
      options,
      platform,
      hasInjectedRunner,
      state.dataDir,
    );
    const { limaEnv } = await buildCleanLimaHostEnv({
      options,
      platform,
      effectiveHomeDir,
      profile,
      dataDir: state.dataDir,
    });

    const wrapperPath = `/var/lib/claudedeck/${safeProfileId}/bin/claudedeck-code-shell`;
    let execArgs: readonly string[];

    if (cmdTokens[0] === 'claude') {
      execArgs = [
        'shell',
        '--workdir',
        '/',
        safeVmName,
        '--',
        'sudo',
        '-n',
        wrapperPath,
        ...cmdTokens.slice(1),
      ];
    } else {
      const netAlloc = deriveProfileNetworkAllocation(profile.proxy.dedicatedMixedPort);
      const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
      const netnsName = `cd_prof_${shortId}`;
      if (!SAFE_CLI_NETNS_REGEX.test(netnsName)) {
        throw new Error(`Invalid derived netns name "${netnsName}".`);
      }
      const wsUser = profile.fingerprint.guestUsers.workspaceUser.trim();
      const wsHome = profile.fingerprint.guestUsers.workspaceHome.trim();
      if (!SAFE_CLI_GUEST_USER_REGEX.test(wsUser) || !SAFE_CLI_GUEST_HOME_REGEX.test(wsHome)) {
        throw new Error('Invalid guest workspace user or home directory in profile fingerprint.');
      }
      const guestTz =
        profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)
          ? profile.geo.resolvedTimezone
          : 'UTC';
      const guestLocale = isAllowedPosixLocaleForMode(
        profile.geo.resolvedLocale,
        profile.geo.localeMode,
      )
        ? profile.geo.resolvedLocale
        : 'en_US.UTF-8';
      const proxyHttpUrl = `http://${netAlloc.proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
      const proxySocksUrl = `socks5h://${netAlloc.proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;

      execArgs = [
        'shell',
        '--workdir',
        '/',
        safeVmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/bash',
        '-c',
        GUEST_NAMESPACE_EXEC_SCRIPT,
        'claudedeck-ns-exec',
        safeProfileId,
        netnsName,
        wrapperPath,
        wsUser,
        wsHome,
        guestTz,
        guestLocale,
        proxyHttpUrl,
        proxySocksUrl,
        '--',
        ...cmdTokens,
      ];
    }

    // Preserve untouched interactive PTY when invoked without --json via spawnImpl (or real TTY without execFileImpl)
    const useInteractiveSpawn =
      !args.json &&
      options.execFileImpl === undefined &&
      (options.spawnImpl !== undefined || Boolean(process.stdin.isTTY && process.stdout.isTTY));

    if (useInteractiveSpawn) {
      const spawned = await runHostInteractiveSpawn(
        limactlBin,
        execArgs,
        {
          cwd: os.tmpdir(),
          env: limaEnv,
          shell: false,
          stdio: 'inherit',
          windowsHide: false,
        },
        options.spawnImpl,
      );
      return {
        exitCode: spawned.exitCode,
        stdout: '',
        stderr: '',
      };
    }

    const execTimeoutMs = args.timeoutMs ?? DEFAULT_GUEST_EXEC_TIMEOUT_MS;
    const res = await runHostChildExecFile(
      limactlBin,
      execArgs,
      {
        cwd: os.tmpdir(),
        env: limaEnv,
        shell: false,
        timeout: execTimeoutMs,
        windowsHide: true,
      },
      options.execFileImpl,
    );

    const safeStdout = redactHostPaths(res.stdout, effectiveHomeDir, profile.authorizedMounts);
    const safeStderr = redactHostPaths(res.stderr, effectiveHomeDir, profile.authorizedMounts);

    if (args.json) {
      const report: CliExecReport = {
        ok: res.exitCode === 0,
        exitCode: res.exitCode,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        command: [...cmdTokens],
        stdout: safeStdout,
        stderr: safeStderr,
        ...(res.exitCode !== 0 && safeStderr.trim().length > 0
          ? { error: safeStderr.trim() }
          : {}),
      };
      return {
        exitCode: res.exitCode,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    return {
      exitCode: res.exitCode,
      stdout: safeStdout,
      stderr: safeStderr,
    };
  } catch (err) {
    return emitExecFailure(err instanceof Error ? err.message : String(err));
  }
}

// ---------------------------------------------------------------------------
// Operator Commands: File Exchange, Snapshots & Guest Package Upgrade
// (`claude-vm files`, `claude-vm pull`, `claude-vm push`, `claude-vm snapshot`, `claude-vm upgrade-guest`)
// ---------------------------------------------------------------------------

const SENSITIVE_HOME_REL_PATHS: readonly string[] = [
  '.ssh',
  '.gnupg',
  '.claude',
  '.claude.json',
  '.aws',
  '.kube',
  '.docker',
  '.netrc',
  '.npmrc',
  '.pypirc',
  '.git-credentials',
  '.bashrc',
  '.bash_profile',
  '.zshrc',
  '.zprofile',
  '.profile',
  path.join('.config', 'Claude'),
  path.join('.config', 'gcloud'),
  path.join('.config', 'gh'),
  path.join('Library', 'Keychains'),
];

const SENSITIVE_SYSTEM_ROOT_PATHS: readonly string[] = [
  '/etc',
  '/private/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/System',
  '/Library',
  'C:\\Windows',
];

function createCliRuntimeManager(
  state: CliDeckState,
  options: CliRunOptions,
  effectiveHomeDir: string,
  platform: NodeJS.Platform,
): ProfileRuntimeManager {
  if (options.runtimeManager) {
    return options.runtimeManager;
  }
  const managedLimaBinDirs = resolveSafeManagedLimaBinDirs(state.dataDir, platform);
  const limaHomeRoot =
    options.limaHomeDir && options.limaHomeDir.trim().length > 0
      ? resolveCliLimaDirectories(options, platform).rootDir
      : undefined;
  const limactlOverride =
    options.limactlPath !== undefined
      ? options.limactlPath
      : options.limaCommandRunner !== undefined
        ? platform === 'win32'
          ? 'limactl.exe'
          : 'limactl'
        : undefined;
  const verifyFn = options.verifyExitFn ?? verifyExitThroughProxy;

  return new ProfileRuntimeManager({
    workRootDir: state.dataDir,
    verifyEgress: (profile) =>
      verifyFn({
        proxyHost: '127.0.0.1',
        mixedPort: profile.proxy.dedicatedMixedPort,
        proxyProtocol: 'http',
        expectedCountryCode: profile.proxy.expectedCountryCode,
        localeMode: profile.geo.localeMode,
      }),
    autoExecLima: options.autoExecLima ?? true,
    extraBinDirs: managedLimaBinDirs,
    ...(limaHomeRoot !== undefined ? { limaHomeDir: limaHomeRoot } : {}),
    limaVmName: options.limaVmName ?? DEFAULT_CLI_LIMA_VM_NAME,
    hostHomeDir: effectiveHomeDir,
    hostUsername: getSafeHostUsername(),
    ...(limactlOverride !== undefined ? { limactlBinaryOverride: limactlOverride } : {}),
    ...(options.limaCommandRunner !== undefined
      ? { limaCommandRunner: options.limaCommandRunner }
      : {}),
    healthMonitorIntervalMs: 0,
  });
}

function resolveRealPathThroughExistingAncestor(targetPath: string): string {
  const absTarget = path.resolve(targetPath);
  const trailingSegments: string[] = [];
  let cursor = absTarget;

  for (;;) {
    try {
      const realExisting = fs.realpathSync(cursor);
      return trailingSegments.length > 0
        ? path.join(realExisting, ...trailingSegments.reverse())
        : realExisting;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return absTarget;
      }
      trailingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function isPathEqualOrInside(
  candidatePath: string,
  protectedPrefix: string,
  caseInsensitive: boolean,
): boolean {
  const normCandidate = candidatePath.replace(/[\\/]+$/, '');
  const normPrefix = protectedPrefix.replace(/[\\/]+$/, '');
  if (!normCandidate || !normPrefix) return false;
  const lhs = caseInsensitive ? normCandidate.toLowerCase() : normCandidate;
  const rhs = caseInsensitive ? normPrefix.toLowerCase() : normPrefix;
  if (lhs === rhs) return true;
  return lhs.startsWith(`${rhs}${path.sep}`) || lhs.startsWith(`${rhs}/`);
}

function assertSafeHostOperatorPath(params: {
  targetPath: string;
  mode: 'pull-dest' | 'push-src';
  state: CliDeckState;
  options: CliRunOptions;
  effectiveHomeDir: string;
}): void {
  const { targetPath, mode, state, options, effectiveHomeDir } = params;
  const platform = options.platform ?? process.platform;
  const caseInsensitive = platform === 'win32' || platform === 'darwin';
  const resolvedTarget = path.resolve(targetPath);
  const canonicalTarget = resolveRealPathThroughExistingAncestor(resolvedTarget);
  const displayPath = redactHostHome(resolvedTarget, effectiveHomeDir);

  const parsedRoot = path.parse(resolvedTarget).root;
  if (resolvedTarget === parsedRoot || canonicalTarget === path.parse(canonicalTarget).root) {
    throw new Error(`Security violation: refusing to access filesystem root "${displayPath}".`);
  }

  const addResolvedAndReal = (bucket: Set<string>, rawDir: string) => {
    const abs = path.resolve(rawDir);
    bucket.add(abs);
    try {
      bucket.add(fs.realpathSync(abs));
    } catch {
      // Directory may not exist yet in tests
    }
  };

  const homeBases = new Set<string>();
  addResolvedAndReal(homeBases, effectiveHomeDir);
  if (options.homeDir === undefined) {
    addResolvedAndReal(homeBases, os.homedir());
  }

  for (const hb of homeBases) {
    const cmpHb = caseInsensitive ? hb.toLowerCase() : hb;
    for (const candidate of [resolvedTarget, canonicalTarget]) {
      const cmpCand = caseInsensitive ? candidate.toLowerCase() : candidate;
      if (cmpCand === cmpHb) {
        throw new Error(
          `Security violation: refusing to target host home directory "${displayPath}" directly.`,
        );
      }
    }
    for (const relSensitive of SENSITIVE_HOME_REL_PATHS) {
      const sensitivePrefix = path.join(hb, relSensitive);
      if (
        isPathEqualOrInside(resolvedTarget, sensitivePrefix, caseInsensitive) ||
        isPathEqualOrInside(canonicalTarget, sensitivePrefix, caseInsensitive)
      ) {
        throw new Error(
          `Security violation: refusing to access sensitive host path "${displayPath}".`,
        );
      }
    }
  }

  const dataDirBases = new Set<string>();
  addResolvedAndReal(dataDirBases, state.dataDir);
  for (const db of dataDirBases) {
    if (
      isPathEqualOrInside(resolvedTarget, db, caseInsensitive) ||
      isPathEqualOrInside(canonicalTarget, db, caseInsensitive)
    ) {
      throw new Error(
        `Security violation: refusing to target Claude-VM data directory "${displayPath}".`,
      );
    }
  }

  for (const sysRoot of SENSITIVE_SYSTEM_ROOT_PATHS) {
    if (
      isPathEqualOrInside(resolvedTarget, sysRoot, caseInsensitive) ||
      isPathEqualOrInside(canonicalTarget, sysRoot, caseInsensitive)
    ) {
      throw new Error(
        `Security violation: refusing to target protected system path "${displayPath}".`,
      );
    }
  }

  if (mode === 'pull-dest') {
    for (const checkCandidate of new Set([resolvedTarget, canonicalTarget])) {
      let existingStat: fs.Stats | null = null;
      try {
        existingStat = fs.lstatSync(checkCandidate);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw err;
        }
      }
      if (existingStat !== null) {
        if (existingStat.isSymbolicLink()) {
          throw new Error(
            `Security violation: refusing to overwrite symbolic link "${displayPath}".`,
          );
        }
        if (existingStat.isDirectory()) {
          throw new Error(`Security violation: refusing to overwrite directory "${displayPath}".`);
        }
        if (!existingStat.isFile()) {
          throw new Error(
            `Security violation: destination "${displayPath}" exists and is not a regular file.`,
          );
        }
      }
    }
  }
}

function normalizeAndValidateCliGuestRelPath(rawRelPath: string): {
  normalized: string;
  baseName: string;
} {
  if (rawRelPath.includes('\0') || rawRelPath.includes('\r') || rawRelPath.includes('\n')) {
    throw new Error('Security violation: guestRelativePath contains control or NUL characters.');
  }
  if (rawRelPath.includes('\\')) {
    throw new Error('Security violation: guestRelativePath must not contain backslashes.');
  }
  const trimmed = rawRelPath.trim();
  if (!trimmed) {
    throw new Error('guestRelativePath must be a non-empty relative path.');
  }
  if (trimmed.startsWith('/') || /^[A-Za-z]:/.test(trimmed)) {
    throw new Error('Security violation: guestRelativePath must be relative, not absolute.');
  }
  const segments = trimmed.split('/');
  if (segments.some((seg) => seg.length === 0 || seg === '.' || seg === '..')) {
    throw new Error(
      'Security violation: guestRelativePath must not contain empty, ".", or ".." traversal segments.',
    );
  }
  const baseName = segments[segments.length - 1]!;
  if (!baseName || baseName === '.' || baseName === '..') {
    throw new Error('Invalid guestRelativePath basename.');
  }
  return {
    normalized: segments.join('/'),
    baseName,
  };
}

export async function handleFilesCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm files <profileIdOrName> [--root downloads|workspace] [--subpath <dir>] [--json]\n';
  const selector = args.positionals[0];
  if (!selector || args.positionals.length > 1) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const effectiveRoot: GuestFileExchangeRoot = args.root ?? 'downloads';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  try {
    const runtimeManager = createCliRuntimeManager(state, options, effectiveHomeDir, platform);
    const listed: ListGuestFilesResult = await runtimeManager.listGuestFiles(profile, {
      root: effectiveRoot,
      ...(args.subpath !== undefined ? { subpath: args.subpath } : {}),
    });
    const safeJailRoot = redactHostPaths(
      listed.jailRoot,
      effectiveHomeDir,
      profile.authorizedMounts,
    );

    const report: CliFilesReport = {
      ok: true,
      profileId: profile.id,
      profileName: profile.name,
      root: listed.root,
      subpath: listed.subpath,
      jailRoot: safeJailRoot,
      count: listed.entries.length,
      entries: listed.entries,
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const lines: string[] = [
      `Profile:   ${profile.name} (${profile.id.slice(0, 8)})`,
      `Root:      ${listed.root}${listed.subpath ? `/${listed.subpath}` : ''} (${safeJailRoot})`,
    ];

    if (listed.entries.length === 0) {
      lines.push('', '(empty — 0 entries)');
    } else {
      lines.push('');
      const headers = ['TYPE', 'SIZE', 'MODIFIED', 'PATH'];
      const rows = listed.entries.map((entry) => [
        entry.kind === 'directory' ? 'dir' : 'file',
        entry.kind === 'directory' ? '-' : formatByteSize(entry.sizeBytes),
        entry.modifiedAt,
        entry.relativePath,
      ]);
      lines.push(formatAsciiTable(headers, rows));
    }

    return {
      exitCode: 0,
      stdout: `${lines.join('\n')}\n`,
      stderr: '',
    };
  } catch (err) {
    const safeErr = redactHostPaths(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliFilesReport = {
        ok: false,
        profileId: profile.id,
        profileName: profile.name,
        root: effectiveRoot,
        subpath: args.subpath ?? '',
        jailRoot: '',
        count: 0,
        entries: [],
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }
}

export async function handlePullCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm pull <profileIdOrName> <guestRelativePath> [--out <hostFilePath>] [--root downloads|workspace] [--json]\n';
  const selector = args.positionals[0];
  const rawGuestRel = args.positionals[1];
  if (!selector || !rawGuestRel || args.positionals.length > 2) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const effectiveCwd = options.cwd ?? process.cwd();
  const platform = options.platform ?? process.platform;
  const effectiveRoot: GuestFileExchangeRoot = args.root ?? 'downloads';

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  let displayOutPath = args.outFile
    ? redactHostHome(path.resolve(effectiveCwd, args.outFile), effectiveHomeDir)
    : '';

  try {
    const { normalized: normalizedRelPath, baseName } =
      normalizeAndValidateCliGuestRelPath(rawGuestRel);
    const resolvedOut =
      args.outFile !== undefined
        ? path.resolve(effectiveCwd, args.outFile)
        : path.resolve(effectiveCwd, baseName);
    displayOutPath = redactHostHome(resolvedOut, effectiveHomeDir);

    assertSafeHostOperatorPath({
      targetPath: resolvedOut,
      mode: 'pull-dest',
      state,
      options,
      effectiveHomeDir,
    });

    const runtimeManager = createCliRuntimeManager(state, options, effectiveHomeDir, platform);
    const pulled = await runtimeManager.pullGuestFileToHost(profile, {
      root: effectiveRoot,
      relativePath: normalizedRelPath,
      destHostFilePath: resolvedOut,
    });

    const report: CliPullReport = {
      ok: true,
      profileId: profile.id,
      profileName: profile.name,
      root: effectiveRoot,
      relativePath: normalizedRelPath,
      outputPath: displayOutPath,
      bytesWritten: pulled.bytesWritten,
      sha256: pulled.sha256,
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const lines: string[] = [
      'Pulled Guest File to Host',
      `Profile:       ${profile.name} (${profile.id.slice(0, 8)})`,
      `Guest Source:  ${effectiveRoot}/${normalizedRelPath}`,
      `Output Path:   ${displayOutPath}`,
      `Bytes Written: ${pulled.bytesWritten} (${formatByteSize(pulled.bytesWritten)})`,
      `SHA-256:       ${pulled.sha256}`,
    ];

    return {
      exitCode: 0,
      stdout: `${lines.join('\n')}\n`,
      stderr: '',
    };
  } catch (err) {
    const safeErr = redactHostPaths(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliPullReport = {
        ok: false,
        profileId: profile.id,
        profileName: profile.name,
        root: effectiveRoot,
        relativePath: rawGuestRel,
        outputPath: displayOutPath,
        bytesWritten: 0,
        sha256: '',
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }
}

export async function handlePushCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm push <profileIdOrName> <hostFilePath> [--root downloads|workspace] [--name <guestFileName>] [--json]\n';
  const selector = args.positionals[0];
  const rawHostPath = args.positionals[1];
  if (!selector || !rawHostPath || args.positionals.length > 2) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const effectiveCwd = options.cwd ?? process.cwd();
  const platform = options.platform ?? process.platform;
  const effectiveRoot: GuestFileExchangeRoot = args.root ?? 'downloads';
  const resolvedHostFile = path.resolve(effectiveCwd, rawHostPath);
  const displaySourcePath = redactHostHome(resolvedHostFile, effectiveHomeDir);

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  try {
    assertSafeHostOperatorPath({
      targetPath: resolvedHostFile,
      mode: 'push-src',
      state,
      options,
      effectiveHomeDir,
    });

    const runtimeManager = createCliRuntimeManager(state, options, effectiveHomeDir, platform);
    const pushed = await runtimeManager.pushHostFileToGuest(profile, {
      hostFilePath: resolvedHostFile,
      root: effectiveRoot,
      ...(args.guestFileName !== undefined ? { guestFileName: args.guestFileName } : {}),
    });

    const report: CliPushReport = {
      ok: true,
      profileId: profile.id,
      profileName: profile.name,
      root: effectiveRoot,
      sourcePath: displaySourcePath,
      guestPath: pushed.guestPath,
      bytesWritten: pushed.bytesWritten,
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const lines: string[] = [
      'Pushed Host File to Guest',
      `Profile:       ${profile.name} (${profile.id.slice(0, 8)})`,
      `Host Source:   ${displaySourcePath}`,
      `Guest Path:    ${pushed.guestPath}`,
      `Bytes Written: ${pushed.bytesWritten} (${formatByteSize(pushed.bytesWritten)})`,
    ];

    return {
      exitCode: 0,
      stdout: `${lines.join('\n')}\n`,
      stderr: '',
    };
  } catch (err) {
    const safeErr = redactHostPaths(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliPushReport = {
        ok: false,
        profileId: profile.id,
        profileName: profile.name,
        root: effectiveRoot,
        sourcePath: displaySourcePath,
        guestPath: '',
        bytesWritten: 0,
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }
}

export async function handleSnapshotCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm snapshot <list|create|restore|delete> <profileIdOrName> [--id <snapshotId>] [--label <label>] [--json]\n';
  const rawAction = args.positionals[0]?.trim().toLowerCase();
  const selector = args.positionals[1];

  if (
    rawAction !== 'list' &&
    rawAction !== 'create' &&
    rawAction !== 'restore' &&
    rawAction !== 'delete'
  ) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `${rawAction ? `Unknown snapshot subcommand "${rawAction}".\n` : 'Missing snapshot subcommand (expected list, create, restore, or delete).\n'}${usageLine}`,
    };
  }
  const action: ProfileSnapshotAction = rawAction;

  if (!selector || args.positionals.length > 2) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }

  if (
    (action === 'restore' || action === 'delete') &&
    (!args.snapshotId || args.snapshotId.trim().length === 0)
  ) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Missing required flag --id <snapshotId> for "snapshot ${action}".\n${usageLine}`,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    const safeMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  try {
    if (action !== 'list' && ACTIVE_PRUNE_BLOCKING_STATUSES.has(profile.status)) {
      throw new Error(
        `Fail-closed: Cannot ${action} snapshot for profile "${profile.name}" (${profile.id.slice(0, 8)}) while its status is "${profile.status}". Stop the profile runtime first.`,
      );
    }

    const runtimeManager = createCliRuntimeManager(state, options, effectiveHomeDir, platform);
    const snapRes: ManageProfileSnapshotsResult = await runtimeManager.manageProfileSnapshots(
      profile,
      {
        action,
        ...(args.snapshotId !== undefined ? { snapshotId: args.snapshotId } : {}),
        ...(args.label !== undefined ? { label: args.label } : {}),
      },
    );

    const report: CliSnapshotReport = {
      ok: true,
      action: snapRes.action,
      profileId: profile.id,
      profileName: profile.name,
      snapshot: snapRes.snapshot,
      snapshots: snapRes.snapshots,
    };

    if (args.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const lines: string[] = [
      `Profile Snapshot — ${action.toUpperCase()}`,
      `Profile:       ${profile.name} (${profile.id.slice(0, 8)})`,
    ];

    if (snapRes.snapshot) {
      lines.push(
        `Snapshot ID:   ${snapRes.snapshot.snapshotId}`,
        `Label:         ${snapRes.snapshot.label}`,
        `Size:          ${formatByteSize(snapRes.snapshot.sizeBytes)}`,
        `Created At:    ${snapRes.snapshot.createdAt}`,
      );
    } else if (action === 'delete' && args.snapshotId) {
      lines.push(`Deleted ID:    ${args.snapshotId}`);
    }

    lines.push(`Total Stored:  ${snapRes.snapshots.length}`);
    if (snapRes.snapshots.length === 0) {
      lines.push('', '(no snapshots)');
    } else {
      lines.push('');
      const headers = ['SNAPSHOT ID', 'LABEL', 'SIZE', 'CREATED AT'];
      const rows = snapRes.snapshots.map((s) => [
        s.snapshotId,
        s.label,
        formatByteSize(s.sizeBytes),
        s.createdAt,
      ]);
      lines.push(formatAsciiTable(headers, rows));
    }

    return {
      exitCode: 0,
      stdout: `${lines.join('\n')}\n`,
      stderr: '',
    };
  } catch (err) {
    const safeErr = redactHostPaths(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliSnapshotReport = {
        ok: false,
        action,
        profileId: profile.id,
        profileName: profile.name,
        snapshot: null,
        snapshots: [],
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  }
}

function decodeVaultFieldBytes(raw: string, expectedBytes?: number): Buffer {
  const trimmed = raw.trim();
  if (
    /^[0-9a-fA-F]+$/.test(trimmed) &&
    trimmed.length % 2 === 0 &&
    (expectedBytes === undefined || trimmed.length === expectedBytes * 2)
  ) {
    return Buffer.from(trimmed, 'hex');
  }
  return Buffer.from(trimmed, 'base64');
}

function loadRawProxyNodesForTemporarySidecar(dataDir: string): {
  nodes: ProxyNode[];
  secretStringsToScrub: string[];
} {
  const stateFilePath = path.join(dataDir, 'state.json');
  const secretStringsToScrub: string[] = [];

  let stateStat: fs.Stats | null = null;
  try {
    stateStat = fs.lstatSync(stateFilePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { nodes: [], secretStringsToScrub };
    }
    throw err;
  }
  if (!stateStat || stateStat.isSymbolicLink() || !stateStat.isFile()) {
    throw new Error('Refusing to load proxy nodes from symlink or non-regular state.json.');
  }

  const parsedState: unknown = JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
  if (!isPlainObject(parsedState) || !Array.isArray(parsedState.proxyNodes)) {
    return { nodes: [], secretStringsToScrub };
  }

  let vaultRecords: Record<string, unknown> | null = null;
  let vaultKeyBuf: Buffer | null = null;

  try {
    const vaultFilePath = path.join(dataDir, 'secrets.enc.json');
    const keyFilePath = path.join(dataDir, '.vault.key');
    if (fs.existsSync(vaultFilePath) && fs.existsSync(keyFilePath)) {
      const vStat = fs.lstatSync(vaultFilePath);
      const kStat = fs.lstatSync(keyFilePath);
      if (
        !vStat.isSymbolicLink() &&
        vStat.isFile() &&
        !kStat.isSymbolicLink() &&
        kStat.isFile() &&
        kStat.size === 32
      ) {
        const parsedVault: unknown = JSON.parse(fs.readFileSync(vaultFilePath, 'utf8'));
        if (isPlainObject(parsedVault) && isPlainObject(parsedVault.records)) {
          vaultRecords = parsedVault.records;
          vaultKeyBuf = fs.readFileSync(keyFilePath);
        }
      }
    }

    const collectSecretLiterals = (val: unknown): void => {
      if (typeof val === 'string' && val.trim().length >= 6) {
        secretStringsToScrub.push(val);
      } else if (Array.isArray(val)) {
        for (const item of val) collectSecretLiterals(item);
      } else if (isPlainObject(val)) {
        for (const v of Object.values(val)) collectSecretLiterals(v);
      }
    };

    const nodes: ProxyNode[] = parsedState.proxyNodes.map((rawEntry) => {
      const node = ProxyNodeSchema.parse(rawEntry);
      let outboundConfig = { ...node.outboundConfig };
      if (
        Object.keys(outboundConfig).length === 0 &&
        node.secretRefId &&
        vaultRecords &&
        vaultKeyBuf &&
        vaultKeyBuf.length === 32
      ) {
        const rec = vaultRecords[node.secretRefId];
        if (
          isPlainObject(rec) &&
          rec.scheme === 'aes-256-gcm' &&
          typeof rec.iv === 'string' &&
          typeof rec.tag === 'string' &&
          typeof rec.payload === 'string'
        ) {
          const ivBuf = decodeVaultFieldBytes(rec.iv, 12);
          const tagBuf = decodeVaultFieldBytes(rec.tag, 16);
          const cipherBuf = Buffer.from(rec.payload.trim(), 'base64');
          const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKeyBuf, ivBuf);
          decipher.setAuthTag(tagBuf);
          const plainJson = Buffer.concat([decipher.update(cipherBuf), decipher.final()]).toString(
            'utf8',
          );
          const parsedSecret: unknown = JSON.parse(plainJson);
          if (isPlainObject(parsedSecret)) {
            outboundConfig = parsedSecret;
          }
        }
      }
      collectSecretLiterals(outboundConfig);
      return {
        ...node,
        outboundConfig,
      };
    });

    return { nodes, secretStringsToScrub };
  } finally {
    if (vaultKeyBuf) {
      vaultKeyBuf.fill(0);
    }
  }
}

function resolveSafeManagedMihomoBinary(
  dataDir: string,
  platform: NodeJS.Platform,
): string | undefined {
  const isWin = platform === 'win32';
  if (!isWin && isPosixGroupOrWorldWritable(dataDir)) {
    return undefined;
  }
  const exeName = isWin ? 'mihomo.exe' : 'mihomo';
  const mihomoRoot = path.join(dataDir, 'mihomo');
  const mihomoBinDir = path.join(mihomoRoot, 'bin');
  if (
    isWin ||
    (!isPosixGroupOrWorldWritable(mihomoRoot) && !isPosixGroupOrWorldWritable(mihomoBinDir))
  ) {
    const candidate = path.join(mihomoBinDir, exeName);
    if (isExecutableFileSync(candidate, platform)) {
      return candidate;
    }
  }
  return undefined;
}

export async function handleUpgradeGuestCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const usageLine =
    'Usage: claude-vm upgrade-guest --proxy-profile <profileIdOrName> [--check-only] [--no-desktop] [--no-code] [--json]\n';
  if (!args.proxyProfile || args.proxyProfile.trim().length === 0 || args.positionals.length > 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: usageLine,
    };
  }
  if (!args.checkOnly && args.noDesktop && args.noCode) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Cannot combine --no-desktop and --no-code without --check-only (at least one guest package must remain enabled).\n${usageLine}`,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, args.proxyProfile);
  } catch (err) {
    const safeMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify({ ok: false, error: safeMsg }, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeMsg}\n`,
    };
  }

  const mixedPort = profile.proxy.dedicatedMixedPort;
  const guestProxyHost = platform === 'darwin' ? '192.168.5.2' : '127.0.0.1';
  const proxyUrl = `http://${guestProxyHost}:${mixedPort}`;
  const proxyHost = args.proxyHost ?? '127.0.0.1';
  const boundProxy = describeBoundProxy(profile, state);

  const emitUpgradeFailure = (
    rawError: string,
    secretsToScrub: ReadonlyArray<string | undefined> = [],
    exitIp: string | null = null,
    countryCode: string | null = null,
  ): CliCommandResult => {
    const safeErr = scrubTranslatorSecretsFromError(
      rawError,
      secretsToScrub,
      effectiveHomeDir,
      profile.authorizedMounts,
    );
    if (args.json) {
      const failReport: CliUpgradeGuestReport = {
        ok: false,
        checkOnly: args.checkOnly,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: mixedPort,
        proxyUrl,
        proxyExitIp: exitIp,
        proxyCountryCode: countryCode,
        error: safeErr,
      };
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(failReport, null, 2)}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${safeErr}\n`,
    };
  };

  if (!boundProxy.bound || profile.proxy.targetId === null) {
    return emitUpgradeFailure(
      `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) has no bound proxy node or chain. Direct guest package downloads are forbidden.`,
    );
  }
  if (boundProxy.missingTarget) {
    return emitUpgradeFailure(
      `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}". Re-bind a valid proxy first.`,
    );
  }
  if (!Number.isInteger(mixedPort) || mixedPort <= 0) {
    return emitUpgradeFailure(
      `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) does not have a valid dedicatedMixedPort.`,
    );
  }

  let tempSidecar: MihomoSidecarManager | null = null;
  let tempSidecarWorkDir: string | null = null;
  let secretsToScrub: string[] = [];
  let observedExitIp: string | null = null;
  let observedCountryCode: string | null = null;

  try {
    const probeTimeoutMs = Math.min(
      Math.max(args.timeoutMs ?? DEFAULT_PROXY_TCP_PROBE_TIMEOUT_MS, 100),
      10_000,
    );
    const probeFn = options.probeProxyPortFn ?? defaultProbeTcpPortReachable;
    const alreadyListening = await probeFn(proxyHost, mixedPort, probeTimeoutMs);

    if (!alreadyListening) {
      const loadedNodes = loadRawProxyNodesForTemporarySidecar(state.dataDir);
      secretsToScrub = loadedNodes.secretStringsToScrub;

      tempSidecarWorkDir = await fs.promises.mkdtemp(
        path.join(options.tmpDir ?? os.tmpdir(), 'claudedeck-cli-upgrade-mihomo-'),
      );
      const mihomoBinPath =
        options.mihomoBinaryPath !== undefined
          ? options.mihomoBinaryPath
          : resolveSafeManagedMihomoBinary(state.dataDir, platform);

      tempSidecar = new MihomoSidecarManager({
        workDir: tempSidecarWorkDir,
        ...(mihomoBinPath !== undefined ? { binaryPath: mihomoBinPath } : {}),
      });

      const listenAddress = '127.0.0.1';
      const applyRes = await tempSidecar.applyConfig({
        nodes: loadedNodes.nodes,
        chains: state.proxyChains,
        listenAddress,
        profileBindings: [
          {
            profileId: profile.id,
            binding: profile.proxy,
            listenAddress,
            primaryVerifiedCountryCode: profile.geo.resolvedCountryCode,
            primaryVerifiedTimezone: profile.geo.resolvedTimezone,
          },
        ],
      });

      const listenerStarted =
        applyRes.running || applyRes.fallbackBridgePorts.includes(mixedPort);
      if (!listenerStarted) {
        throw new Error(
          `Fail-closed: Dedicated Mihomo sidecar failed to start listener on ${listenAddress}:${mixedPort}.`,
        );
      }
    }

    const verifyFn = options.verifyExitFn ?? verifyExitThroughProxy;
    const egress = await verifyFn({
      proxyHost,
      mixedPort,
      proxyProtocol: args.proxyProtocol ?? 'http',
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
      timeoutMs: args.timeoutMs,
      endpointUrls: args.endpoint ? [args.endpoint] : undefined,
    });

    observedExitIp = egress.exitIp ?? null;
    observedCountryCode = egress.countryCode?.trim().toUpperCase() ?? null;

    if (!egress.ok) {
      throw new Error(
        egress.error ?? 'Fail-closed: Egress verification failed before guest package upgrade.',
      );
    }

    const expectedCc = profile.proxy.expectedCountryCode?.trim().toUpperCase() ?? null;
    if (expectedCc && observedCountryCode !== expectedCc) {
      throw new Error(
        `Fail-closed: Exit country mismatch: expected "${expectedCc}", but proxy exited in "${observedCountryCode ?? 'UNKNOWN'}"${observedExitIp ? ` (IP ${observedExitIp})` : ''}.`,
      );
    }

    const runtimeManager = createCliRuntimeManager(state, options, effectiveHomeDir, platform);

    if (args.checkOnly) {
      const packageInfo = await runtimeManager.getGuestPackageInfo({
        proxyUrl,
        checkRemoteLatest: true,
      });

      const report: CliUpgradeGuestReport = {
        ok: true,
        checkOnly: true,
        profileId: profile.id,
        profileName: profile.name,
        dedicatedMixedPort: mixedPort,
        proxyUrl,
        proxyExitIp: observedExitIp,
        proxyCountryCode: observedCountryCode,
        packageInfo,
      };

      if (args.json) {
        return {
          exitCode: 0,
          stdout: `${JSON.stringify(report, null, 2)}\n`,
          stderr: '',
        };
      }

      const lines: string[] = [
        `Guest Package Check (via ${profile.name} / ${proxyUrl})`,
        `Proxy Exit:      ${observedExitIp ?? '-'}${observedCountryCode ? ` (${observedCountryCode})` : ''}`,
        `VM Status:       ${packageInfo.vmStatus}`,
        `Claude Desktop:  ${packageInfo.claudeDesktopVersion ?? 'not installed'}`,
        `Claude Code:     ${packageInfo.claudeCodeInstalledVersion ?? 'not installed'} (latest: ${packageInfo.claudeCodeLatestVersion ?? 'unknown'})`,
        `Update Status:   ${packageInfo.updateAvailable ? 'UPDATE AVAILABLE' : 'up to date'}`,
      ];

      return {
        exitCode: 0,
        stdout: `${lines.join('\n')}\n`,
        stderr: '',
      };
    }

    const upgradeResult = await runtimeManager.upgradeGuestPackages({
      proxyUrl,
      proxyExitIp: observedExitIp,
      upgradeClaudeDesktop: !args.noDesktop,
      upgradeClaudeCode: !args.noCode,
    });

    const report: CliUpgradeGuestReport = {
      ok: upgradeResult.ok,
      checkOnly: false,
      profileId: profile.id,
      profileName: profile.name,
      dedicatedMixedPort: mixedPort,
      proxyUrl: upgradeResult.proxyUrl,
      proxyExitIp: upgradeResult.proxyExitIp,
      proxyCountryCode: observedCountryCode,
      upgradeResult,
    };

    if (args.json) {
      return {
        exitCode: upgradeResult.ok ? 0 : 1,
        stdout: `${JSON.stringify(report, null, 2)}\n`,
        stderr: '',
      };
    }

    const lines: string[] = [
      `Guest Packages Upgraded (via ${profile.name} / ${upgradeResult.proxyUrl})`,
      `Proxy Exit:      ${upgradeResult.proxyExitIp ?? '-'}${observedCountryCode ? ` (${observedCountryCode})` : ''}`,
      `Claude Desktop:  ${upgradeResult.claudeDesktopVersion ?? '-'} (${upgradeResult.upgradedClaudeDesktop ? 'upgraded' : 'skipped'})`,
      `Claude Code:     ${upgradeResult.claudeCodeInstalledVersion ?? '-'} (${upgradeResult.upgradedClaudeCode ? 'upgraded' : 'skipped'})`,
      `Upgraded At:     ${upgradeResult.upgradedAt}`,
    ];

    return {
      exitCode: upgradeResult.ok ? 0 : 1,
      stdout: `${lines.join('\n')}\n`,
      stderr: '',
    };
  } catch (err) {
    return emitUpgradeFailure(
      err instanceof Error ? err.message : String(err),
      secretsToScrub,
      observedExitIp,
      observedCountryCode,
    );
  } finally {
    if (tempSidecar) {
      await tempSidecar.stop().catch(() => undefined);
    }
    if (tempSidecarWorkDir) {
      await fs.promises.rm(tempSidecarWorkDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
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
      stderr: `${parsed.errors.join('\n')}\nRun "claude-vm --help" for usage.\n`,
    };
  }

  if (parsed.version || parsed.command === 'version') {
    if (parsed.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify({ name: 'claude-vm', version })}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 0,
      stdout: `claude-vm v${version}\n`,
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

  const supportedCommands = new Set([
    'list',
    'audit',
    'doctor',
    'verify',
    'translate',
    'ask',
    'shell',
    'exec',
    'files',
    'pull',
    'push',
    'snapshot',
    'upgrade-guest',
    'prune',
    'backup',
    'inspect',
    'dispatch',
  ]);
  if (!supportedCommands.has(parsed.command)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unknown command "${parsed.command}". Run "claude-vm --help" for available commands.\n`,
    };
  }

  if (parsed.command === 'doctor') {
    return handleDoctorCommand(parsed, options);
  }

  if (parsed.command === 'prune') {
    return handlePruneCommand(parsed, options);
  }

  if (parsed.command === 'backup') {
    return handleBackupCommand(parsed, options);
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
      return handleAuditCommand(state, parsed.json, options);
    case 'verify':
      return handleVerifyCommand(state, parsed, options);
    case 'translate':
      return handleTranslateCommand(state, parsed, options);
    case 'ask':
      return handleAskCommand(state, parsed, options);
    case 'shell':
      return handleShellCommand(state, parsed, options);
    case 'exec':
      return handleExecCommand(state, parsed, options);
    case 'files':
      return handleFilesCommand(state, parsed, options);
    case 'pull':
      return handlePullCommand(state, parsed, options);
    case 'push':
      return handlePushCommand(state, parsed, options);
    case 'snapshot':
      return handleSnapshotCommand(state, parsed, options);
    case 'upgrade-guest':
      return handleUpgradeGuestCommand(state, parsed, options);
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
