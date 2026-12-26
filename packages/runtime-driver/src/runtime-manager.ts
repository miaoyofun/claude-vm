import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import {
  DropVncFilesInputSchema,
  PasteVncImageResultSchema,
  PrepareBaseVmInputSchema,
  PrepareBaseVmResultSchema,
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildIsolatedHostToolEnv,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  validateAuthorizedMount,
  type AuthorizedMount,
  type BaseVmStatus,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type EgressCheckResult,
  type GuestTerminalSessionSnapshot,
  type PasteVncImageResult,
  type PrepareBaseVmInput,
  type PrepareBaseVmResult,
  type Profile,
  type ProfileDiagnosticsReport,
  type RuntimeInstanceInfo,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import {
  JailedProjectBridge,
  TunnelClient,
  WsVncBridge,
  type TunnelConnectionMetrics,
} from '@claudedeck/tunnel';
import {
  DEBIAN_13_PINNED_AMD64_IMAGE,
  DEBIAN_13_PINNED_ARM64_IMAGE,
  materializeProfileBundle,
  type BuildChromiumArgsFn,
  type MaterializedProfileBundle,
} from './bundle-generator.js';
import {
  GUEST_PTY_RELAY_PYTHON_SCRIPT,
  buildClaudeCodeLaunchCommand,
  buildGuestOAuthDeliverLimaCommand,
  buildGuestPtyRelayLimaCommand,
  buildReadVncAuthSecretCommand,
  buildStageBundleToLimaCommand,
  buildStartProfileNamespaceCommand,
  buildStopProfileNamespaceCommand,
  detectHostRuntimeCapabilities,
  launchHostTerminalForProfile,
  type HostCommandSpec,
  type HostTerminalExecFileFn,
  type LaunchHostTerminalForProfileResult,
} from './platform-drivers.js';
import { PreflightGateError, runProfilePreflightGate } from './preflight.js';

const execFileAsync = promisify(execFile);

function extractConciseLimaStderr(rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return '';
  const fatalMatch = /level=(?:fatal|error)\s+msg="((?:[^"\\]|\\.)+)"/i.exec(trimmed);
  if (fatalMatch?.[1]) {
    return fatalMatch[1].replace(/\\"/g, '"').trim();
  }
  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('Command failed:'));
  return lines.slice(-3).join(' | ');
}

function formatSanitizedLimaExecError(
  binary: string,
  args: readonly string[],
  err: unknown,
): Error {
  const rec = err as NodeJS.ErrnoException & {
    stderr?: string | Buffer;
    stdout?: string | Buffer;
    killed?: boolean;
    signal?: NodeJS.Signals | null;
  };
  const stderrRaw =
    typeof rec?.stderr === 'string'
      ? rec.stderr
      : Buffer.isBuffer(rec?.stderr)
        ? rec.stderr.toString('utf8')
        : '';
  const hasInlineScript = args.some((a) => a.includes('\n') || a.length > 160);
  const rawMessage = err instanceof Error ? err.message : String(err);

  if (!hasInlineScript && !rawMessage.includes('\nset -euo pipefail')) {
    return err instanceof Error ? err : new Error(rawMessage);
  }

  const safeArgs = args
    .slice(0, 5)
    .map((a) => (a.includes('\n') || a.length > 80 ? '<guest-script>' : a))
    .join(' ');
  const conciseDetail =
    extractConciseLimaStderr(stderrRaw) ||
    extractConciseLimaStderr(rawMessage) ||
    'subcommand exited with non-zero status';
  const sanitized = new Error(
    `Lima command failed (${path.basename(binary)} ${safeArgs}): ${conciseDetail}`,
  );
  Object.assign(sanitized, {
    code: rec?.code,
    killed: rec?.killed,
    signal: rec?.signal,
    stdout: rec?.stdout,
    stderr: rec?.stderr,
  });
  return sanitized;
}

function isLimaInstanceAlreadyStoppedError(err: unknown): boolean {
  const rec = err as { message?: unknown; stderr?: unknown } | null | undefined;
  const msg = typeof rec?.message === 'string' ? rec.message : String(err ?? '');
  const stderr =
    typeof rec?.stderr === 'string'
      ? rec.stderr
      : Buffer.isBuffer(rec?.stderr)
        ? rec.stderr.toString('utf8')
        : '';
  const combined = `${msg}\n${stderr}`;
  return (
    /\binstance\b[^\n]*\bis stopped\b/i.test(combined) ||
    /\bis not running\b/i.test(combined) ||
    /\bdoes not exist\b/i.test(combined) ||
    /\bno such instance\b/i.test(combined) ||
    /\binstance\b[^\n]*\bnot found\b/i.test(combined)
  );
}

export type SecretLookupFn = (
  secretId: string,
) => Promise<string | null | undefined> | string | null | undefined;

export type VncTargetPortOverrideFn = (
  profile: Profile,
  bundle: MaterializedProfileBundle,
) => number | null;

export interface RemoteTunnelResilienceOptions {
  autoReconnect?: boolean;
  heartbeatIntervalMs?: number;
  heartbeatTimeoutMs?: number;
  reconnectBaseDelayMs?: number;
  reconnectMaxDelayMs?: number;
  maxReconnectAttempts?: number;
  onReconnecting?: (profileId: string, attempt: number, delayMs: number, reason: string) => void;
  onReconnected?: (profileId: string, attempt: number) => void;
  onReconnectFailed?: (profileId: string, reason: string) => void;
  onReconnectExhausted?: (profileId: string, err: Error) => void;
}

export type LimaExecCommandFn = (
  binary: string,
  args: readonly string[],
  options: {
    env: Record<string, string>;
    timeoutMs: number;
    stdin?: Buffer;
  },
) => Promise<{ stdout: string; stderr: string }>;

export interface StartRuntimeOptions {
  secretLookup?: SecretLookupFn;
  /**
   * Optional mounts across all configured `local-vm` / `local-container` profiles so initial
   * `lima.yaml` provisioning pre-populates VirtioFS mounts without requiring VM restarts later.
   */
  allConfiguredMounts?: readonly (AuthorizedMount & { profileId?: string })[];
}

export interface StopAllRuntimeOptions {
  stopBaseVm?: boolean;
  armIdleVmShutdownMinutes?: number;
}

export interface VmStorageFootprint {
  vmStatus: 'running' | 'stopped' | 'not-created' | 'unavailable';
  vmAllocatedBytes: number;
  vmLogicalBytes: number;
  vmReclaimableBytes: number;
  guestRootUsedBytes: number | null;
  guestRootTotalBytes: number | null;
  limaCacheAllocatedBytes: number;
  limaCacheReclaimableBytes: number;
  statusNote: string | null;
}

export interface VmStoragePruneOptions {
  limaDownloadCache?: boolean;
  guestVmCaches?: boolean;
  knownProfileIds?: readonly string[];
  /**
   * Explicit allowlist of stopped profile IDs whose regenerate-on-demand Chromium/Electron
   * cache subdirs (`Cache`, `Code Cache`, `GPUCache`, `DawnGraphiteCache`, `DawnWebGPUCache`)
   * inside `/var/lib/claudedeck/<stoppedProfileId>/homes/{ws,br}` should also be cleared
   * without touching cookies, storage, IndexedDB, `.claude`, or keyrings.
   */
  stoppedProfileIds?: readonly string[];
}

export interface VmStoragePruneSummary {
  limaReclaimedBytes: number;
  guestReclaimedBytes: number;
  limaStatus: 'pruned' | 'skipped' | 'failed';
  limaDetail: string;
  guestStatus: 'pruned' | 'skipped' | 'failed';
  guestDetail: string;
}

export interface BaseVmInspectionResult {
  vmName: string;
  vmStatus: BaseVmStatus;
  limactlPath: string | null;
}

export interface GuestClaudeStreamEvent {
  turnId: string;
  text: string;
  isFinal: boolean;
  updatedAt: string;
}

export interface PollGuestClaudeStreamEventsResult {
  events: GuestClaudeStreamEvent[];
  nextByteOffset: number;
}

export interface GuestClaudeAuthTelemetry {
  desktopAuthorized: boolean;
  codeAuthorized: boolean;
  email: string | null;
  plan: string | null;
}

export type GuestFileExchangeRoot = 'downloads' | 'workspace';

export interface GuestFileEntry {
  name: string;
  relativePath: string;
  kind: 'file' | 'directory';
  sizeBytes: number;
  modifiedAt: string;
}

export interface ListGuestFilesInput {
  root?: GuestFileExchangeRoot;
  subpath?: string;
}

export interface ListGuestFilesResult {
  root: GuestFileExchangeRoot;
  subpath: string;
  jailRoot: string;
  entries: GuestFileEntry[];
}

export interface PullGuestFileToHostInput {
  root?: GuestFileExchangeRoot;
  relativePath: string;
  destHostFilePath: string;
}

export interface PullGuestFileToHostResult {
  bytesWritten: number;
  sha256: string;
}

export interface PushHostFileToGuestInput {
  hostFilePath: string;
  root?: GuestFileExchangeRoot;
  guestFileName?: string;
}

export interface PushHostFileToGuestResult {
  guestPath: string;
  bytesWritten: number;
}

export interface GetGuestPackageInfoOptions {
  proxyUrl?: string | null;
  checkRemoteLatest?: boolean;
}

export interface GuestPackageInfoResult {
  vmStatus: BaseVmStatus;
  claudeDesktopVersion: string | null;
  claudeCodeInstalledVersion: string | null;
  claudeCodeLatestVersion: string | null;
  updateAvailable: boolean;
  checkedAt: string;
}

export interface UpgradeGuestPackagesOptions {
  proxyUrl: string;
  proxyExitIp?: string | null;
  upgradeClaudeDesktop?: boolean;
  upgradeClaudeCode?: boolean;
}

export interface UpgradeGuestPackagesResult {
  ok: boolean;
  proxyUrl: string;
  proxyExitIp: string | null;
  upgradedClaudeDesktop: boolean;
  upgradedClaudeCode: boolean;
  claudeDesktopVersion: string | null;
  claudeCodeInstalledVersion: string | null;
  upgradedAt: string;
}

export type ProfileSnapshotAction = 'list' | 'create' | 'restore' | 'delete';

export interface ManageProfileSnapshotsInput {
  action: ProfileSnapshotAction;
  snapshotId?: string;
  label?: string;
}

export interface ProfileSnapshotMetadata {
  snapshotId: string;
  profileId: string;
  label: string;
  createdAt: string;
  sizeBytes: number;
}

export interface ManageProfileSnapshotsResult {
  action: ProfileSnapshotAction;
  profileId: string;
  snapshot: ProfileSnapshotMetadata | null;
  snapshots: ProfileSnapshotMetadata[];
}

export type { GuestTerminalSessionSnapshot };

export type GuestOpenUrlSource = 'claude-desktop' | 'claude-code' | 'xdg-open';

export interface GuestOpenUrlEvent {
  id: string;
  url: string;
  source: GuestOpenUrlSource;
  createdAt: string;
}

export interface PollGuestOpenUrlEventsResult {
  events: GuestOpenUrlEvent[];
  nextByteOffset: number;
}

export interface GuestLoopbackOAuthRelayInput {
  url: string;
}

export interface GuestLoopbackOAuthRelayResult {
  ok: boolean;
  statusCode: number | null;
  contentType: string | null;
  bodyPreview: string;
  redirectLocation: string | null;
  rewrittenUrl: string;
  deliveredClaudeProtocol: boolean;
  detail: string;
}

export interface DeliverGuestClaudeProtocolResult {
  ok: boolean;
  detail: string;
}

export interface GuestPtyProcessHandle {
  writeInput(data: Buffer): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export interface GuestPtySpawnContext {
  profileId: string;
  sessionId: string;
  cols: number;
  rows: number;
  workspaceUser: string | null;
  profileStateDir: string;
  runtimeMode: Profile['runtimeMode'];
  onStdout: (chunk: Buffer | string) => void;
  onExit: (exitCode: number | null) => void;
}

export type GuestPtySpawnerFn = (
  context: GuestPtySpawnContext,
) => Promise<GuestPtyProcessHandle> | GuestPtyProcessHandle;

export interface OpenGuestTerminalPtyOptions {
  cols?: number;
  rows?: number;
  onData?: (chunk: string) => void;
  onExit?: (exitCode: number | null) => void;
}

export type ProfileIdOrObject = string | Pick<Profile, 'id' | 'runtimeMode'>;

export interface ProfileRuntimeManagerOptions {
  workRootDir: string;
  verifyEgress: (profile: Profile) => Promise<EgressCheckResult>;
  buildChromiumArgs?: BuildChromiumArgsFn;
  secretLookup?: SecretLookupFn;
  resolveSecret?: SecretLookupFn;
  autoExecLima?: boolean;
  /** Additional managed binary directories (e.g. `<dataDir>/lima/bin`) probed before standard system paths. */
  extraBinDirs?: readonly string[];
  /** Persistent root directory for isolated Lima state (MUST stay outside host `$HOME`). */
  limaHomeDir?: string;
  /** Shared Lima Debian 13 base VM instance name (defaults to `claudedeck-base`). */
  limaVmName?: string;
  /** Host directory containing `profile-netns-init.sh` and `install-claude-guest.sh`. */
  guestScriptsDir?: string;
  enableWsVncBridge?: boolean;
  vncTargetPortOverride?: VncTargetPortOverrideFn;
  proxyGatewayIp?: string;
  hostHomeDir?: string;
  hostUsername?: string;
  tunnelResilience?: RemoteTunnelResilienceOptions;
  /** Optional explicit path override for `limactl` (primarily for deterministic testing). */
  limactlBinaryOverride?: string | null;
  /** Optional command runner override for `limactl` invocations (primarily for deterministic testing). */
  limaCommandRunner?: LimaExecCommandFn;
  /** Optional command runner override for non-Lima native/WSL guest helper invocations (primarily for deterministic testing). */
  guestHelperExecRunner?: LimaExecCommandFn;
  /** Optional custom guest PTY process spawner override (primarily for deterministic testing). */
  ptySpawner?: GuestPtySpawnerFn;
  /** Optional byte ceiling for hot-staging a brand-new host mount via `limactl copy -r` when a sibling VM profile is running (default: 500 MiB). */
  maxHotStageMountBytes?: number;
  /** Explicitly enable/disable Lima guest state cleanup in `removeProfileArtifacts`. */
  enableLimaGuestCleanup?: boolean;
  /** Invoked when a running profile's guest VNC target refuses connections twice in a row or `claudedeck-base` stops unexpectedly. */
  onRuntimeUnexpectedExit?: (profileId: string, reason: string) => void;
  /** Poll interval in ms for live VNC & Lima health checks when `onRuntimeUnexpectedExit` is configured (default: 5000; <= 0 disables background timer). */
  healthMonitorIntervalMs?: number;
}

export type RuntimeManagerOptions = ProfileRuntimeManagerOptions;

export const DEFAULT_REMOTE_TUNNEL_RESILIENCE = {
  autoReconnect: true,
  heartbeatIntervalMs: 15_000,
  heartbeatTimeoutMs: 30_000,
  reconnectBaseDelayMs: 1_000,
  reconnectMaxDelayMs: 15_000,
  maxReconnectAttempts: 8,
} as const;

interface ActiveManagedRuntime {
  info: RuntimeInstanceInfo;
  bundle: MaterializedProfileBundle | null;
  bridge: JailedProjectBridge | null;
  tunnelClient: TunnelClient | null;
  vncBridge: WsVncBridge | null;
  limaVmName: string | null;
  vncTargetPort: number | null;
  guestVncTransport?: 'unix' | 'tcp';
  consecutiveVncProbeFailures: number;
  validatedMounts: AuthorizedMount[];
}

interface LimaMountSpec {
  location: string;
  mountPoint: string;
  writable: boolean;
}

const DEFAULT_LIMA_VM_NAME = 'claudedeck-base';
const WARMUP_BASE_VM_SENTINEL_ID = '00000000-0000-4000-8000-000000000000';
const LIMA_HOST_PROXY_UPSTREAM = '192.168.5.2';
const DEFAULT_MAX_HOT_STAGE_MOUNT_BYTES = 500 * 1024 * 1024;
const DEFAULT_HEALTH_MONITOR_INTERVAL_MS = 5_000;
const SAFE_UUID_LIKE_PROFILE_ID_REGEX = /^[0-9a-fA-F-]{8,64}$/;
const STRICT_PROFILE_UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_SNAPSHOT_ID_REGEX = /^snap-[0-9a-z-]{6,64}$/;
const SAFE_GUEST_PROXY_URL_REGEX = /^https?:\/\/[A-Za-z0-9._:-]+$/;
const MAX_GUEST_FILE_EXCHANGE_BYTES = 256 * 1024 * 1024;
const SAFE_TELEMETRY_EMAIL_REGEX =
  /^[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}$/;
const SAFE_TELEMETRY_PLAN_REGEX = /^[A-Za-z0-9 _+-]{1,32}$/;
const STRICT_CLAUDE_PROTOCOL_URL_REGEX =
  /^claude:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/;
const DEFAULT_GUEST_PTY_COLS = 120;
const DEFAULT_GUEST_PTY_ROWS = 34;
const MIN_GUEST_PTY_COLS = 20;
const MAX_GUEST_PTY_COLS = 500;
const MIN_GUEST_PTY_ROWS = 6;
const MAX_GUEST_PTY_ROWS = 200;
const MAX_GUEST_PTY_BUFFER_BYTES = 64 * 1024;
const MAX_GUEST_PTY_SINGLE_WRITE_BYTES = 1024 * 1024;
const GUEST_PTY_WRITE_FRAME_CHUNK_BYTES = 16 * 1024;
const RESERVED_GUEST_PROXY_LOOPBACK_PORT = 9229;
const RESERVED_GUEST_VNC_PORT_MIN = 5900;
const RESERVED_GUEST_VNC_PORT_MAX = 5999;
const RESERVED_GUEST_X11_PORT_MIN = 6000;
const RESERVED_GUEST_X11_PORT_MAX = 6063;
const MAX_VNC_CLIPBOARD_PNG_BYTES = 12 * 1024 * 1024;
const PNG_MAGIC_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MIN_IDLE_VM_SHUTDOWN_MINUTES = 1;
const MAX_IDLE_VM_SHUTDOWN_MINUTES = 120;

const CANCEL_BASE_VM_IDLE_POWEROFF_BODY_LINES = [
  'if command -v systemctl >/dev/null 2>&1; then',
  '  systemctl stop claudedeck-idle-poweroff.timer claudedeck-idle-poweroff.service 2>/dev/null || true',
  '  systemctl reset-failed claudedeck-idle-poweroff.timer claudedeck-idle-poweroff.service 2>/dev/null || true',
  'fi',
  'if [ -f /run/claudedeck-idle-poweroff.pid ] && [ ! -L /run/claudedeck-idle-poweroff.pid ]; then',
  '  OLD_PID="$(cat /run/claudedeck-idle-poweroff.pid 2>/dev/null || true)"',
  '  case "${OLD_PID}" in',
  "    ''|*[!0-9]*) ;;",
  '    *)',
  '      if [ "${OLD_PID}" -gt 1 ] && [ -r "/proc/${OLD_PID}/cmdline" ]; then',
  '        if tr \'\\0\' \' \' < "/proc/${OLD_PID}/cmdline" 2>/dev/null | grep -Eq \'claudedeck|sleep\'; then',
  '          kill -TERM -- "-${OLD_PID}" 2>/dev/null || kill -TERM "${OLD_PID}" 2>/dev/null || true',
  '        fi',
  '      fi',
  '      ;;',
  '  esac',
  '  rm -f /run/claudedeck-idle-poweroff.pid',
  'fi',
] as const;

const CANCEL_BASE_VM_IDLE_POWEROFF_SCRIPT = [
  'set -eu',
  ...CANCEL_BASE_VM_IDLE_POWEROFF_BODY_LINES,
].join('\n');

const ARM_BASE_VM_IDLE_POWEROFF_SCRIPT = [
  'set -eu',
  'MINUTES="$1"',
  'SECONDS_DELAY="$2"',
  ...CANCEL_BASE_VM_IDLE_POWEROFF_BODY_LINES,
  'IDLE_CHECK_CMD=\'for pfile in /run/claudedeck/*/ns-inner.pid /run/claudedeck/*/namespace.pid; do [ -f "$pfile" ] || continue; pid="$(cat "$pfile" 2>/dev/null || true)"; case "$pid" in ""|*[!0-9]*) ;; *) if [ "$pid" -gt 1 ] && kill -0 "$pid" 2>/dev/null; then exit 0; fi ;; esac; done; if command -v pgrep >/dev/null 2>&1 && (pgrep -x Xvnc >/dev/null 2>&1 || pgrep -x Xvfb >/dev/null 2>&1); then exit 0; fi; if command -v ip >/dev/null 2>&1 && ip netns list 2>/dev/null | grep -q "^cd_prof_"; then exit 0; fi; exec /sbin/poweroff\'',
  'if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then',
  '  systemd-run --unit=claudedeck-idle-poweroff --on-active="${MINUTES}m" --timer-property=AccuracySec=15s /bin/sh -c "${IDLE_CHECK_CMD}" </dev/null >/dev/null 2>&1',
  '  echo "CLAUDEDECK_IDLE_SHUTDOWN=systemd-run"',
  'else',
  '  nohup setsid /bin/sh -c "sleep \\"\\$1\\"; ${IDLE_CHECK_CMD}" _ "${SECONDS_DELAY}" </dev/null >/dev/null 2>&1 &',
  '  FALLBACK_PID=$!',
  '  printf \'%s\\n\' "${FALLBACK_PID}" > /run/claudedeck-idle-poweroff.pid',
  '  chmod 0600 /run/claudedeck-idle-poweroff.pid 2>/dev/null || true',
  '  echo "CLAUDEDECK_IDLE_SHUTDOWN=fallback"',
  'fi',
].join('\n');

function decodeAndValidatePngBase64(input: {
  pngBase64: string;
  width?: number;
  height?: number;
}): { buffer: Buffer; width: number; height: number } {
  const raw = typeof input?.pngBase64 === 'string' ? input.pngBase64.trim() : '';
  if (!raw) {
    throw new Error('Invalid PNG clipboard payload: pngBase64 must be a non-empty base64 string.');
  }
  const compact = raw.replace(/\s+/g, '');
  if (compact.length === 0) {
    throw new Error('Invalid PNG clipboard payload: pngBase64 must be a non-empty base64 string.');
  }
  const estimatedBytes = Math.floor((compact.length * 3) / 4);
  if (estimatedBytes > MAX_VNC_CLIPBOARD_PNG_BYTES + 2) {
    throw new Error(
      `Invalid PNG clipboard payload: image exceeds maximum allowed size (${MAX_VNC_CLIPBOARD_PNG_BYTES} bytes).`,
    );
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new Error('Invalid PNG clipboard payload: malformed base64 encoding.');
  }
  const buffer = Buffer.from(compact, 'base64');
  if (buffer.byteLength === 0) {
    throw new Error('Invalid PNG clipboard payload: decoded image buffer is empty.');
  }
  if (buffer.byteLength > MAX_VNC_CLIPBOARD_PNG_BYTES) {
    throw new Error(
      `Invalid PNG clipboard payload: image exceeds maximum allowed size (${MAX_VNC_CLIPBOARD_PNG_BYTES} bytes).`,
    );
  }
  if (
    buffer.byteLength < PNG_MAGIC_SIGNATURE.byteLength ||
    !buffer.subarray(0, PNG_MAGIC_SIGNATURE.byteLength).equals(PNG_MAGIC_SIGNATURE)
  ) {
    throw new Error(
      'Invalid PNG clipboard payload: missing required 8-byte PNG signature (89 50 4E 47 0D 0A 1A 0A).',
    );
  }

  let ihdrWidth = 0;
  let ihdrHeight = 0;
  if (buffer.byteLength >= 24 && buffer.subarray(12, 16).toString('ascii') === 'IHDR') {
    const parsedW = buffer.readUInt32BE(16);
    const parsedH = buffer.readUInt32BE(20);
    if (Number.isSafeInteger(parsedW) && parsedW > 0 && parsedW <= 65535) {
      ihdrWidth = parsedW;
    }
    if (Number.isSafeInteger(parsedH) && parsedH > 0 && parsedH <= 65535) {
      ihdrHeight = parsedH;
    }
  }

  const inputWidth =
    typeof input.width === 'number' && Number.isInteger(input.width) && input.width > 0
      ? input.width
      : 0;
  const inputHeight =
    typeof input.height === 'number' && Number.isInteger(input.height) && input.height > 0
      ? input.height
      : 0;

  return {
    buffer,
    width: inputWidth > 0 ? inputWidth : ihdrWidth,
    height: inputHeight > 0 ? inputHeight : ihdrHeight,
  };
}

function isReservedGuestLoopbackPort(port: number): boolean {
  return (
    port === RESERVED_GUEST_PROXY_LOOPBACK_PORT ||
    (port >= RESERVED_GUEST_VNC_PORT_MIN && port <= RESERVED_GUEST_VNC_PORT_MAX) ||
    (port >= RESERVED_GUEST_X11_PORT_MIN && port <= RESERVED_GUEST_X11_PORT_MAX)
  );
}

interface ActiveGuestPtySession {
  profileId: string;
  sessionId: string;
  running: boolean;
  cols: number;
  rows: number;
  workspaceUser: string | null;
  bufferedOutput: string;
  decoder: StringDecoder;
  handle: GuestPtyProcessHandle;
  onData?: (chunk: string) => void;
  onExit?: (exitCode: number | null) => void;
  exitNotified: boolean;
}

function clampGuestPtyCols(cols: number | undefined): number {
  if (typeof cols !== 'number' || !Number.isFinite(cols)) {
    return DEFAULT_GUEST_PTY_COLS;
  }
  return Math.max(MIN_GUEST_PTY_COLS, Math.min(MAX_GUEST_PTY_COLS, Math.floor(cols)));
}

function clampGuestPtyRows(rows: number | undefined): number {
  if (typeof rows !== 'number' || !Number.isFinite(rows)) {
    return DEFAULT_GUEST_PTY_ROWS;
  }
  return Math.max(MIN_GUEST_PTY_ROWS, Math.min(MAX_GUEST_PTY_ROWS, Math.floor(rows)));
}

function trimUtf8StringTail(input: string, maxBytes: number): string {
  const totalBytes = Buffer.byteLength(input, 'utf8');
  if (totalBytes <= maxBytes) {
    return input;
  }
  const approxStart = Math.max(0, input.length - maxBytes);
  let sliced = input.slice(approxStart);
  if (sliced.length > 0) {
    const firstCode = sliced.charCodeAt(0);
    if (firstCode >= 0xdc00 && firstCode <= 0xdfff) {
      sliced = sliced.slice(1);
    }
  }
  while (Buffer.byteLength(sliced, 'utf8') > maxBytes && sliced.length > 0) {
    const excessBytes = Buffer.byteLength(sliced, 'utf8') - maxBytes;
    const dropChars = Math.max(1, Math.ceil(excessBytes / 4));
    sliced = sliced.slice(dropChars);
    if (sliced.length > 0) {
      const code = sliced.charCodeAt(0);
      if (code >= 0xdc00 && code <= 0xdfff) {
        sliced = sliced.slice(1);
      }
    }
  }
  return sliced;
}

function normalizeGuestOpenUrlSource(candidate: unknown): GuestOpenUrlSource {
  if (
    candidate === 'claude-desktop' ||
    candidate === 'claude-code' ||
    candidate === 'xdg-open'
  ) {
    return candidate;
  }
  return 'xdg-open';
}

function hasControlOrWhitespaceCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

const GUEST_OPEN_URL_SHELL_METACHAR_REGEX = /[`$\\;|<>"']/;

function validateGuestOpenHttpUrl(candidate: unknown): string | null {
  if (typeof candidate !== 'string') {
    return null;
  }
  const trimmed = candidate.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 8192 ||
    hasControlOrWhitespaceCharacters(trimmed) ||
    GUEST_OPEN_URL_SHELL_METACHAR_REGEX.test(trimmed)
  ) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (!parsed.hostname || parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  if (parsed.protocol === 'https:') {
    return parsed.href;
  }
  if (parsed.protocol === 'http:') {
    const hostLower = parsed.hostname.toLowerCase();
    if (hostLower === 'localhost' || hostLower === '127.0.0.1' || hostLower === '[::1]') {
      return parsed.href;
    }
  }
  return null;
}

function assertValidClaudeProtocolUrl(rawClaudeUrl: string): string {
  if (typeof rawClaudeUrl !== 'string' || rawClaudeUrl.length === 0) {
    throw new Error('Fail-closed: claudeUrl must be a non-empty claude:// URI string.');
  }
  if (rawClaudeUrl.length > 4096) {
    throw new Error('Fail-closed: claudeUrl exceeds maximum length of 4096 bytes.');
  }
  if (hasControlOrWhitespaceCharacters(rawClaudeUrl) || rawClaudeUrl.includes('$(')) {
    throw new Error(
      'Security violation: claudeUrl contains control, whitespace, or subshell characters.',
    );
  }
  if (
    !STRICT_CLAUDE_PROTOCOL_URL_REGEX.test(rawClaudeUrl) ||
    /^claude:\/\/\/?$/.test(rawClaudeUrl)
  ) {
    const safePrefix = (rawClaudeUrl.split(/[?#]/, 1)[0] ?? '').slice(0, 64);
    throw new Error(
      `Fail-closed: Invalid claude:// protocol URI "${safePrefix}".`,
    );
  }
  return rawClaudeUrl;
}

function parseAndRewriteLoopbackOAuthCallbackUrl(rawUrl: string): {
  relayUrl: string;
  rewrittenUrl: string;
  callbackOrigin: string;
  pathname: string;
  expectedHostHeader: string;
  port: number;
} {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    throw new Error('Fail-closed: OAuth loopback callback URL must be a non-empty string.');
  }
  if (rawUrl.length > 8192) {
    throw new Error('Fail-closed: OAuth loopback callback URL exceeds 8192 bytes.');
  }
  if (hasControlOrWhitespaceCharacters(rawUrl) || rawUrl.includes('$(')) {
    throw new Error(
      'Security violation: OAuth loopback callback URL contains control, whitespace, or subshell characters.',
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Fail-closed: OAuth loopback callback URL is not a valid URL.');
  }

  if (parsed.protocol !== 'http:') {
    throw new Error(
      `Fail-closed: OAuth loopback callback must use plain "http:" loopback scheme (received "${parsed.protocol}").`,
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error(
      'Security violation: OAuth loopback callback URL must not include userinfo credentials.',
    );
  }

  const hostLower = parsed.hostname.toLowerCase();
  if (hostLower !== 'localhost' && hostLower !== '127.0.0.1' && hostLower !== '[::1]') {
    throw new Error(
      `Security violation: OAuth loopback callback host "${parsed.hostname}" is not an allowed loopback address (localhost, 127.0.0.1, or [::1]).`,
    );
  }

  // Verify raw authority contains an explicit numeric port (reject default port 80, leading zeros, & out-of-range ports before URL normalization).
  const authorityMatch = /^http:\/\/(?:\[::1\]|localhost|127\.0\.0\.1):([1-9][0-9]*)(?:[/?#]|$)/i.exec(
    rawUrl,
  );
  const rawPortStr = authorityMatch?.[1];
  if (!rawPortStr || !parsed.port) {
    throw new Error(
      'Fail-closed: OAuth loopback callback URL must specify an explicit TCP port (1..65535).',
    );
  }
  const port = Number(rawPortStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `Fail-closed: OAuth loopback callback port "${rawPortStr}" is outside valid range 1..65535.`,
    );
  }
  if (isReservedGuestLoopbackPort(port)) {
    throw new Error(
      `Security violation: OAuth loopback callback port ${port} is reserved for internal guest services (CDP 9229, VNC 5900-5999, X11 6000-6063).`,
    );
  }

  const pathname = parsed.pathname || '/';
  const callbackOrigin = `http://${hostLower}:${port}`;
  const expectedHostHeader = `${hostLower}:${port}`;
  const relayUrl = `${callbackOrigin}${pathname}${parsed.search}`;
  const rewrittenUrl = `http://127.0.0.1:${port}${pathname}${parsed.search}`;
  return {
    relayUrl,
    rewrittenUrl,
    callbackOrigin,
    pathname,
    expectedHostHeader,
    port,
  };
}

function assertStrictProfileUuid(profileId: string): string {
  const trimmed = typeof profileId === 'string' ? profileId.trim() : '';
  if (!STRICT_PROFILE_UUID_REGEX.test(trimmed)) {
    throw new Error(`Invalid profile.id "${profileId}": must be a strict RFC UUID.`);
  }
  return trimmed;
}

function assertValidSnapshotId(snapshotId: string): string {
  const trimmed = typeof snapshotId === 'string' ? snapshotId.trim() : '';
  if (!SAFE_SNAPSHOT_ID_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid snapshotId "${snapshotId}": must match ${SAFE_SNAPSHOT_ID_REGEX.source}.`,
    );
  }
  return trimmed;
}

function assertValidGuestProxyUrl(rawUrl: string, contextLabel: string): string {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    throw new Error(
      `Fail-closed: ${contextLabel} requires a non-empty proxyUrl so guest operations never use a direct ISP connection.`,
    );
  }
  if (!SAFE_GUEST_PROXY_URL_REGEX.test(trimmed)) {
    throw new Error(
      `Invalid proxyUrl "${rawUrl}" for ${contextLabel}: must match ${SAFE_GUEST_PROXY_URL_REGEX.source}.`,
    );
  }
  return trimmed;
}

function validateGuestRelativePath(
  rawPath: string | undefined,
  opts: { allowEmpty: boolean; label: string },
): string {
  const raw = rawPath ?? '';
  if (raw.includes('\0') || raw.includes('\r') || raw.includes('\n')) {
    throw new Error(`Security violation: ${opts.label} contains forbidden control or NUL characters.`);
  }
  if (raw.includes('\\')) {
    throw new Error(`Security violation: ${opts.label} must not contain backslashes.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    if (opts.allowEmpty) {
      return '';
    }
    throw new Error(`${opts.label} must be a non-empty relative path.`);
  }
  if (trimmed.startsWith('/') || /^[A-Za-z]:/.test(trimmed)) {
    throw new Error(`Security violation: ${opts.label} must be relative and must not start with "/".`);
  }
  const segments = trimmed.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`Security violation: ${opts.label} contains invalid or ".." traversal segment.`);
    }
  }
  return segments.join('/');
}

function sanitizeTelemetryEmail(candidate: unknown): string | null {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!SAFE_TELEMETRY_EMAIL_REGEX.test(trimmed)) return null;
  return trimmed;
}

function sanitizeTelemetryPlan(candidate: unknown): string | null {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!SAFE_TELEMETRY_PLAN_REGEX.test(trimmed)) return null;
  if (/^(sk-|eyJ|Bearer\b|sessionKey)/i.test(trimmed)) return null;
  return trimmed;
}
const SAFE_PURGE_PROFILE_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;
const SAFE_GUEST_ACCOUNT_REGEX = /^[a-z][a-z0-9_]{2,23}$/;
const GUEST_PROVISION_READINESS_PROBE_SCRIPT = [
  'sandbox_needs_setup() {',
  '  local helper',
  '  while IFS= read -r helper; do',
  '    case "$helper" in /usr/lib/*/chrome-sandbox|/opt/*/chrome-sandbox) ;; *) continue ;; esac',
  '    if [[ -f "$helper" && ! -L "$helper" && "$(stat -c %u:%g:%a -- "$helper")" != 0:0:4755 ]]; then return 0; fi',
  '  done < <(dpkg-query -L claude-desktop 2>/dev/null)',
  '  return 1',
  '}',
  'if command -v Xvnc >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && command -v socat >/dev/null 2>&1 && command -v vncpasswd >/dev/null 2>&1 &&',
  '   (command -v claude >/dev/null 2>&1 || [[ -x /usr/local/bin/claude ]] || [[ -f /etc/claude-vm/guest-provisioned ]]) &&',
  '   (command -v claude-desktop >/dev/null 2>&1 || [[ -f /etc/claude-vm/guest-provisioned ]]); then',
  '  if [[ -f /etc/claude-vm/guest-provisioned && ! -f /etc/claude-vm/guest-cache-compacted ]]; then',
  '    echo READY_NEEDS_COMPACT',
  '  elif sandbox_needs_setup || { [[ -f /etc/claude-vm/guest-provisioned && ! -f /run/claudedeck/.claude-desktop-ensured ]] &&',
  '       (! command -v claude-desktop >/dev/null 2>&1 || ! command -v ps >/dev/null 2>&1 || ! command -v gio >/dev/null 2>&1); }; then',
  '    echo READY_NEEDS_DESKTOP',
  '  else echo READY; fi',
  'else echo MISSING; fi',
].join('\n');

function isAsarSegmentPath(candidatePath: string): boolean {
  const normalized = candidatePath.replace(/\\/g, '/').toLowerCase();
  return (
    normalized.includes('.asar/') ||
    normalized.endsWith('.asar') ||
    normalized.split('/').some((seg) => seg.endsWith('.asar'))
  );
}

function isSafePosixExtraBinDir(dirPath: string, targetPlatform: NodeJS.Platform): boolean {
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

function computeStatAllocatedBytes(st: fs.Stats): number {
  if (process.platform === 'win32') {
    return st.size;
  }
  return typeof st.blocks === 'number' ? st.blocks * 512 : st.size;
}

function formatHumanBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[idx]}`;
}

async function isSafeNonSymlinkDirectoryChain(
  rootDir: string,
  targetDir: string,
): Promise<boolean> {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetDir);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return false;
  }

  let rootStat: fs.Stats;
  try {
    rootStat = await fs.promises.lstat(resolvedRoot);
  } catch {
    return false;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return false;
  }

  if (rel === '') {
    return true;
  }

  const segments = rel.split(path.sep).filter((part) => part.length > 0);
  let current = resolvedRoot;
  for (const seg of segments) {
    current = path.join(current, seg);
    let segStat: fs.Stats;
    try {
      segStat = await fs.promises.lstat(current);
    } catch {
      return false;
    }
    if (segStat.isSymbolicLink() || !segStat.isDirectory()) {
      return false;
    }
  }
  return true;
}

async function measureDirectoryFootprint(
  rootDir: string,
  targetDir: string,
  seenInodes: Set<string> = new Set<string>(),
): Promise<{ allocatedBytes: number; logicalBytes: number }> {
  if (!(await isSafeNonSymlinkDirectoryChain(rootDir, targetDir))) {
    return { allocatedBytes: 0, logicalBytes: 0 };
  }

  let allocatedBytes = 0;
  let logicalBytes = 0;
  const stack: string[] = [path.resolve(targetDir)];

  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: string[];
    try {
      entries = await fs.promises.readdir(current);
    } catch {
      continue;
    }
    for (const entryName of entries) {
      const fullPath = path.join(current, entryName);
      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        continue;
      }
      if (st.isDirectory()) {
        stack.push(fullPath);
      } else if (st.isFile()) {
        if (st.dev !== 0 || st.ino !== 0) {
          const inodeKey = `${st.dev}:${st.ino}`;
          if (seenInodes.has(inodeKey)) {
            continue;
          }
          seenInodes.add(inodeKey);
        }
        allocatedBytes += computeStatAllocatedBytes(st);
        logicalBytes += st.size;
      }
    }
  }

  return { allocatedBytes, logicalBytes };
}

async function removeNonSymlinkCachedBlobs(
  rootDir: string,
  downloadDir: string,
): Promise<void> {
  if (!(await isSafeNonSymlinkDirectoryChain(rootDir, downloadDir))) {
    return;
  }

  const walkAndRemove = async (dirPath: string, isTopDownloadDir: boolean): Promise<void> => {
    let entries: string[];
    try {
      entries = await fs.promises.readdir(dirPath);
    } catch {
      return;
    }
    for (const entryName of entries) {
      const fullPath = path.join(dirPath, entryName);
      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        // Strictly ignore symlinks; never follow or traverse outside downloadDir
        continue;
      }
      if (st.isDirectory()) {
        await walkAndRemove(fullPath, false);
        await fs.promises.rmdir(fullPath).catch(() => undefined);
      } else if (st.isFile()) {
        await fs.promises.unlink(fullPath);
      }
    }
    if (!isTopDownloadDir) {
      await fs.promises.rmdir(dirPath).catch(() => undefined);
    }
  };

  await walkAndRemove(path.resolve(downloadDir), true);
}

function isLocalTcpPortAccepting(host: string, port: number, timeoutMs = 300): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host, port });
    let settled = false;
    const finish = (accepting: boolean): void => {
      if (settled) return;
      settled = true;
      sock.removeAllListeners();
      sock.destroy();
      resolve(accepting);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once('connect', () => finish(true));
    sock.once('error', () => finish(false));
  });
}

async function ensureLocalVncPortFreeBeforeStart(
  host: string,
  port: number,
  profileName: string,
  graceWindowMs = 600,
): Promise<void> {
  const deadline = Date.now() + graceWindowMs;
  while (await isLocalTcpPortAccepting(host, port, 250)) {
    if (Date.now() >= deadline) {
      throw new Error(
        `Fail-closed: Host VNC port ${host}:${port} is already in use by another process before starting profile "${profileName}". Stop the conflicting host process or use a non-colliding port.`,
      );
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

function waitForLocalRfbBanner(host: string, port: number, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = (): void => {
      const sock = net.createConnection({ host, port });
      let settled = false;
      const chunks: Buffer[] = [];
      let bufferedLen = 0;

      const done = (ok: boolean, reason?: string, fatal = false): void => {
        if (settled) return;
        settled = true;
        sock.removeAllListeners();
        sock.destroy();
        if (ok) {
          resolve();
          return;
        }
        if (fatal) {
          reject(
            new Error(
              `Fail-closed: VNC endpoint ${host}:${port} did not return a valid RFB 003. greeting (${reason ?? 'protocol mismatch'}).`,
            ),
          );
          return;
        }
        if (Date.now() >= deadline) {
          reject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for RFB VNC endpoint ${host}:${port} (${reason ?? 'unreachable'}).`,
            ),
          );
          return;
        }
        setTimeout(attempt, 250);
      };

      sock.setTimeout(1_500, () => done(false, 'RFB banner timeout'));
      sock.on('data', (chunk: Buffer) => {
        chunks.push(chunk);
        bufferedLen += chunk.length;
        if (bufferedLen >= 8) {
          const head = Buffer.concat(chunks, bufferedLen).subarray(0, 8).toString('ascii');
          if (head === 'RFB 003.') {
            done(true);
          } else {
            done(false, `unexpected banner "${head.replace(/[^\x20-\x7e]/g, '?')}"`, true);
          }
        }
      });
      sock.once('end', () => {
        if (bufferedLen > 0) {
          const head = Buffer.concat(chunks, bufferedLen)
            .subarray(0, Math.min(8, bufferedLen))
            .toString('ascii');
          if (! 'RFB 003.'.startsWith(head)) {
            done(false, `unexpected short banner "${head.replace(/[^\x20-\x7e]/g, '?')}"`, true);
            return;
          }
        }
        done(false, 'connection closed before RFB banner');
      });
      sock.once('close', () => done(false, 'connection closed before RFB banner'));
      sock.once('error', (err) => done(false, err.message));
    };
    attempt();
  });
}

async function computeDirectoryBytesWithCeiling(
  rootDir: string,
  maxBytes: number,
  requireWritable: boolean,
): Promise<number> {
  await fs.promises.access(
    rootDir,
    requireWritable ? fs.constants.R_OK | fs.constants.W_OK : fs.constants.R_OK,
  );
  const canonicalRoot = fs.realpathSync(rootDir);
  const isWithinCanonicalRoot = (candidatePath: string): boolean => {
    const rel = path.relative(canonicalRoot, candidatePath);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };

  let total = 0;
  const stack: Array<{ dir: string; ancestors: ReadonlySet<string> }> = [
    { dir: canonicalRoot, ancestors: new Set([canonicalRoot]) },
  ];
  while (stack.length > 0) {
    const { dir: current, ancestors } = stack.pop()!;
    const entries = await fs.promises.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      const st = await fs.promises.lstat(fullPath);
      if (st.isSymbolicLink()) {
        const relEntry = path.relative(canonicalRoot, fullPath);
        const rawLinkTarget = await fs.promises.readlink(fullPath);
        const lexicalTarget = path.resolve(path.dirname(fullPath), rawLinkTarget);
        if (!isWithinCanonicalRoot(lexicalTarget)) {
          throw new Error(
            `Security violation: symbolic link "${relEntry}" points outside authorized mount root.`,
          );
        }
        let resolvedRealTarget: string;
        try {
          resolvedRealTarget = fs.realpathSync(fullPath);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code;
          if (code === 'ENOENT') {
            throw new Error(
              `Symbolic link "${relEntry}" is broken and cannot be hot-staged.`,
            );
          }
          throw new Error(
            `Security violation: unable to resolve symbolic link "${relEntry}".`,
          );
        }
        if (!isWithinCanonicalRoot(resolvedRealTarget)) {
          throw new Error(
            `Security violation: symbolic link "${relEntry}" resolves outside authorized mount root.`,
          );
        }
        const targetStat = await fs.promises.stat(resolvedRealTarget);
        if (targetStat.isDirectory()) {
          if (ancestors.has(resolvedRealTarget)) {
            throw new Error(`Symbolic link cycle detected at "${relEntry}".`);
          }
          const nextAncestors = new Set(ancestors);
          nextAncestors.add(resolvedRealTarget);
          stack.push({ dir: resolvedRealTarget, ancestors: nextAncestors });
        } else if (targetStat.isFile()) {
          total += targetStat.size;
          if (total > maxBytes) {
            throw new Error(
              `Directory exceeds ${Math.round(maxBytes / (1024 * 1024))} MB hot-staging limit.`,
            );
          }
        }
        continue;
      }
      if (st.isDirectory()) {
        const nextAncestors = new Set(ancestors);
        nextAncestors.add(fullPath);
        stack.push({ dir: fullPath, ancestors: nextAncestors });
      } else if (st.isFile()) {
        total += st.size;
        if (total > maxBytes) {
          throw new Error(`Directory exceeds ${Math.round(maxBytes / (1024 * 1024))} MB hot-staging limit.`);
        }
      }
    }
  }
  return total;
}

function normalizeLimaMountsKey(mounts: readonly LimaMountSpec[]): string {
  return JSON.stringify(
    [...mounts]
      .map((m) => ({
        location: path.resolve(m.location),
        mountPoint: m.mountPoint,
        writable: Boolean(m.writable),
      }))
      .sort((a, b) => a.mountPoint.localeCompare(b.mountPoint)),
  );
}

function parseLimaListStatuses(stdout: string): Map<string, string> {
  const statuses = new Map<string, string>();
  const trimmed = stdout.trim();
  if (!trimmed) {
    return statuses;
  }
  for (const line of trimmed.split(/\r?\n/)) {
    const cleanLine = line.trim();
    if (!cleanLine || !cleanLine.startsWith('{')) {
      continue;
    }
    try {
      const parsed = JSON.parse(cleanLine) as { name?: unknown; status?: unknown };
      if (typeof parsed.name === 'string' && typeof parsed.status === 'string') {
        statuses.set(parsed.name, parsed.status);
      }
    } catch {
      // Ignore non-JSON diagnostic lines
    }
  }
  return statuses;
}

const UNIX_LIMACTL_SEARCH_PATHS: readonly string[] = [
  '/opt/homebrew/bin/limactl',
  '/usr/local/bin/limactl',
  '/usr/bin/limactl',
];

const WINDOWS_LIMACTL_SEARCH_PATHS: readonly string[] = [
  'C:\\Program Files\\Docker\\Docker\\resources\\bin\\limactl.exe',
  'C:\\Program Files\\Lima\\bin\\limactl.exe',
  'C:\\ProgramData\\chocolatey\\bin\\limactl.exe',
  'C:\\Windows\\System32\\limactl.exe',
];

export interface DetectLimactlBinaryOptions {
  platform?: NodeJS.Platform;
  searchPaths?: readonly string[];
  extraBinDirs?: readonly string[];
}

export function detectLimactlBinary(options: DetectLimactlBinaryOptions = {}): string | null {
  const targetPlatform = options.platform ?? process.platform;
  const exeName = targetPlatform === 'win32' ? 'limactl.exe' : 'limactl';
  const extraCandidates = (options.extraBinDirs ?? [])
    .map((dir) => dir.trim())
    .filter((dir) => isSafePosixExtraBinDir(dir, targetPlatform))
    .map((dir) => path.join(dir, exeName));
  const defaultPaths =
    options.searchPaths ??
    (targetPlatform === 'win32' ? WINDOWS_LIMACTL_SEARCH_PATHS : UNIX_LIMACTL_SEARCH_PATHS);
  const searchPaths = [...extraCandidates, ...defaultPaths];
  for (const candidate of searchPaths) {
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        continue;
      }
      fs.accessSync(
        candidate,
        targetPlatform === 'win32' ? fs.constants.R_OK : fs.constants.X_OK,
      );
      return candidate;
    } catch {
      // continue scanning standard paths
    }
  }
  return null;
}

function getSafeHostUsername(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

function cloneRuntimeInfo(info: RuntimeInstanceInfo): RuntimeInstanceInfo {
  return {
    ...info,
    activeSurfaces: [...info.activeSurfaces],
    appliedEnv: { ...info.appliedEnv },
    mountedPaths: info.mountedPaths.map((m) => ({ ...m })),
  };
}

/**
 * Orchestrates per-profile isolated runtimes across `local-container`, `local-vm`,
 * `remote-vps` (over SHA-256 cert-pinned WSS `TunnelClient`), and `preview-sandbox`,
 * enforcing the mandatory fail-closed preflight security gate before any runtime boots.
 */
export class ProfileRuntimeManager {
  private readonly workRootDir: string;
  private readonly verifyEgress: (profile: Profile) => Promise<EgressCheckResult>;
  private readonly buildChromiumArgs?: BuildChromiumArgsFn;
  private readonly secretLookup?: SecretLookupFn;
  private readonly autoExecLima: boolean;
  private readonly extraBinDirs?: readonly string[];
  private readonly limaHomeDirOverride?: string;
  private readonly limaVmName: string;
  private readonly guestScriptsDir?: string;
  private readonly enableWsVncBridge: boolean;
  private readonly vncTargetPortOverride?: VncTargetPortOverrideFn;
  private readonly proxyGatewayIp?: string;
  private readonly hostHomeDir: string;
  private readonly hostUsername?: string;
  private readonly tunnelResilience?: RemoteTunnelResilienceOptions;
  private readonly limactlBinaryOverride?: string | null;
  private readonly limaCommandRunner?: LimaExecCommandFn;
  private readonly guestHelperExecRunner?: LimaExecCommandFn;
  private readonly ptySpawner?: GuestPtySpawnerFn;
  private readonly maxHotStageMountBytes: number;
  private readonly enableLimaGuestCleanup?: boolean;
  private onRuntimeUnexpectedExit?: (profileId: string, reason: string) => void;
  private readonly healthMonitorIntervalMs?: number;

  private readonly runtimes = new Map<string, ActiveManagedRuntime>();
  private readonly guestPtySessions = new Map<string, ActiveGuestPtySession>();
  private readonly guestOpenUrlWatchers = new Map<string, () => void>();
  private readonly inFlightLimaStarts = new Map<
    string,
    { vmName: string; mounts: readonly AuthorizedMount[] }
  >();
  private readonly stoppingProfileIds = new Set<string>();
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();
  private readonly profileMutexes = new Map<string, Promise<void>>();
  private readonly pendingPurgeProfileIds = new Set<string>();
  private pendingPurgesLoaded = false;
  private limaLifecycleMutex: Promise<void> = Promise.resolve();
  private activeLimaLifecycleOps = 0;
  private healthMonitorTimer: NodeJS.Timeout | null = null;
  private isReconcilingRuntimes = false;

  constructor(options: ProfileRuntimeManagerOptions) {
    if (!options.workRootDir || options.workRootDir.trim() === '') {
      throw new Error('ProfileRuntimeManager requires a non-empty workRootDir.');
    }
    this.workRootDir = path.resolve(options.workRootDir);
    this.verifyEgress = options.verifyEgress;
    this.buildChromiumArgs = options.buildChromiumArgs;
    this.secretLookup = options.secretLookup ?? options.resolveSecret;
    this.autoExecLima = options.autoExecLima ?? false;
    if (options.extraBinDirs) {
      const cleanedDirs = options.extraBinDirs
        .map((dir) => dir.trim())
        .filter((dir) => dir.length > 0)
        .map((dir) => path.resolve(dir));
      this.extraBinDirs = cleanedDirs.length > 0 ? cleanedDirs : undefined;
    }
    this.limaHomeDirOverride = options.limaHomeDir;
    this.limaVmName = options.limaVmName?.trim() || DEFAULT_LIMA_VM_NAME;
    this.guestScriptsDir = options.guestScriptsDir;
    this.enableWsVncBridge = options.enableWsVncBridge ?? true;
    this.vncTargetPortOverride = options.vncTargetPortOverride;
    this.proxyGatewayIp = options.proxyGatewayIp;
    this.hostHomeDir = options.hostHomeDir ?? os.homedir();
    this.hostUsername = options.hostUsername ?? getSafeHostUsername();
    this.tunnelResilience = options.tunnelResilience;
    this.limactlBinaryOverride = options.limactlBinaryOverride;
    this.limaCommandRunner = options.limaCommandRunner;
    this.guestHelperExecRunner = options.guestHelperExecRunner;
    this.ptySpawner = options.ptySpawner;
    this.maxHotStageMountBytes = Math.max(
      1024,
      options.maxHotStageMountBytes ?? DEFAULT_MAX_HOT_STAGE_MOUNT_BYTES,
    );
    this.enableLimaGuestCleanup = options.enableLimaGuestCleanup;
    this.onRuntimeUnexpectedExit = options.onRuntimeUnexpectedExit;
    this.healthMonitorIntervalMs = options.healthMonitorIntervalMs;
  }

  public setOnRuntimeUnexpectedExit(
    handler: ((profileId: string, reason: string) => void) | undefined,
  ): void {
    this.onRuntimeUnexpectedExit = handler;
    this.syncHealthMonitorTimer();
  }

  private isLocalLimaRuntime(profile: Pick<Profile, 'runtimeMode'>): boolean {
    return profile.runtimeMode === 'local-vm' || profile.runtimeMode === 'local-container';
  }

  private resolveLimactlBinary(): string | null {
    if (this.limactlBinaryOverride !== undefined) {
      return this.limactlBinaryOverride;
    }
    return detectHostRuntimeCapabilities({ extraBinDirs: this.extraBinDirs }).limactlPath;
  }

  public resolveHostGuestScriptsDir(): string | null {
    const candidates: string[] = [];

    if (this.guestScriptsDir && this.guestScriptsDir.trim().length > 0) {
      const trimmed = this.guestScriptsDir.trim();
      if (!isAsarSegmentPath(trimmed)) {
        candidates.push(path.resolve(trimmed));
      }
    }

    const resourcesPath = (process as NodeJS.Process & { resourcesPath?: unknown }).resourcesPath;
    if (typeof resourcesPath === 'string' && resourcesPath.trim().length > 0) {
      const resGuestDir = path.join(resourcesPath.trim(), 'guest');
      if (!isAsarSegmentPath(resGuestDir)) {
        candidates.push(path.resolve(resGuestDir));
      }
    }

    try {
      const modulePath = fileURLToPath(import.meta.url);
      if (!isAsarSegmentPath(modulePath)) {
        const repoGuestDir = path.resolve(path.dirname(modulePath), '../../../guest');
        if (!isAsarSegmentPath(repoGuestDir)) {
          candidates.push(repoGuestDir);
        }
      }
    } catch {
      // ignore URL resolution errors in non-file environments
    }

    for (const candidate of candidates) {
      if (
        !candidate ||
        candidate.includes('\0') ||
        candidate.includes('\r') ||
        candidate.includes('\n') ||
        isAsarSegmentPath(candidate)
      ) {
        continue;
      }
      try {
        const st = fs.statSync(candidate);
        if (
          st.isDirectory() &&
          (fs.existsSync(path.join(candidate, 'profile-netns-init.sh')) ||
            fs.existsSync(path.join(candidate, 'install-claude-guest.sh')))
        ) {
          return candidate;
        }
      } catch {
        // continue scanning candidates
      }
    }

    return null;
  }

  private resolveHostInstallClaudeGuestScript(): string {
    const resolvedDir = this.resolveHostGuestScriptsDir();
    if (resolvedDir) {
      const resolvedInstallScript = path.join(resolvedDir, 'install-claude-guest.sh');
      if (fs.existsSync(resolvedInstallScript)) {
        return resolvedInstallScript;
      }
    }

    const fallbackDirs = [
      path.resolve(this.workRootDir, 'guest'),
      path.resolve(this.workRootDir, '..', 'guest'),
      path.resolve(this.workRootDir, '..', '..', 'guest'),
    ];
    for (const dir of fallbackDirs) {
      if (isAsarSegmentPath(dir)) {
        continue;
      }
      const candidate = path.join(dir, 'install-claude-guest.sh');
      if (
        !candidate.includes('\0') &&
        !candidate.includes('\r') &&
        !candidate.includes('\n') &&
        fs.existsSync(candidate)
      ) {
        return candidate;
      }
    }

    throw new Error(
      'Cannot locate host guest provisioning script "guest/install-claude-guest.sh".',
    );
  }

  private async syncGuestScriptsIntoLimaVmLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    vmName: string,
  ): Promise<boolean> {
    const resolvedGuestDir = this.resolveHostGuestScriptsDir();
    if (!resolvedGuestDir) {
      return false;
    }
    const netnsScriptHost = path.join(resolvedGuestDir, 'profile-netns-init.sh');
    const installScriptHost = path.join(resolvedGuestDir, 'install-claude-guest.sh');
    if (!fs.existsSync(netnsScriptHost) || !fs.existsSync(installScriptHost)) {
      return false;
    }

    await this.execLimaRaw(
      limactlBin,
      ['copy', netnsScriptHost, `${vmName}:/tmp/claudedeck-profile-netns-init.sh`],
      limaEnv,
      30_000,
    );
    await this.execLimaRaw(
      limactlBin,
      ['copy', installScriptHost, `${vmName}:/tmp/claudedeck-install-claude-guest.sh`],
      limaEnv,
      30_000,
    );
    await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        vmName,
        '--',
        'sudo',
        '-n',
        '/bin/bash',
        '-c',
        [
          'set -euo pipefail',
          'install -d -m 0755 -o root -g root /opt/claudedeck/guest',
          'install -d -m 0711 -o root -g root /var/lib/claudedeck',
          'install -d -m 0700 -o root -g root /var/lib/claudedeck/mounts /var/lib/claudedeck/host-mounts',
          'install -m 0755 -o root -g root /tmp/claudedeck-profile-netns-init.sh /opt/claudedeck/guest/profile-netns-init.sh',
          'install -m 0755 -o root -g root /tmp/claudedeck-install-claude-guest.sh /opt/claudedeck/guest/install-claude-guest.sh',
          'rm -f /tmp/claudedeck-profile-netns-init.sh /tmp/claudedeck-install-claude-guest.sh',
        ].join('\n'),
      ],
      limaEnv,
      30_000,
    );
    return true;
  }

  private async ensureGuestPackagesProvisionedLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    rootDir: string,
    vmName: string,
    syncedGuestScripts: boolean,
    proxyUrl?: string | null,
  ): Promise<'already-ready' | 'compacted' | 'ensured-desktop' | 'provisioned'> {
    const validatedProxyUrl =
      typeof proxyUrl === 'string' && proxyUrl.trim().length > 0
        ? assertValidGuestProxyUrl(proxyUrl, 'ensureGuestPackagesProvisionedLocked')
        : null;
    const proxyArgs = validatedProxyUrl ? ['--proxy-url', validatedProxyUrl] : [];

    const probeRes = await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        vmName,
        '--',
        'bash',
        '-c',
        GUEST_PROVISION_READINESS_PROBE_SCRIPT,
      ],
      limaEnv,
      20_000,
    );

    const probeState = String(probeRes.stdout).trim();
    if (probeState === 'READY_NEEDS_COMPACT') {
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          '--compact-caches',
        ],
        limaEnv,
        120_000,
      ).catch(() => undefined);
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          '--ensure-claude-desktop',
          ...proxyArgs,
        ],
        limaEnv,
        300_000,
      ).catch(() => undefined);
      await this.pruneHostLimaDownloadsBestEffort(limactlBin, limaEnv, rootDir);
      return 'compacted';
    }

    if (probeState === 'READY_NEEDS_DESKTOP') {
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          '--ensure-claude-desktop',
          ...proxyArgs,
        ],
        limaEnv,
        300_000,
      ).catch(() => undefined);
      await this.pruneHostLimaDownloadsBestEffort(limactlBin, limaEnv, rootDir);
      return 'ensured-desktop';
    }

    if (probeState === 'READY') {
      return 'already-ready';
    }

    if (syncedGuestScripts) {
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          ...proxyArgs,
        ],
        limaEnv,
        600_000,
      );
    } else {
      const installScriptPath = this.resolveHostInstallClaudeGuestScript();
      await this.execLimaRaw(
        limactlBin,
        ['copy', installScriptPath, `${vmName}:/tmp/claudedeck-warmup-install.sh`],
        limaEnv,
        30_000,
      );
      try {
        await this.execLimaRaw(
          limactlBin,
          [
            'shell',
            '--workdir',
            '/',
            vmName,
            '--',
            'sudo',
            '-n',
            'bash',
            '/tmp/claudedeck-warmup-install.sh',
            ...proxyArgs,
          ],
          limaEnv,
          600_000,
        );
      } finally {
        await this.execLimaRaw(
          limactlBin,
          ['shell', '--workdir', '/', vmName, '--', 'rm', '-f', '/tmp/claudedeck-warmup-install.sh'],
          limaEnv,
          15_000,
        ).catch(() => undefined);
      }
    }

    await this.pruneHostLimaDownloadsBestEffort(limactlBin, limaEnv, rootDir);
    return 'provisioned';
  }

  private peekLimaDirectories(): {
    rootDir: string;
    limaHome: string;
    tmpDir: string;
  } {
    let rootDir: string;
    if (this.limaHomeDirOverride && this.limaHomeDirOverride.trim().length > 0) {
      rootDir = path.resolve(this.limaHomeDirOverride);
    } else if (process.platform === 'darwin') {
      const uid = typeof process.getuid === 'function' ? String(process.getuid()) : 'user';
      rootDir = `/Users/Shared/.claude-vm-lima-${uid}`;
    } else {
      const dirName =
        typeof process.getuid === 'function'
          ? `claudedeck-lima-home-${String(process.getuid())}`
          : 'claudedeck-lima-home';
      rootDir = path.join(os.tmpdir(), dirName);
    }
    return {
      rootDir,
      limaHome: path.join(rootDir, 'lima'),
      tmpDir: path.join(rootDir, 'tmp'),
    };
  }

  private async runExclusiveLimaLifecycle<T>(fn: () => Promise<T>): Promise<T> {
    const previous = this.limaLifecycleMutex;
    let release!: () => void;
    const currentDone = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.limaLifecycleMutex = previous.then(() => currentDone);
    await previous;
    this.activeLimaLifecycleOps += 1;
    try {
      return await fn();
    } finally {
      this.activeLimaLifecycleOps = Math.max(0, this.activeLimaLifecycleOps - 1);
      release();
    }
  }

  private async resolveLimaDirectories(): Promise<{
    rootDir: string;
    limaHome: string;
    tmpDir: string;
  }> {
    const { rootDir, limaHome, tmpDir } = this.peekLimaDirectories();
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
    return { rootDir, limaHome, tmpDir };
  }

  private buildCleanLimaEnv(
    rootDir: string,
    limaHome: string,
    tz: string,
    posixLocale: string,
  ): Record<string, string> {
    const safeLocale = isAllowedPosixLocaleForMode(posixLocale, 'en_US')
      ? posixLocale
      : 'en_US.UTF-8';
    const safeExtraDirs =
      this.extraBinDirs && this.extraBinDirs.length > 0
        ? this.extraBinDirs.filter((dir) => {
            if (process.platform === 'win32') return true;
            try {
              const st = fs.statSync(dir);
              return st.isDirectory() && (st.mode & 0o022) === 0;
            } catch (err) {
              return (err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT';
            }
          })
        : [];
    const extraPathDirs = safeExtraDirs.length > 0 ? safeExtraDirs : undefined;
    const baseEnv = buildIsolatedHostToolEnv({
      scratchHomeDir: rootDir,
      tz,
      posixLocale: safeLocale,
      ...(extraPathDirs ? { extraPathDirs } : {}),
    });
    const limaEnv: Record<string, string> = {
      ...baseEnv,
      LIMA_HOME: limaHome,
    };
    assertZeroHostEnvLeak(limaEnv, {
      hostHomeDir: this.hostHomeDir,
      hostUsername: this.hostUsername,
      allowedScratchDirs: extraPathDirs,
    });
    return limaEnv;
  }

  private async execLimaRawWithStdin(
    binary: string,
    args: readonly string[],
    env: Record<string, string>,
    timeoutMs: number,
    stdin: Buffer,
  ): Promise<{ stdout: string; stderr: string }> {
    const maxBuffer = 16 * 1024 * 1024;
    return await new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
      let settled = false;
      let stdoutBytes = 0;
      let stderrBytes = 0;
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];

      const child = spawn(binary, [...args], {
        env,
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      const finishErr = (err: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(formatSanitizedLimaExecError(binary, args, err));
      };

      const timer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore kill errors
        }
        const err = new Error(`Command timed out after ${timeoutMs}ms`) as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: NodeJS.Signals | null;
          stdout?: string;
          stderr?: string;
        };
        err.killed = true;
        err.signal = 'SIGKILL';
        err.stdout = Buffer.concat(stdoutChunks).toString('utf8');
        err.stderr = Buffer.concat(stderrChunks).toString('utf8');
        finishErr(err);
      }, timeoutMs);

      child.stdout.on('data', (chunk: Buffer) => {
        stdoutBytes += chunk.byteLength;
        if (stdoutBytes > maxBuffer) {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          finishErr(new Error('stdout maxBuffer length exceeded'));
          return;
        }
        stdoutChunks.push(chunk);
      });

      child.stderr.on('data', (chunk: Buffer) => {
        stderrBytes += chunk.byteLength;
        if (stderrBytes > maxBuffer) {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          finishErr(new Error('stderr maxBuffer length exceeded'));
          return;
        }
        stderrChunks.push(chunk);
      });

      child.stdin.on('error', () => {
        // Ignore EPIPE when child exits before consuming all stdin
      });

      child.once('error', (err) => finishErr(err));
      child.once('close', (code, signal) => {
        if (settled) return;
        clearTimeout(timer);
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        if (code === 0 && !signal) {
          settled = true;
          resolve({ stdout, stderr });
          return;
        }
        const err = new Error(
          `Command failed with exit code ${String(code)}${signal ? ` (signal ${signal})` : ''}`,
        ) as Omit<NodeJS.ErrnoException, 'code'> & {
          code?: number | string;
          signal?: NodeJS.Signals | null;
          stdout?: string;
          stderr?: string;
        };
        err.code = code ?? undefined;
        err.signal = signal;
        err.stdout = stdout;
        err.stderr = stderr;
        finishErr(err);
      });

      child.stdin.end(stdin);
    });
  }

  private async execLimaRaw(
    binary: string,
    args: readonly string[],
    env: Record<string, string>,
    timeoutMs: number,
    stdin?: Buffer,
  ): Promise<{ stdout: string; stderr: string }> {
    if (this.limaCommandRunner) {
      try {
        return await this.limaCommandRunner(binary, args, {
          env,
          timeoutMs,
          ...(stdin !== undefined ? { stdin } : {}),
        });
      } catch (err) {
        throw formatSanitizedLimaExecError(binary, args, err);
      }
    }
    if (stdin !== undefined) {
      return await this.execLimaRawWithStdin(binary, args, env, timeoutMs, stdin);
    }
    try {
      const res = await execFileAsync(binary, [...args], {
        env,
        shell: false,
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 16 * 1024 * 1024,
      });
      return {
        stdout: typeof res.stdout === 'string' ? res.stdout : String(res.stdout),
        stderr: typeof res.stderr === 'string' ? res.stderr : String(res.stderr),
      };
    } catch (err) {
      throw formatSanitizedLimaExecError(binary, args, err);
    }
  }

  private async execLimaSpec(
    spec: HostCommandSpec,
    env: Record<string, string>,
    timeoutMs: number,
  ): Promise<{ stdout: string; stderr: string }> {
    return await this.execLimaRaw(spec.binary, spec.args, env, timeoutMs);
  }

  private hasRunningSiblingLimaProfile(excludeProfileId: string, vmName: string): boolean {
    for (const [otherId, active] of this.runtimes.entries()) {
      if (otherId === excludeProfileId || active.info.status !== 'running') {
        continue;
      }
      if (
        active.limaVmName === vmName ||
        active.info.runtimeMode === 'local-vm' ||
        (active.info.runtimeMode === 'local-container' && active.limaVmName !== null)
      ) {
        return true;
      }
    }
    for (const [otherId, inFlight] of this.inFlightLimaStarts.entries()) {
      if (otherId !== excludeProfileId && inFlight.vmName === vmName) {
        return true;
      }
    }
    return false;
  }

  private collectActiveLimaMounts(
    startingProfileId: string,
    startingValidatedMounts: readonly AuthorizedMount[],
    allConfiguredMounts?: readonly (AuthorizedMount & { profileId?: string })[],
  ): LimaMountSpec[] {
    const byMountPoint = new Map<string, LimaMountSpec>();
    const addSharedHostMount = (m: AuthorizedMount): void => {
      const resolvedLoc = path.resolve(m.hostPath);
      const hash = crypto.createHash('sha256').update(resolvedLoc).digest('hex').slice(0, 16);
      const modeTag = m.readOnly ? 'ro' : 'rw';
      const sharedMp = `/var/lib/claudedeck/host-mounts/${hash}-${modeTag}`;
      byMountPoint.set(sharedMp, {
        location: resolvedLoc,
        mountPoint: sharedMp,
        writable: !m.readOnly,
      });
    };

    for (const [otherId, active] of this.runtimes.entries()) {
      if (otherId === startingProfileId || active.info.status !== 'running' || !active.limaVmName) {
        continue;
      }
      for (const m of active.validatedMounts) {
        const mountPoint = `/var/lib/claudedeck/mounts/${otherId}/${m.guestAlias}`;
        byMountPoint.set(mountPoint, {
          location: m.hostPath,
          mountPoint,
          writable: !m.readOnly,
        });
        addSharedHostMount(m);
      }
    }

    for (const [otherId, inFlight] of this.inFlightLimaStarts.entries()) {
      if (otherId === startingProfileId) {
        continue;
      }
      for (const m of inFlight.mounts) {
        const mountPoint = `/var/lib/claudedeck/mounts/${otherId}/${m.guestAlias}`;
        byMountPoint.set(mountPoint, {
          location: m.hostPath,
          mountPoint,
          writable: !m.readOnly,
        });
        addSharedHostMount(m);
      }
    }

    for (const m of startingValidatedMounts) {
      const mountPoint = `/var/lib/claudedeck/mounts/${startingProfileId}/${m.guestAlias}`;
      byMountPoint.set(mountPoint, {
        location: m.hostPath,
        mountPoint,
        writable: !m.readOnly,
      });
      addSharedHostMount(m);
    }

    if (allConfiguredMounts && allConfiguredMounts.length > 0) {
      for (const rawMount of allConfiguredMounts) {
        try {
          const checked = validateAuthorizedMount(
            {
              hostPath: rawMount.hostPath,
              guestAlias: rawMount.guestAlias,
              readOnly: rawMount.readOnly,
            },
            [],
            {
              id: rawMount.id,
              homeDir: this.hostHomeDir,
            },
          );
          if (
            rawMount.profileId &&
            SAFE_UUID_LIKE_PROFILE_ID_REGEX.test(rawMount.profileId)
          ) {
            const mp = `/var/lib/claudedeck/mounts/${rawMount.profileId}/${checked.guestAlias}`;
            if (!byMountPoint.has(mp)) {
              byMountPoint.set(mp, {
                location: checked.hostPath,
                mountPoint: mp,
                writable: !checked.readOnly,
              });
            }
          }
          addSharedHostMount(checked);
        } catch {
          // Ignore invalid/unmounted paths from unrelated stopped profiles during pre-population
        }
      }
    }

    return Array.from(byMountPoint.values()).sort((a, b) =>
      a.mountPoint.localeCompare(b.mountPoint),
    );
  }

  private async ensureLimaBaseVmReady(
    limactlBin: string,
    limaEnv: Record<string, string>,
    rootDir: string,
    limaHome: string,
    vmName: string,
    profileId: string,
    profileValidatedMounts: readonly AuthorizedMount[],
    allConfiguredMounts?: readonly (AuthorizedMount & { profileId?: string })[],
    profileGuestUsers: readonly string[] = [],
    options?: { warmupOnly?: boolean; proxyUrl?: string },
  ): Promise<{
    mountsToHotStage: AuthorizedMount[];
    sharedBindSources: Map<string, string>;
    syncedGuestScripts: boolean;
  }> {
    return await this.runExclusiveLimaLifecycle(() =>
      this.ensureLimaBaseVmReadyLocked(
        limactlBin,
        limaEnv,
        rootDir,
        limaHome,
        vmName,
        profileId,
        profileValidatedMounts,
        allConfiguredMounts,
        profileGuestUsers,
        options,
      ),
    );
  }

  private async ensureLimaBaseVmReadyLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    rootDir: string,
    limaHome: string,
    vmName: string,
    profileId: string,
    profileValidatedMounts: readonly AuthorizedMount[],
    allConfiguredMounts?: readonly (AuthorizedMount & { profileId?: string })[],
    profileGuestUsers: readonly string[] = [],
    options?: { warmupOnly?: boolean; proxyUrl?: string },
  ): Promise<{
    mountsToHotStage: AuthorizedMount[];
    sharedBindSources: Map<string, string>;
    syncedGuestScripts: boolean;
  }> {
    const warmupOnly = options?.warmupOnly === true;
    const mountsToHotStage: AuthorizedMount[] = [];
    const sharedBindSources = new Map<string, string>();

    const desiredMounts = this.collectActiveLimaMounts(
      profileId,
      profileValidatedMounts,
      allConfiguredMounts,
    );
    const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 20_000);
    const statuses = parseLimaListStatuses(String(listRes.stdout));
    const existingStatus = statuses.get(vmName);

    if (existingStatus && existingStatus.trim().toLowerCase() === 'running') {
      await this.cancelBaseVmIdleShutdownLocked(limactlBin, limaEnv, vmName).catch(() => undefined);
    }

    if (!existingStatus) {
      const useVz = process.platform === 'darwin' && process.arch === 'arm64';
      const arch = process.arch === 'arm64' ? 'aarch64' : 'x86_64';
      const primaryImage =
        arch === 'aarch64' ? DEBIAN_13_PINNED_ARM64_IMAGE : DEBIAN_13_PINNED_AMD64_IMAGE;
      const fallbackImageLocation =
        arch === 'aarch64'
          ? 'https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2'
          : 'https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2';

      const baseYaml = stringifyYaml({
        minimumLimaVersion: '2.0.0',
        vmType: useVz ? 'vz' : 'qemu',
        os: 'Linux',
        arch,
        images: [
          primaryImage,
          {
            location: fallbackImageLocation,
            arch,
            variant: 'genericcloud',
          },
        ],
        cpus: 4,
        memory: '6GiB',
        disk: '32GiB',
        mountType: useVz ? 'virtiofs' : '9p',
        mounts: [...desiredMounts],
        ssh: {
          loadDotSSHPubKeys: false,
          forwardAgent: false,
        },
        containerd: {
          system: false,
          user: false,
        },
        hostResolver: {
          enabled: true,
        },
        env: {},
        provision: [
          {
            mode: 'system',
            script: [
              '#!/bin/bash',
              'set -euo pipefail',
              'if command -v systemctl >/dev/null 2>&1 && command -v resolvectl >/dev/null 2>&1; then',
              '  mkdir -p /etc/systemd/resolved.conf.d',
              '  printf "[Resolve]\\nLLMNR=no\\n" > /etc/systemd/resolved.conf.d/10-lima-disable-llmnr.conf',
              '  systemctl daemon-reload',
              '  systemctl restart systemd-resolved.service || true',
              'fi',
            ].join('\n'),
          },
        ],
      });
      const templatePath = path.join(rootDir, 'base-template.yaml');
      await fs.promises.writeFile(templatePath, baseYaml, { mode: 0o600 });
      await fs.promises.chmod(templatePath, 0o600);

      await this.execLimaRaw(
        limactlBin,
        ['start', '--tty=false', `--name=${vmName}`, templatePath],
        limaEnv,
        600_000,
      );
    } else {
      const instanceYamlPath = path.join(limaHome, vmName, 'lima.yaml');
      let mountsChanged = false;
      let currentMounts: LimaMountSpec[] = [];

      if (!warmupOnly && fs.existsSync(instanceYamlPath)) {
        const rawYaml = await fs.promises.readFile(instanceYamlPath, 'utf8');
        const parsed = (parseYaml(rawYaml) ?? {}) as Record<string, unknown>;
        const currentMountsRaw = Array.isArray(parsed.mounts) ? parsed.mounts : [];
        currentMounts = currentMountsRaw
          .filter(
            (item): item is Record<string, unknown> =>
              typeof item === 'object' && item !== null && !Array.isArray(item),
          )
          .filter(
            (item) =>
              typeof item.location === 'string' && typeof item.mountPoint === 'string',
          )
          .map((item) => ({
            location: String(item.location),
            mountPoint: String(item.mountPoint),
            writable: Boolean(item.writable),
          }));

        const siblingRunning =
          existingStatus === 'Running' &&
          this.hasRunningSiblingLimaProfile(profileId, vmName);

        if (normalizeLimaMountsKey(currentMounts) !== normalizeLimaMountsKey(desiredMounts)) {
          if (siblingRunning) {
            // NEVER stop a running Lima VM while sibling local-vm / local-container profiles are active!
            for (const m of profileValidatedMounts) {
              const resolvedHostPath = path.resolve(m.hostPath);
              const directMountPoint = `/var/lib/claudedeck/mounts/${profileId}/${m.guestAlias}`;
              const directMatch = currentMounts.find(
                (c) =>
                  c.mountPoint === directMountPoint &&
                  path.resolve(c.location) === resolvedHostPath &&
                  (m.readOnly ? true : c.writable),
              );
              if (directMatch) {
                continue;
              }
              const sharedMatch = currentMounts.find(
                (c) =>
                  path.resolve(c.location) === resolvedHostPath &&
                  (m.readOnly ? true : c.writable),
              );
              if (sharedMatch) {
                sharedBindSources.set(m.guestAlias, sharedMatch.mountPoint);
                continue;
              }
              // Brand-new host mount not yet attached in VirtioFS while sibling VM is running:
              // verify <= maxHotStageMountBytes (500 MB) and stage via `limactl copy -r` instead of killing sibling VM!
              try {
                await computeDirectoryBytesWithCeiling(
                  resolvedHostPath,
                  this.maxHotStageMountBytes,
                  !m.readOnly,
                );
              } catch (sizeOrPermErr) {
                const detail =
                  sizeOrPermErr instanceof Error ? sizeOrPermErr.message : String(sizeOrPermErr);
                throw new Error(
                  `Cannot hot-attach new host mount "${m.guestAlias}" while another local VM profile is running (${detail}) Stop the running VM profile once to attach the new VirtioFS mount.`,
                );
              }
              mountsToHotStage.push(m);
            }
          } else {
            parsed.mounts = [...desiredMounts];
            const updatedYaml = stringifyYaml(parsed);
            const tmpYamlPath = `${instanceYamlPath}.${process.pid}.tmp`;
            await fs.promises.writeFile(tmpYamlPath, updatedYaml, { mode: 0o600 });
            await fs.promises.chmod(tmpYamlPath, 0o600);
            await fs.promises.rename(tmpYamlPath, instanceYamlPath);
            mountsChanged = true;
          }
        }
      } else if (
        !warmupOnly &&
        existingStatus === 'Running' &&
        this.hasRunningSiblingLimaProfile(profileId, vmName) &&
        profileValidatedMounts.length > 0
      ) {
        for (const m of profileValidatedMounts) {
          const resolvedHostPath = path.resolve(m.hostPath);
          try {
            await computeDirectoryBytesWithCeiling(
              resolvedHostPath,
              this.maxHotStageMountBytes,
              !m.readOnly,
            );
          } catch (sizeOrPermErr) {
            const detail =
              sizeOrPermErr instanceof Error ? sizeOrPermErr.message : String(sizeOrPermErr);
            throw new Error(
              `Cannot hot-attach new host mount "${m.guestAlias}" while another local VM profile is running (${detail}) Stop the running VM profile once to attach the new VirtioFS mount.`,
            );
          }
          mountsToHotStage.push(m);
        }
      }

      if (mountsChanged && existingStatus === 'Running') {
        await this.execLimaRaw(limactlBin, ['stop', vmName], limaEnv, 90_000);
      }

      if (mountsChanged || existingStatus !== 'Running') {
        await this.execLimaRaw(limactlBin, ['start', '--tty=false', vmName], limaEnv, 240_000);
      }
    }

    // Sync latest host guest scripts into /opt/claudedeck/guest inside the Lima VM
    const syncedGuestScripts = await this.syncGuestScriptsIntoLimaVmLocked(
      limactlBin,
      limaEnv,
      vmName,
    );

    if (warmupOnly) {
      return { mountsToHotStage, sharedBindSources, syncedGuestScripts };
    }

    // Verify guest runtime binaries are provisioned; auto-provision once if missing,
    // re-verify claude-desktop/procps/libglib2.0-bin once per VM boot if transient APT failed earlier,
    // and auto-remediate ~2.05 GB v0.1.2 guest cache bloat when /etc/claude-vm/guest-cache-compacted is absent.
    await this.ensureGuestPackagesProvisionedLocked(
      limactlBin,
      limaEnv,
      rootDir,
      vmName,
      syncedGuestScripts,
      options?.proxyUrl,
    );

    // If this profile was previously queued for deferred guest purge, clear it before staging
    await this.loadPendingPurgesFromDisk();
    if (this.pendingPurgeProfileIds.delete(profileId)) {
      await this.persistPendingPurgesToDisk();
    }
    await this.flushPendingGuestPurgesAndUsersLocked(
      limactlBin,
      limaEnv,
      profileGuestUsers,
    );

    this.inFlightLimaStarts.set(profileId, {
      vmName,
      mounts: profileValidatedMounts,
    });

    return { mountsToHotStage, sharedBindSources, syncedGuestScripts };
  }

  public async inspectBaseVmStatus(): Promise<BaseVmInspectionResult> {
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin || !this.autoExecLima) {
      return {
        vmName: this.limaVmName,
        vmStatus: 'unavailable',
        limactlPath: limactlBin,
      };
    }

    const { rootDir, limaHome } = this.peekLimaDirectories();
    if (!fs.existsSync(limaHome) && !this.limaCommandRunner) {
      return {
        vmName: this.limaVmName,
        vmStatus: 'not-created',
        limactlPath: limactlBin,
      };
    }

    try {
      if (!this.limaCommandRunner) {
        await this.resolveLimaDirectories();
      }
      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const rawStatus = statuses.get(this.limaVmName);
      if (!rawStatus) {
        return {
          vmName: this.limaVmName,
          vmStatus: 'not-created',
          limactlPath: limactlBin,
        };
      }
      const vmStatus: BaseVmStatus =
        rawStatus.trim().toLowerCase() === 'running' ? 'running' : 'stopped';
      return {
        vmName: this.limaVmName,
        vmStatus,
        limactlPath: limactlBin,
      };
    } catch {
      return {
        vmName: this.limaVmName,
        vmStatus: 'unavailable',
        limactlPath: limactlBin,
      };
    }
  }

  public async prepareBaseVm(
    rawInput?: Partial<PrepareBaseVmInput>,
  ): Promise<PrepareBaseVmResult> {
    const input = PrepareBaseVmInputSchema.parse(rawInput ?? {});
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      throw new Error(
        'Cannot prepare Debian 13 base VM because Lima (limactl) is not installed.',
      );
    }

    if (!this.autoExecLima) {
      return PrepareBaseVmResultSchema.parse({
        ready: true,
        vmName: this.limaVmName,
        vmStatus: 'running',
        guestPackagesReady: true,
        preparedAt: new Date().toISOString(),
        detail: 'Preview mode (autoExecLima disabled): base VM warmup simulated.',
      });
    }

    const { rootDir, limaHome } = await this.resolveLimaDirectories();
    const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');

    return await this.runExclusiveLimaLifecycle(async () => {
      try {
        const warmupState = await this.ensureLimaBaseVmReadyLocked(
          limactlBin,
          limaEnv,
          rootDir,
          limaHome,
          this.limaVmName,
          WARMUP_BASE_VM_SENTINEL_ID,
          [],
          undefined,
          [],
          { warmupOnly: true },
        );

        let guestPackagesReady = false;
        let detail = 'Debian 13 base VM is running (guest package installation skipped).';

        if (input.installGuestPackages) {
          const provisionOutcome = await this.ensureGuestPackagesProvisionedLocked(
            limactlBin,
            limaEnv,
            rootDir,
            this.limaVmName,
            warmupState.syncedGuestScripts,
          );
          guestPackagesReady = true;
          detail =
            provisionOutcome === 'already-ready'
              ? 'Debian 13 base VM is running and guest packages are already installed.'
              : provisionOutcome === 'compacted'
                ? 'Debian 13 base VM is running and guest caches were compacted.'
                : provisionOutcome === 'ensured-desktop'
                  ? 'Debian 13 base VM is running and guest packages are verified.'
                  : 'Debian 13 base VM started and guest packages provisioned.';
        }

        return PrepareBaseVmResultSchema.parse({
          ready: true,
          vmName: this.limaVmName,
          vmStatus: 'running',
          guestPackagesReady,
          preparedAt: new Date().toISOString(),
          detail,
        });
      } finally {
        this.inFlightLimaStarts.delete(WARMUP_BASE_VM_SENTINEL_ID);
      }
    });
  }

  private hasActiveProfileRuntimes(): boolean {
    if (this.inFlightLimaStarts.size > 0) {
      return true;
    }
    for (const active of this.runtimes.values()) {
      if (
        active.info.status === 'running' ||
        active.info.status === 'provisioning' ||
        active.info.status === 'verifying_egress' ||
        active.limaVmName !== null
      ) {
        return true;
      }
    }
    return false;
  }

  /**
   * Stops the shared `claudedeck-base` Lima VM (`limactl stop claudedeck-base`) under
   * `runExclusiveLimaLifecycle` strictly when zero profile runtimes are active and the base VM
   * is currently `'Running'` (so `DeckService.installLimaRuntime()` can cleanly stop an idle
   * `limactl hostagent` daemon before replacing `<dataDir>/lima`).
   */
  private async cancelBaseVmIdleShutdownLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    vmName: string,
  ): Promise<void> {
    await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        vmName,
        '--',
        'sudo',
        '-n',
        '/bin/sh',
        '-c',
        CANCEL_BASE_VM_IDLE_POWEROFF_SCRIPT,
      ],
      limaEnv,
      15_000,
    );
  }

  public async cancelBaseVmIdleShutdown(): Promise<void> {
    if (!this.autoExecLima && !this.limaCommandRunner) {
      return;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return;
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir) && !this.limaCommandRunner) {
      return;
    }

    await this.runExclusiveLimaLifecycle(async () => {
      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const currentStatus = statuses.get(this.limaVmName);
      if (!currentStatus || currentStatus.trim().toLowerCase() !== 'running') {
        return;
      }
      try {
        await this.cancelBaseVmIdleShutdownLocked(limactlBin, limaEnv, this.limaVmName);
      } catch (err) {
        if (!isLimaInstanceAlreadyStoppedError(err)) {
          throw err;
        }
      }
    });
  }

  public async armBaseVmIdleShutdown(minutes: number): Promise<void> {
    if (
      !Number.isInteger(minutes) ||
      minutes < MIN_IDLE_VM_SHUTDOWN_MINUTES ||
      minutes > MAX_IDLE_VM_SHUTDOWN_MINUTES
    ) {
      throw new Error(
        `Invalid idle VM shutdown delay "${String(minutes)}": expected an integer between ${MIN_IDLE_VM_SHUTDOWN_MINUTES} and ${MAX_IDLE_VM_SHUTDOWN_MINUTES} minutes.`,
      );
    }
    if (this.hasActiveProfileRuntimes()) {
      return;
    }
    if (!this.autoExecLima && !this.limaCommandRunner) {
      return;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return;
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir) && !this.limaCommandRunner) {
      return;
    }

    const delaySeconds = minutes * 60;
    await this.runExclusiveLimaLifecycle(async () => {
      if (this.hasActiveProfileRuntimes()) {
        return;
      }
      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const currentStatus = statuses.get(this.limaVmName);
      if (!currentStatus || currentStatus.trim().toLowerCase() !== 'running') {
        return;
      }
      try {
        await this.execLimaRaw(
          limactlBin,
          [
            'shell',
            '--workdir',
            '/',
            this.limaVmName,
            '--',
            'sudo',
            '-n',
            '/bin/sh',
            '-c',
            ARM_BASE_VM_IDLE_POWEROFF_SCRIPT,
            '_',
            String(minutes),
            String(delaySeconds),
          ],
          limaEnv,
          20_000,
        );
      } catch (err) {
        if (!isLimaInstanceAlreadyStoppedError(err)) {
          throw err;
        }
      }
    });
  }

  public async stopBaseVmIfIdle(): Promise<boolean> {
    if (this.hasActiveProfileRuntimes()) {
      return false;
    }
    if (!this.autoExecLima && !this.limaCommandRunner) {
      return false;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return false;
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir) && !this.limaCommandRunner) {
      return false;
    }

    return await this.runExclusiveLimaLifecycle(async () => {
      if (this.hasActiveProfileRuntimes()) {
        return false;
      }
      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const currentStatus = statuses.get(this.limaVmName);
      if (currentStatus && currentStatus.trim().toLowerCase() === 'running') {
        await this.execLimaRaw(limactlBin, ['stop', this.limaVmName], limaEnv, 60_000);
        return true;
      }
      return false;
    });
  }

  private async syncProfileMountsInLima(
    limactlBin: string,
    limaEnv: Record<string, string>,
    vmName: string,
    profileId: string,
    validatedMounts: readonly AuthorizedMount[],
    mountsToHotStage: readonly AuthorizedMount[],
    sharedBindSources: ReadonlyMap<string, string>,
  ): Promise<void> {
    // 1. Hot-stage any brand-new host project mounts via `limactl copy -r` when a sibling VM profile prevented restart
    for (const m of mountsToHotStage) {
      const stageTmp = `/tmp/claudedeck-mnt-${profileId}-${m.guestAlias}`;
      const sourceBasename = path.basename(path.resolve(m.hostPath));
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          '/bin/bash',
          '-c',
          'set -euo pipefail; sudo -n /bin/rm -rf -- "$1"; mkdir -m 0700 "$1"; : > "$1/.claudedeck-stage-root"',
          '--',
          stageTmp,
        ],
        limaEnv,
        20_000,
      );
      await this.execLimaRaw(
        limactlBin,
        ['copy', '-r', m.hostPath, `${vmName}:${stageTmp}`],
        limaEnv,
        120_000,
      );
      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/bin/bash',
          '-c',
          [
            'set -euo pipefail',
            'PROFILE_ID="$1"',
            'ALIAS_NAME="$2"',
            'STAGE_SRC="$3"',
            'SOURCE_BASENAME="$4"',
            'DEST_DIR="/var/lib/claudedeck/mounts/${PROFILE_ID}/${ALIAS_NAME}"',
            'install -d -m 0700 -o root -g root "/var/lib/claudedeck/mounts/${PROFILE_ID}"',
            'if mountpoint -q "${DEST_DIR}" 2>/dev/null; then',
            '  umount -l "${DEST_DIR}" 2>/dev/null || true',
            'fi',
            'if ! mountpoint -q "${DEST_DIR}" 2>/dev/null; then',
            '  rm -rf --one-file-system -- "${DEST_DIR}"',
            'fi',
            'if [[ -f "${STAGE_SRC}/.claudedeck-stage-root" && -n "${SOURCE_BASENAME}" && -d "${STAGE_SRC}/${SOURCE_BASENAME}" && ! -L "${STAGE_SRC}/${SOURCE_BASENAME}" ]]; then',
            '  mv "${STAGE_SRC}/${SOURCE_BASENAME}" "${DEST_DIR}"',
            '  rm -rf -- "${STAGE_SRC}"',
            'else',
            '  rm -f -- "${STAGE_SRC}/.claudedeck-stage-root"',
            '  if [[ -n "${SOURCE_BASENAME}" && "${SOURCE_BASENAME}" != "${ALIAS_NAME}" && -d "${STAGE_SRC}/${SOURCE_BASENAME}" && ! -L "${STAGE_SRC}/${SOURCE_BASENAME}" && $(ls -A "${STAGE_SRC}" | wc -l) -eq 1 ]]; then',
            '    mv "${STAGE_SRC}/${SOURCE_BASENAME}" "${DEST_DIR}"',
            '    rm -rf -- "${STAGE_SRC}"',
            '  else',
            '    mv "${STAGE_SRC}" "${DEST_DIR}"',
            '  fi',
            'fi',
          ].join('\n'),
          '--',
          profileId,
          m.guestAlias,
          stageTmp,
          sourceBasename,
        ],
        limaEnv,
        45_000,
      );
    }

    // 2. Bind any pre-mounted shared VirtioFS sources and purge stale alias directories under /var/lib/claudedeck/mounts/<profileId>
    const allowedAliases = validatedMounts.map((m) => m.guestAlias);
    const bindPairs: string[] = [];
    for (const [alias, srcMountPoint] of sharedBindSources.entries()) {
      bindPairs.push(`${alias}\t${srcMountPoint}`);
    }

    await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        vmName,
        '--',
        'sudo',
        '-n',
        '/bin/bash',
        '-c',
        [
          'set -euo pipefail',
          'PROFILE_ID="$1"',
          'BIND_SPEC="$2"',
          'shift 2',
          'MOUNTS_ROOT="/var/lib/claudedeck/mounts/${PROFILE_ID}"',
          'install -d -m 0700 -o root -g root /var/lib/claudedeck/mounts "${MOUNTS_ROOT}"',
          'is_allowed_alias() {',
          '  local needle="$1"',
          '  shift',
          '  local al',
          '  for al in "$@"; do',
          '    if [[ "${al}" == "${needle}" ]]; then',
          '      return 0',
          '    fi',
          '  done',
          '  return 1',
          '}',
          'shopt -s nullglob dotglob',
          'for entry in "${MOUNTS_ROOT}"/*; do',
          '  base="$(basename "${entry}")"',
          '  if ! is_allowed_alias "${base}" "$@"; then',
          '    if mountpoint -q "${entry}" 2>/dev/null; then',
          '      umount -l "${entry}" 2>/dev/null || true',
          '    fi',
          '    if ! mountpoint -q "${entry}" 2>/dev/null; then',
          '      rm -rf --one-file-system -- "${entry}"',
          '    fi',
          '  fi',
          'done',
          'if [[ -n "${BIND_SPEC}" ]]; then',
          '  while IFS=$\'\\t\' read -r bind_alias bind_src || [[ -n "${bind_alias}" ]]; do',
          '    if [[ -z "${bind_alias}" || -z "${bind_src}" || ! -d "${bind_src}" ]]; then',
          '      continue',
          '    fi',
          '    dst="${MOUNTS_ROOT}/${bind_alias}"',
          '    if mountpoint -q "${dst}" 2>/dev/null; then',
          '      umount -l "${dst}" 2>/dev/null || true',
          '    fi',
          '    if ! mountpoint -q "${dst}" 2>/dev/null; then',
          '      rm -rf --one-file-system -- "${dst}"',
          '    fi',
          '    mkdir -p "${dst}"',
          '    mount --bind "${bind_src}" "${dst}"',
          '  done <<< "${BIND_SPEC}"',
          'fi',
        ].join('\n'),
        '--',
        profileId,
        bindPairs.join('\n'),
        ...allowedAliases,
      ],
      limaEnv,
      30_000,
    );
  }

  private async runExclusiveForProfile<T>(
    profileId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const previous = this.profileMutexes.get(profileId) ?? Promise.resolve();
    let release!: () => void;
    const currentDone = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => currentDone);
    this.profileMutexes.set(profileId, tail);

    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (this.profileMutexes.get(profileId) === tail) {
        this.profileMutexes.delete(profileId);
      }
    }
  }

  public async start(
    profile: Profile,
    secretLookupOrOptions?: SecretLookupFn | StartRuntimeOptions,
    options?: StartRuntimeOptions,
  ): Promise<RuntimeInstanceInfo> {
    const resolvedSecretLookup: SecretLookupFn | undefined =
      typeof secretLookupOrOptions === 'function'
        ? secretLookupOrOptions
        : (secretLookupOrOptions?.secretLookup ?? options?.secretLookup);
    const resolvedOptions: StartRuntimeOptions | undefined =
      typeof secretLookupOrOptions === 'object' && secretLookupOrOptions !== null
        ? { ...options, ...secretLookupOrOptions }
        : options;

    return this.runExclusiveForProfile(profile.id, () =>
      this.startUnlocked(profile, resolvedSecretLookup, resolvedOptions),
    );
  }

  private async startUnlocked(
    profile: Profile,
    secretLookup?: SecretLookupFn,
    startOptions?: StartRuntimeOptions,
  ): Promise<RuntimeInstanceInfo> {
    // Cleanly tear down any prior active session for this profile before starting fresh
    if (this.runtimes.has(profile.id)) {
      await this.stopUnlocked(profile.id);
    }

    // Check remote-vps config & secret availability upfront alongside preflight gate
    let resolvedRemoteToken: string | null = null;
    if (profile.runtimeMode === 'remote-vps') {
      if (!profile.remoteVps) {
        throw new PreflightGateError(
          'REMOTE_VPS_CONFIG_MISSING',
          `Fail-closed: Profile "${profile.name}" uses runtimeMode "remote-vps" without remoteVps endpoint & pinned certificate configuration.`,
        );
      }
      const lookup = secretLookup ?? this.secretLookup;
      const secretVal = lookup
        ? await lookup(profile.remoteVps.credentialSecretId)
        : null;
      if (!secretVal || secretVal.trim().length === 0) {
        throw new PreflightGateError(
          'REMOTE_VPS_SECRET_MISSING',
          `Fail-closed: Missing Bearer token secret "${profile.remoteVps.credentialSecretId}" for remote VPS tunnel.`,
        );
      }
      resolvedRemoteToken = secretVal.trim();
    }

    // 1. Run mandatory fail-closed preflight security gate (proxy, egress, TZ/locale, mounts, env)
    const preflight = await runProfilePreflightGate(profile, {
      verifyEgress: this.verifyEgress,
      proxyGatewayIp: this.proxyGatewayIp,
      hostHomeDir: this.hostHomeDir,
      hostUsername: this.hostUsername,
    });

    this.lastEgressByProfile.set(profile.id, preflight.egress);

    // Build canonicalized profile snapshot with validated mounts for bundle generation
    const canonicalProfile: Profile = {
      ...profile,
      authorizedMounts: preflight.validatedMounts,
      geo: {
        ...profile.geo,
        resolvedExitIp: preflight.egress.exitIp,
        resolvedCountryCode: preflight.egress.countryCode,
        resolvedCity: preflight.egress.city,
        resolvedAsn: preflight.egress.asn,
        resolvedTimezone: preflight.alignedGeo.tz,
        resolvedLocale: preflight.alignedGeo.posixLocale,
        resolvedBrowserLang: preflight.alignedGeo.browserLang,
        lastVerifiedAt: preflight.egress.checkedAt,
      },
    };

    // 2. Materialize isolation artifacts (nftables.conf, lima-base.yaml, guest-env.json, chromium-flags.json, launch-manifest.json, mounts.manifest)
    const limactlBin = this.isLocalLimaRuntime(profile) ? this.resolveLimactlBinary() : null;
    const useLimaHypervisor =
      this.isLocalLimaRuntime(profile) && Boolean(limactlBin && this.autoExecLima);

    const bundle = await materializeProfileBundle(
      this.workRootDir,
      canonicalProfile,
      preflight.alignedGeo,
      preflight.guestEnv,
      {
        proxyGatewayIp: this.proxyGatewayIp,
        hostHomeDir: this.hostHomeDir,
        buildChromiumArgs: this.buildChromiumArgs,
        ...(useLimaHypervisor ? { hostProxyUpstream: LIMA_HOST_PROXY_UPSTREAM } : {}),
      },
    );

    const bridgeScratchDir = path.join(os.tmpdir(), 'claudedeck-scratch', 'bridge', profile.id);
    const bridge = new JailedProjectBridge({
      authorizedMounts: preflight.validatedMounts,
      scratchToolDir: bridgeScratchDir,
      allowExec: false,
      alignedTz: preflight.alignedGeo.tz,
      alignedLocale: preflight.alignedGeo.posixLocale,
      localeMode: profile.geo.localeMode,
      hostHomeDir: this.hostHomeDir,
    });

    let tunnelClient: TunnelClient | null = null;
    let tunnelConnected = false;
    let vncEndpoint: string | null = null;
    let vncBridge: WsVncBridge | null = null;
    let vncWsEndpoint: string | null = null;
    let vncWsToken: string | null = null;
    let vncAuthPassword: string | null = null;
    let activeLimaVmName: string | null = null;
    let resolvedVncTargetPort: number | null = null;
    let guestVncTransport: ActiveManagedRuntime['guestVncTransport'];
    let claudeCodeLaunchCmd: string | null = null;
    let defaultSurface: WorkbenchSurface = 'claude-desktop';

    try {
      if (profile.runtimeMode === 'remote-vps') {
        const remoteCfg = profile.remoteVps!;
        const resilience = this.tunnelResilience;
        const heartbeatIntervalMs =
          resilience?.heartbeatIntervalMs ?? DEFAULT_REMOTE_TUNNEL_RESILIENCE.heartbeatIntervalMs;
        const heartbeatTimeoutMs =
          resilience?.heartbeatTimeoutMs ??
          (resilience?.heartbeatIntervalMs !== undefined
            ? Math.max(resilience.heartbeatIntervalMs * 2, 1_000)
            : DEFAULT_REMOTE_TUNNEL_RESILIENCE.heartbeatTimeoutMs);
        const autoReconnect =
          resilience?.autoReconnect ?? DEFAULT_REMOTE_TUNNEL_RESILIENCE.autoReconnect;
        const reconnectBaseDelayMs =
          resilience?.reconnectBaseDelayMs ?? DEFAULT_REMOTE_TUNNEL_RESILIENCE.reconnectBaseDelayMs;
        const reconnectMaxDelayMs =
          resilience?.reconnectMaxDelayMs ?? DEFAULT_REMOTE_TUNNEL_RESILIENCE.reconnectMaxDelayMs;
        const maxReconnectAttempts =
          resilience?.maxReconnectAttempts ?? DEFAULT_REMOTE_TUNNEL_RESILIENCE.maxReconnectAttempts;

        const client = new TunnelClient({
          endpointUrl: remoteCfg.endpointUrl,
          pinnedCertSha256: remoteCfg.pinnedCertSha256,
          token: resolvedRemoteToken!,
          sessionId: profile.id,
          profileId: profile.id,
          bridge,
          autoReconnect,
          heartbeatIntervalMs,
          heartbeatTimeoutMs,
          reconnectBaseDelayMs,
          reconnectMaxDelayMs,
          maxReconnectAttempts,
          onReconnecting: resilience?.onReconnecting
            ? (attempt, delayMs, reason) =>
                resilience.onReconnecting?.(profile.id, attempt, delayMs, reason)
            : undefined,
          onReconnected: resilience?.onReconnected
            ? (attempt) => resilience.onReconnected?.(profile.id, attempt)
            : undefined,
          onReconnectFailed: resilience?.onReconnectFailed
            ? (reason) => resilience.onReconnectFailed?.(profile.id, reason)
            : undefined,
          onReconnectExhausted: resilience?.onReconnectExhausted
            ? (err) => resilience.onReconnectExhausted?.(profile.id, err)
            : undefined,
        });

        tunnelClient = client;
        await client.connect();
        await client.ping();
        tunnelConnected = true;
        defaultSurface = 'claude-code';
      } else if (this.isLocalLimaRuntime(profile)) {
        if (this.autoExecLima && !limactlBin && !this.vncTargetPortOverride) {
          throw new Error(
            `Fail-closed: Cannot start ${profile.runtimeMode} profile "${profile.name}" because Lima (limactl) is not installed on this host. Install Lima or select Preview Sandbox / Remote VPS runtime mode.`,
          );
        }
        let vncTargetPort: number | null = null;
        if (limactlBin && this.autoExecLima) {
          const { rootDir, limaHome } = await this.resolveLimaDirectories();
          const limaEnv = this.buildCleanLimaEnv(
            rootDir,
            limaHome,
            preflight.alignedGeo.tz,
            preflight.alignedGeo.posixLocale,
          );

          const provisionProxyUrl = `http://${LIMA_HOST_PROXY_UPSTREAM}:${canonicalProfile.proxy.dedicatedMixedPort}`;
          const { mountsToHotStage, sharedBindSources } = await this.ensureLimaBaseVmReady(
            limactlBin,
            limaEnv,
            rootDir,
            limaHome,
            this.limaVmName,
            profile.id,
            preflight.validatedMounts,
            startOptions?.allConfiguredMounts,
            [
              canonicalProfile.fingerprint.guestUsers.workspaceUser,
              canonicalProfile.fingerprint.guestUsers.browserUser,
            ],
            { proxyUrl: provisionProxyUrl },
          );

          // Clean up any leftover namespace/socat from a prior crashed session before re-staging
          const preStopSpec = buildStopProfileNamespaceCommand(
            this.limaVmName,
            profile.id,
            limactlBin,
          );
          await this.execLimaSpec(preStopSpec, limaEnv, 30_000);

          // Guard against a foreign host process holding 127.0.0.1:${bundle.vncPort} BEFORE launching namespace
          await ensureLocalVncPortFreeBeforeStart(
            '127.0.0.1',
            bundle.vncPort,
            profile.name,
          );

          const stageSpecs = buildStageBundleToLimaCommand(
            this.limaVmName,
            bundle.bundleDir,
            profile.id,
            limactlBin,
          );
          for (const spec of stageSpecs) {
            await this.execLimaSpec(spec, limaEnv, 45_000);
          }

          await this.syncProfileMountsInLima(
            limactlBin,
            limaEnv,
            this.limaVmName,
            profile.id,
            preflight.validatedMounts,
            mountsToHotStage,
            sharedBindSources,
          );

          const startSpec = buildStartProfileNamespaceCommand(
            this.limaVmName,
            bundle.profileStateDir,
            limactlBin,
          );
          activeLimaVmName = this.limaVmName;
          const started = await this.execLimaSpec(startSpec, limaEnv, 45_000);
          const transport = /^XVNC_TRANSPORT=(unix|tcp)\r?$/m.exec(started.stdout)?.[1];
          if (transport === 'unix' || transport === 'tcp') guestVncTransport = transport;

          await waitForLocalRfbBanner('127.0.0.1', bundle.vncPort, 15_000);

          const secretSpec = buildReadVncAuthSecretCommand(
            this.limaVmName,
            profile.id,
            limactlBin,
          );
          const secretRes = await this.execLimaSpec(secretSpec, limaEnv, 15_000);
          const trimmedSecret = secretRes.stdout.trim();
          if (trimmedSecret.length > 0) {
            vncAuthPassword = trimmedSecret;
          }

          vncEndpoint = `vnc://127.0.0.1:${bundle.vncPort}`;
          vncTargetPort = bundle.vncPort;
          claudeCodeLaunchCmd = buildClaudeCodeLaunchCommand({
            limaHomeDir: limaHome,
            limactlPath: limactlBin,
            vmName: this.limaVmName,
            profileStateDir: bundle.profileStateDir,
          });
        }

        if (this.vncTargetPortOverride) {
          const overriddenPort = this.vncTargetPortOverride(canonicalProfile, bundle);
          if (overriddenPort !== null) {
            vncTargetPort = overriddenPort;
            vncEndpoint = `vnc://127.0.0.1:${overriddenPort}`;
          }
        }
        resolvedVncTargetPort = vncTargetPort;

        if (this.enableWsVncBridge && vncTargetPort !== null) {
          const wsBridge = new WsVncBridge({
            targetHost: '127.0.0.1',
            targetPort: vncTargetPort,
          });
          vncBridge = wsBridge;
          const wsEndpoint = await wsBridge.start();
          vncWsEndpoint = wsEndpoint.wsUrl;
          vncWsToken = wsEndpoint.token;
        }

        defaultSurface = 'claude-desktop';
      } else {
        // preview-sandbox
        defaultSurface = 'diagnostics';
      }

      const nowIso = new Date().toISOString();
      const info: RuntimeInstanceInfo = {
        profileId: profile.id,
        status: 'running',
        runtimeMode: profile.runtimeMode,
        activeSurfaces: [defaultSurface],
        vncEndpoint,
        vncWsEndpoint,
        vncWsToken,
        ...(vncAuthPassword !== null ? { vncAuthPassword } : {}),
        ...(activeLimaVmName !== null ? { limaVmName: activeLimaVmName } : {}),
        ...(claudeCodeLaunchCmd !== null ? { claudeCodeLaunchCmd } : {}),
        codeSessionId: `code-${profile.id.slice(0, 8)}`,
        tunnelConnected,
        appliedEnv: { ...preflight.guestEnv },
        mountedPaths: bundle.mountedPaths,
        bundleDir: bundle.bundleDir,
        startedAt: nowIso,
      };

      this.runtimes.set(profile.id, {
        info,
        bundle,
        bridge,
        tunnelClient,
        vncBridge,
        limaVmName: activeLimaVmName,
        vncTargetPort: resolvedVncTargetPort,
        guestVncTransport,
        consecutiveVncProbeFailures: 0,
        validatedMounts: preflight.validatedMounts,
      });
      this.syncHealthMonitorTimer();

      return cloneRuntimeInfo(info);
    } catch (err) {
      if (activeLimaVmName && limactlBin) {
        try {
          const { rootDir, limaHome } = await this.resolveLimaDirectories();
          const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
          const stopSpec = buildStopProfileNamespaceCommand(
            activeLimaVmName,
            profile.id,
            limactlBin,
          );
          await this.execLimaSpec(stopSpec, limaEnv, 20_000);
        } catch {
          // ignore cleanup failure so original startup error propagates
        }
      }
      if (tunnelClient) {
        try {
          await tunnelClient.close();
        } catch {
          // ignore cleanup failure so original startup error propagates
        }
      }
      if (vncBridge) {
        try {
          await vncBridge.stop();
        } catch {
          // ignore cleanup failure so original startup error propagates
        }
      }
      throw err;
    } finally {
      this.inFlightLimaStarts.delete(profile.id);
    }
  }

  public async stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo> {
    return await this.stop(profileId);
  }

  public async stop(profileId: string): Promise<RuntimeInstanceInfo> {
    this.stoppingProfileIds.add(profileId);
    try {
      return await this.runExclusiveForProfile(profileId, () => this.stopUnlocked(profileId));
    } finally {
      this.stoppingProfileIds.delete(profileId);
      this.syncHealthMonitorTimer();
    }
  }

  private async stopUnlocked(profileId: string): Promise<RuntimeInstanceInfo> {
    this.stoppingProfileIds.add(profileId);
    try {
    this.teardownGuestPtyForProfile(profileId);
    this.teardownGuestOpenUrlWatcherForProfile(profileId);
    const existing = this.runtimes.get(profileId);
    let stopError: unknown = null;
    let limaStopFailed = false;

    if (existing?.tunnelClient) {
      try {
        await existing.tunnelClient.close();
      } catch (err) {
        stopError = err;
      } finally {
        existing.tunnelClient = null;
      }
    }

    if (existing?.vncBridge) {
      try {
        await existing.vncBridge.stop();
      } catch (err) {
        stopError ??= err;
      } finally {
        existing.vncBridge = null;
      }
    }

    if (existing?.limaVmName && this.isLocalLimaRuntime(existing.info)) {
      const limactlBin = this.resolveLimactlBinary();
      if (limactlBin) {
        try {
          const { rootDir, limaHome } = await this.resolveLimaDirectories();
          const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
          const stopSpec = buildStopProfileNamespaceCommand(
            existing.limaVmName,
            profileId,
            limactlBin,
          );
          await this.execLimaSpec(stopSpec, limaEnv, 30_000);
        } catch (err) {
          if (!isLimaInstanceAlreadyStoppedError(err)) {
            stopError ??= err;
            limaStopFailed = true;
          }
        }
      }
      if (!limaStopFailed) {
        existing.limaVmName = null;
      }
    }

    if (!existing) {
      return {
        profileId,
        status: 'stopped',
        runtimeMode: 'local-container',
        activeSurfaces: [],
        vncEndpoint: null,
        vncWsEndpoint: null,
        vncWsToken: null,
        codeSessionId: null,
        tunnelConnected: false,
        appliedEnv: {},
        mountedPaths: [],
        bundleDir: null,
        startedAt: null,
      };
    }

    if (stopError !== null) {
      const preservedLimaVmName = limaStopFailed ? existing.limaVmName : null;
      const erroredInfo: RuntimeInstanceInfo = {
        ...existing.info,
        status: 'error',
        activeSurfaces: [],
        vncEndpoint: null,
        vncWsEndpoint: null,
        vncWsToken: null,
        vncAuthPassword: null,
        limaVmName: preservedLimaVmName,
        claudeCodeLaunchCmd: null,
        codeSessionId: null,
        tunnelConnected: false,
        appliedEnv: {},
        mountedPaths: preservedLimaVmName ? existing.info.mountedPaths : [],
        startedAt: null,
      };

      this.runtimes.set(profileId, {
        info: erroredInfo,
        bundle: existing.bundle,
        bridge: null,
        tunnelClient: null,
        vncBridge: null,
        limaVmName: preservedLimaVmName,
        vncTargetPort: null,
        consecutiveVncProbeFailures: 0,
        validatedMounts: preservedLimaVmName ? existing.validatedMounts : [],
      });

      throw stopError;
    }

    const stoppedInfo: RuntimeInstanceInfo = {
      ...existing.info,
      status: 'stopped',
      activeSurfaces: [],
      vncEndpoint: null,
      vncWsEndpoint: null,
      vncWsToken: null,
      vncAuthPassword: null,
      limaVmName: null,
      claudeCodeLaunchCmd: null,
      codeSessionId: null,
      tunnelConnected: false,
      appliedEnv: {},
      mountedPaths: [],
      startedAt: null,
    };

    this.runtimes.set(profileId, {
      info: stoppedInfo,
      bundle: existing.bundle,
      bridge: null,
      tunnelClient: null,
      vncBridge: null,
      limaVmName: null,
      vncTargetPort: null,
      consecutiveVncProbeFailures: 0,
      validatedMounts: [],
    });

    return cloneRuntimeInfo(stoppedInfo);
    } finally {
      this.stoppingProfileIds.delete(profileId);
      this.syncHealthMonitorTimer();
    }
  }

  public async stopAll(options?: StopAllRuntimeOptions): Promise<void> {
    if (this.healthMonitorTimer !== null) {
      clearInterval(this.healthMonitorTimer);
      this.healthMonitorTimer = null;
    }
    for (const watcherProfileId of Array.from(this.guestOpenUrlWatchers.keys())) {
      this.teardownGuestOpenUrlWatcherForProfile(watcherProfileId);
    }
    const profileIds = Array.from(
      new Set([
        ...this.runtimes.keys(),
        ...this.profileMutexes.keys(),
        ...this.guestPtySessions.keys(),
        ...this.guestOpenUrlWatchers.keys(),
      ]),
    );
    const settled = await Promise.allSettled(
      profileIds.map((profileId) => this.stop(profileId)),
    );
    const errors: unknown[] = [];
    for (const outcome of settled) {
      if (outcome.status === 'rejected') {
        errors.push(outcome.reason);
      }
    }

    if (options?.stopBaseVm === true) {
      await this.stopLimaBaseVmBestEffort();
    } else if (
      errors.length === 0 &&
      options?.armIdleVmShutdownMinutes !== undefined &&
      options.armIdleVmShutdownMinutes !== 0
    ) {
      await this.armBaseVmIdleShutdown(options.armIdleVmShutdownMinutes);
    }

    if (errors.length === 1) {
      throw errors[0];
    }
    if (errors.length > 1) {
      throw new AggregateError(
        errors,
        `Failed to stop ${errors.length} managed profile runtimes cleanly.`,
      );
    }
  }

  private async stopLimaBaseVmBestEffort(): Promise<void> {
    if (!this.shouldPurgeLimaGuestState()) {
      return;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return;
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir) && !this.limaCommandRunner) {
      return;
    }

    await this.runExclusiveLimaLifecycle(async () => {
      try {
        const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
        const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 10_000);
        const statuses = parseLimaListStatuses(String(listRes.stdout));
        const currentStatus = statuses.get(this.limaVmName);
        if (currentStatus && currentStatus.toLowerCase() === 'running') {
          await this.execLimaRaw(limactlBin, ['stop', this.limaVmName], limaEnv, 30_000);
        }
      } catch {
        // Best-effort bounded shutdown on application quit
      }
    });
  }

  private async pruneHostLimaDownloadsBestEffort(
    limactlBin: string,
    limaEnv: Record<string, string>,
    rootDir: string,
  ): Promise<void> {
    await this.execLimaRaw(limactlBin, ['prune'], limaEnv, 30_000).catch(() => undefined);
    const downloadDirs = [
      path.join(rootDir, 'Library', 'Caches', 'lima', 'download'),
      path.join(rootDir, '.cache', 'lima', 'download'),
    ];
    for (const dlDir of downloadDirs) {
      await removeNonSymlinkCachedBlobs(rootDir, dlDir).catch(() => undefined);
    }
  }

  private getPendingPurgesFilePath(): string {
    return path.join(this.workRootDir, 'runtimes', '.pending-guest-purges.json');
  }

  private async loadPendingPurgesFromDisk(): Promise<void> {
    if (this.pendingPurgesLoaded) {
      return;
    }
    this.pendingPurgesLoaded = true;
    const filePath = this.getPendingPurgesFilePath();
    try {
      const st = await fs.promises.lstat(filePath);
      if (st.isSymbolicLink() || !st.isFile()) {
        return;
      }
      const raw = await fs.promises.readFile(filePath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : typeof parsed === 'object' &&
            parsed !== null &&
            Array.isArray((parsed as { profileIds?: unknown }).profileIds)
          ? (parsed as { profileIds: unknown[] }).profileIds
          : [];
      for (const item of list) {
        if (typeof item === 'string' && SAFE_PURGE_PROFILE_ID_REGEX.test(item)) {
          this.pendingPurgeProfileIds.add(item);
        }
      }
    } catch {
      // Ignore missing or unreadable pending-purge file
    }
  }

  private async persistPendingPurgesToDisk(): Promise<void> {
    const filePath = this.getPendingPurgesFilePath();
    if (this.pendingPurgeProfileIds.size === 0) {
      await fs.promises.rm(filePath, { force: true }).catch(() => undefined);
      return;
    }
    const runtimesDir = path.dirname(filePath);
    await fs.promises.mkdir(runtimesDir, { recursive: true, mode: 0o700 });
    const tmpPath = `${filePath}.${process.pid}.tmp`;
    const payload = `${JSON.stringify(Array.from(this.pendingPurgeProfileIds).sort(), null, 2)}\n`;
    await fs.promises.writeFile(tmpPath, payload, { mode: 0o600 });
    await fs.promises.chmod(tmpPath, 0o600);
    await fs.promises.rename(tmpPath, filePath);
  }

  private async collectHostReferencedGuestUsers(
    extraUsers: readonly string[] = [],
  ): Promise<string[]> {
    const users = new Set<string>();
    const addIfValid = (candidate: string | undefined): void => {
      if (!candidate) return;
      const trimmed = candidate.trim();
      if (SAFE_GUEST_ACCOUNT_REGEX.test(trimmed)) {
        users.add(trimmed);
      }
    };

    for (const u of extraUsers) {
      addIfValid(u);
    }

    for (const [id, active] of this.runtimes.entries()) {
      if (this.pendingPurgeProfileIds.has(id)) {
        continue;
      }
      addIfValid(active.info.appliedEnv.USER);
    }

    const runtimesRoot = path.join(this.workRootDir, 'runtimes');
    try {
      const rootStat = await fs.promises.lstat(runtimesRoot);
      if (!rootStat.isSymbolicLink() && rootStat.isDirectory()) {
        const entries = await fs.promises.readdir(runtimesRoot);
        for (const entry of entries) {
          if (
            entry.startsWith('.') ||
            !SAFE_PURGE_PROFILE_ID_REGEX.test(entry) ||
            this.pendingPurgeProfileIds.has(entry)
          ) {
            continue;
          }
          const bootPath = path.join(runtimesRoot, entry, 'bootstrap.env');
          try {
            const bootStat = await fs.promises.lstat(bootPath);
            if (bootStat.isSymbolicLink() || !bootStat.isFile()) {
              continue;
            }
            const rawBoot = await fs.promises.readFile(bootPath, 'utf8');
            for (const line of rawBoot.split(/\r?\n/)) {
              if (line.startsWith('WORKSPACE_USER=')) {
                addIfValid(line.slice('WORKSPACE_USER='.length));
              } else if (line.startsWith('BROWSER_USER=')) {
                addIfValid(line.slice('BROWSER_USER='.length));
              }
            }
          } catch {
            // ignore missing bootstrap.env
          }
        }
      }
    } catch {
      // ignore missing runtimesRoot
    }

    return Array.from(users).sort();
  }

  private async purgeSingleProfileGuestStateLocked(
    profileId: string,
    limactlBin: string,
    limaEnv: Record<string, string>,
  ): Promise<void> {
    if (SAFE_UUID_LIKE_PROFILE_ID_REGEX.test(profileId)) {
      const stopSpec = buildStopProfileNamespaceCommand(
        this.limaVmName,
        profileId,
        limactlBin,
      );
      await this.execLimaSpec(stopSpec, limaEnv, 20_000).catch(() => undefined);
    }

    const shortId = profileId.replace(/-/g, '').slice(0, 8);
    const netnsName = `cd_prof_${shortId}`;
    const vethHost = `vh_${shortId}`;

    await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        this.limaVmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/bash',
        '-c',
        [
          'set -euo pipefail',
          'PROFILE_ID="$1"',
          'NETNS_NAME="$2"',
          'VETH_HOST="$3"',
          'if ip netns list | awk \'{print $1}\' | grep -Fxq "${NETNS_NAME}"; then',
          '  for ns_pid in $(ip netns pids "${NETNS_NAME}" 2>/dev/null || true); do',
          '    if [[ "${ns_pid}" =~ ^[0-9]+$ ]]; then kill -KILL "${ns_pid}" 2>/dev/null || true; fi',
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
          '      umount -l "${entry}" 2>/dev/null || true',
          '    fi',
          '    if ! mountpoint -q "${entry}" 2>/dev/null; then',
          '      rm -rf --one-file-system -- "${entry}"',
          '    fi',
          '  done',
          '  if ! mountpoint -q "${MOUNTS_DIR}" 2>/dev/null; then',
          '    rmdir "${MOUNTS_DIR}" 2>/dev/null || rm -rf --one-file-system -- "${MOUNTS_DIR}" 2>/dev/null || true',
          '  fi',
          'fi',
          'rm -rf --one-file-system -- "/var/lib/claudedeck/${PROFILE_ID}" "/run/claudedeck/${PROFILE_ID}"',
          'rm -rf --one-file-system -- "/var/lib/claudedeck/profiles/${PROFILE_ID}" 2>/dev/null || true',
        ].join('\n'),
        '--',
        profileId,
        netnsName,
        vethHost,
      ],
      limaEnv,
      30_000,
    );
  }

  private async reconcileGuestOrphanUsersLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    extraReferencedUsers: readonly string[] = [],
  ): Promise<void> {
    const hostReferencedUsers = await this.collectHostReferencedGuestUsers(extraReferencedUsers);

    await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        this.limaVmName,
        '--',
        'sudo',
        '-n',
        '/bin/bash',
        '-c',
        [
          'set -euo pipefail',
          'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
          'NL=$\'\\n\'',
          'REF_USERS="${NL}root${NL}nobody${NL}lima${NL}"',
          'if [[ -n "${SUDO_USER:-}" ]]; then REF_USERS="${REF_USERS}${SUDO_USER}${NL}"; fi',
          'for ref_u in "$@"; do',
          '  if [[ -n "${ref_u}" ]]; then REF_USERS="${REF_USERS}${ref_u}${NL}"; fi',
          'done',
          'shopt -s nullglob',
          'for boot_env in /var/lib/claudedeck/*/bootstrap.env; do',
          '  [[ -f "${boot_env}" && ! -L "${boot_env}" ]] || continue',
          '  while IFS=\'=\' read -r k v || [[ -n "${k}" ]]; do',
          '    case "${k}" in',
          '      WORKSPACE_USER|BROWSER_USER)',
          '        if [[ "${v}" =~ ^[a-z][a-z0-9_]{2,23}$ ]]; then REF_USERS="${REF_USERS}${v}${NL}"; fi',
          '        ;;',
          '    esac',
          '  done < "${boot_env}"',
          'done',
          'while IFS=: read -r pw_user _ pw_uid _ _ pw_home _; do',
          '  [[ "${pw_uid}" =~ ^[0-9]+$ ]] || continue',
          '  (( pw_uid >= 1000 && pw_uid < 60000 )) || continue',
          '  [[ "${pw_user}" =~ ^[a-z][a-z0-9_]{2,23}$ ]] || continue',
          '  [[ "${pw_home}" == "/home/${pw_user}" ]] || continue',
          '  [[ "${REF_USERS}" != *"${NL}${pw_user}${NL}"* ]] || continue',
          '  user_groups="$(id -Gn "${pw_user}" 2>/dev/null || true)"',
          '  if [[ " ${user_groups} " =~ [[:space:]](sudo|adm|wheel|docker|lima|systemd-journal)[[:space:]] ]]; then',
          '    continue',
          '  fi',
          '  if grep -Fq "${pw_user}" /etc/sudoers.d/* 2>/dev/null; then',
          '    continue',
          '  fi',
          '  if pgrep -u "${pw_user}" >/dev/null 2>&1; then',
          '    continue',
          '  fi',
          '  userdel -f "${pw_user}" 2>/dev/null || true',
          '  if [[ -d "/home/${pw_user}" && ! -L "/home/${pw_user}" ]] && ! mountpoint -q "/home/${pw_user}" 2>/dev/null; then',
          '    rmdir "/home/${pw_user}" 2>/dev/null || true',
          '  fi',
          'done < /etc/passwd',
        ].join('\n'),
        '--',
        ...hostReferencedUsers,
      ],
      limaEnv,
      25_000,
    );
  }

  private async flushPendingGuestPurgesAndUsersLocked(
    limactlBin: string,
    limaEnv: Record<string, string>,
    extraReferencedUsers: readonly string[] = [],
  ): Promise<void> {
    await this.loadPendingPurgesFromDisk();

    for (const [id, active] of this.runtimes.entries()) {
      if (active.info.status === 'running') {
        this.pendingPurgeProfileIds.delete(id);
      }
    }
    for (const id of this.inFlightLimaStarts.keys()) {
      this.pendingPurgeProfileIds.delete(id);
    }

    const toPurge = Array.from(this.pendingPurgeProfileIds);
    for (const pendingId of toPurge) {
      try {
        await this.purgeSingleProfileGuestStateLocked(pendingId, limactlBin, limaEnv);
        this.pendingPurgeProfileIds.delete(pendingId);
      } catch {
        // Retain in pendingPurgeProfileIds for retry on next Running reconciliation
      }
    }

    await this.persistPendingPurgesToDisk().catch(() => undefined);
    await this.reconcileGuestOrphanUsersLocked(limactlBin, limaEnv, extraReferencedUsers).catch(
      () => undefined,
    );
  }

  private snapshotRuntimeInfo(active: ActiveManagedRuntime): RuntimeInstanceInfo {
    const cloned = cloneRuntimeInfo(active.info);
    cloned.tunnelConnected =
      active.info.status === 'running' && Boolean(active.tunnelClient?.isConnected());
    return cloned;
  }

  public async openSurface(
    profileId: string,
    surface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo> {
    const parsedSurface = WorkbenchSurfaceSchema.parse(surface);
    return this.runExclusiveForProfile(profileId, async () => {
      const active = this.runtimes.get(profileId);
      if (!active || active.info.status !== 'running') {
        throw new Error(
          `Cannot open surface "${parsedSurface}": profile "${profileId}" runtime is not running.`,
        );
      }

      if (!active.info.activeSurfaces.includes(parsedSurface)) {
        active.info.activeSurfaces.push(parsedSurface);
      }
      if (parsedSurface === 'claude-code' && !active.info.codeSessionId) {
        active.info.codeSessionId = `code-${profileId.slice(0, 8)}`;
      }

      return this.snapshotRuntimeInfo(active);
    });
  }

  public getStatus(profileId: string): RuntimeInstanceInfo | null {
    const active = this.runtimes.get(profileId);
    if (!active) return null;
    return this.snapshotRuntimeInfo(active);
  }

  /** Boot evidence stays in the owning runtime and never changes the IPC schema. */
  public getGuestVncTransport(profileId: string): 'unix' | 'tcp' | null {
    const active = this.runtimes.get(profileId);
    return active?.info.status === 'running' ? active.guestVncTransport ?? null : null;
  }

  public getProjectBridge(profileId: string): JailedProjectBridge | null {
    const active = this.runtimes.get(profileId);
    if (!active || active.info.status !== 'running') return null;
    return active.bridge;
  }

  public getTunnelMetrics(profileId: string): TunnelConnectionMetrics | null {
    const active = this.runtimes.get(profileId);
    if (!active || active.info.status !== 'running' || !active.tunnelClient) {
      return null;
    }
    return active.tunnelClient.getConnectionMetrics();
  }

  public getLastEgress(profileId: string): EgressCheckResult | null {
    return this.lastEgressByProfile.get(profileId) ?? null;
  }

  public async launchHostTerminal(
    profileId: string,
    options?: {
      profileName?: string;
      platform?: NodeJS.Platform;
      execFileImpl?: HostTerminalExecFileFn;
    },
  ): Promise<LaunchHostTerminalForProfileResult> {
    const active = this.runtimes.get(profileId);
    if (active?.info.runtimeMode === 'remote-vps') {
      throw new Error(
        `Fail-closed: Cannot launch local host terminal for remote-vps profile "${profileId}".`,
      );
    }
    if (!active || active.info.status !== 'running' || !active.info.claudeCodeLaunchCmd) {
      throw new Error(
        `Cannot launch host terminal: profile "${profileId}" does not have a running local Claude Code command.`,
      );
    }
    const runtimeScratchDir =
      active.bundle?.bundleDir ?? path.join(this.workRootDir, 'runtimes', profileId);
    return await launchHostTerminalForProfile({
      profileId,
      profileName: options?.profileName ?? profileId,
      claudeCodeLaunchCmd: active.info.claudeCodeLaunchCmd,
      runtimeScratchDir,
      platform: options?.platform,
      execFileImpl: options?.execFileImpl,
    });
  }

  private hasMonitorableRunningRuntime(): boolean {
    for (const active of this.runtimes.values()) {
      if (active.info.status !== 'running') {
        continue;
      }
      if (
        active.vncTargetPort !== null ||
        (this.autoExecLima && active.limaVmName !== null)
      ) {
        return true;
      }
    }
    return false;
  }

  private syncHealthMonitorTimer(): void {
    const configuredInterval =
      this.healthMonitorIntervalMs ?? DEFAULT_HEALTH_MONITOR_INTERVAL_MS;
    const monitorEnabled =
      configuredInterval > 0 &&
      (this.onRuntimeUnexpectedExit !== undefined ||
        (this.healthMonitorIntervalMs !== undefined && this.healthMonitorIntervalMs > 0)) &&
      this.hasMonitorableRunningRuntime();

    if (!monitorEnabled) {
      if (this.healthMonitorTimer !== null) {
        clearInterval(this.healthMonitorTimer);
        this.healthMonitorTimer = null;
      }
      return;
    }

    if (this.healthMonitorTimer === null) {
      const safeInterval = Math.max(25, configuredInterval);
      this.healthMonitorTimer = setInterval(() => {
        void this.reconcileRunningRuntimesOnce();
      }, safeInterval);
      this.healthMonitorTimer.unref?.();
    }
  }

  private async handleDetectedUnexpectedExit(
    profileId: string,
    active: ActiveManagedRuntime,
    reason: string,
    opts: { vmStillRunning: boolean },
  ): Promise<boolean> {
    if (
      this.runtimes.get(profileId) !== active ||
      active.info.status !== 'running' ||
      this.stoppingProfileIds.has(profileId) ||
      this.inFlightLimaStarts.has(profileId)
    ) {
      return false;
    }

    this.stoppingProfileIds.add(profileId);
    try {
      this.teardownGuestPtyForProfile(profileId);
    this.teardownGuestOpenUrlWatcherForProfile(profileId);
      const prevVmName = active.limaVmName;
      if (active.tunnelClient) {
        await active.tunnelClient.close().catch(() => undefined);
        active.tunnelClient = null;
      }
      if (active.vncBridge) {
        await active.vncBridge.stop().catch(() => undefined);
        active.vncBridge = null;
      }
      if (opts.vmStillRunning && this.autoExecLima && prevVmName) {
        const limactlBin = this.resolveLimactlBinary();
        if (limactlBin) {
          try {
            const { rootDir, limaHome } = this.peekLimaDirectories();
            const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
            const stopSpec = buildStopProfileNamespaceCommand(prevVmName, profileId, limactlBin);
            await this.execLimaSpec(stopSpec, limaEnv, 15_000).catch(() => undefined);
          } catch {
            // ignore best-effort cleanup failure after unexpected guest crash
          }
        }
      }

      const crashedInfo: RuntimeInstanceInfo = {
        ...active.info,
        status: 'error',
        activeSurfaces: [],
        vncEndpoint: null,
        vncWsEndpoint: null,
        vncWsToken: null,
        vncAuthPassword: null,
        limaVmName: null,
        claudeCodeLaunchCmd: null,
        codeSessionId: null,
        tunnelConnected: false,
        appliedEnv: {},
        mountedPaths: [],
        startedAt: null,
      };

      this.runtimes.set(profileId, {
        info: crashedInfo,
        bundle: active.bundle,
        bridge: null,
        tunnelClient: null,
        vncBridge: null,
        limaVmName: null,
        vncTargetPort: null,
        consecutiveVncProbeFailures: 0,
        validatedMounts: [],
      });
    } finally {
      this.stoppingProfileIds.delete(profileId);
      this.syncHealthMonitorTimer();
    }

    try {
      this.onRuntimeUnexpectedExit?.(profileId, reason);
    } catch {
      // Never allow callback exceptions to crash health reconciliation
    }
    return true;
  }

  /**
   * Non-blocking health check across currently running local runtimes:
   *   1. When `autoExecLima === true`, checks `limactl list --json` (unless a Lima lifecycle op is in-flight)
   *      and transitions any running profile whose `claudedeck-base` VM became `Stopped` unexpectedly.
   *   2. Probes each running profile's local VNC TCP socket (`127.0.0.1:<vncPort>`) and transitions the
   *      runtime if connections are refused twice in a row outside `provisioning`/`stopping`.
   */
  public async reconcileRunningRuntimesOnce(): Promise<string[]> {
    if (this.isReconcilingRuntimes) {
      return [];
    }
    this.isReconcilingRuntimes = true;
    const exitedIds: string[] = [];

    try {
      const candidates = Array.from(this.runtimes.entries()).filter(
        ([id, active]) =>
          active.info.status === 'running' &&
          !this.inFlightLimaStarts.has(id) &&
          !this.stoppingProfileIds.has(id) &&
          !this.profileMutexes.has(id),
      );
      if (candidates.length === 0) {
        return [];
      }

      // 1. Non-blocking Lima VM status reconciliation strictly when autoExecLima === true
      if (
        this.autoExecLima &&
        this.activeLimaLifecycleOps === 0 &&
        candidates.some(([, active]) => active.limaVmName !== null)
      ) {
        const limactlBin = this.resolveLimactlBinary();
        if (limactlBin) {
          const { rootDir, limaHome } = this.peekLimaDirectories();
          const vmInstanceDir = path.join(limaHome, this.limaVmName);
          if (fs.existsSync(vmInstanceDir) || Boolean(this.limaCommandRunner)) {
            let statuses: Map<string, string> | null = null;
            try {
              const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
              const listRes = await this.execLimaRaw(
                limactlBin,
                ['list', '--json'],
                limaEnv,
                5_000,
              );
              statuses = parseLimaListStatuses(String(listRes.stdout));
            } catch {
              statuses = null;
            }

            if (statuses !== null) {
              for (const [profileId, active] of candidates) {
                if (!active.limaVmName) continue;
                if (
                  this.runtimes.get(profileId) !== active ||
                  active.info.status !== 'running' ||
                  this.stoppingProfileIds.has(profileId) ||
                  this.inFlightLimaStarts.has(profileId) ||
                  this.profileMutexes.has(profileId)
                ) {
                  continue;
                }
                const vmState = statuses.get(active.limaVmName);
                if (!vmState || vmState.toLowerCase() !== 'running') {
                  const transitioned = await this.handleDetectedUnexpectedExit(
                    profileId,
                    active,
                    `Shared Lima VM "${active.limaVmName}" transitioned to ${vmState ?? 'Stopped'} unexpectedly while profile was running.`,
                    { vmStillRunning: false },
                  );
                  if (transitioned) {
                    exitedIds.push(profileId);
                  }
                }
              }
            }
          }
        }
      }

      // 2. Two-strike TCP reachability probe on guest VNC socket
      for (const [profileId, active] of candidates) {
        if (exitedIds.includes(profileId) || active.vncTargetPort === null) {
          continue;
        }
        if (
          this.runtimes.get(profileId) !== active ||
          active.info.status !== 'running' ||
          this.stoppingProfileIds.has(profileId) ||
          this.inFlightLimaStarts.has(profileId) ||
          this.profileMutexes.has(profileId)
        ) {
          active.consecutiveVncProbeFailures = 0;
          continue;
        }

        if (active.vncBridge !== null && active.vncBridge.getActiveConnectionCount() > 0) {
          active.consecutiveVncProbeFailures = 0;
          continue;
        }

        const accepting = await isLocalTcpPortAccepting('127.0.0.1', active.vncTargetPort, 400);

        if (
          this.runtimes.get(profileId) !== active ||
          active.info.status !== 'running' ||
          this.stoppingProfileIds.has(profileId) ||
          this.inFlightLimaStarts.has(profileId) ||
          this.profileMutexes.has(profileId)
        ) {
          active.consecutiveVncProbeFailures = 0;
          continue;
        }

        if (accepting) {
          active.consecutiveVncProbeFailures = 0;
        } else {
          active.consecutiveVncProbeFailures += 1;
          if (active.consecutiveVncProbeFailures >= 2) {
            const transitioned = await this.handleDetectedUnexpectedExit(
              profileId,
              active,
              `Guest VNC socket 127.0.0.1:${active.vncTargetPort} refused connections twice in a row.`,
              { vmStillRunning: Boolean(this.autoExecLima && active.limaVmName !== null) },
            );
            if (transitioned) {
              exitedIds.push(profileId);
            }
          }
        }
      }

      return exitedIds;
    } finally {
      this.isReconcilingRuntimes = false;
      this.syncHealthMonitorTimer();
    }
  }

  private shouldPurgeLimaGuestState(): boolean {
    if (this.enableLimaGuestCleanup !== undefined) {
      return this.enableLimaGuestCleanup;
    }
    return Boolean(
      this.autoExecLima ||
        (this.limaHomeDirOverride && this.limaHomeDirOverride.trim().length > 0) ||
        this.limaCommandRunner,
    );
  }

  /**
   * Best-effort cleanup of guest-side per-profile state (`/var/lib/claudedeck/<profileId>`,
   * `/var/lib/claudedeck/mounts/<profileId>`, `/run/claudedeck/<profileId>`, and any lingering
   * `cd_prof_<shortId>` netns) inside a running `claudedeck-base` Lima VM.
   *
   * Never boots a stopped VM, and safely detaches any VirtioFS mountpoints before removing
   * guest mount directories so host files are never touched.
   */
  public async purgeProfileGuestState(profileId: string): Promise<void> {
    if (!profileId || !SAFE_PURGE_PROFILE_ID_REGEX.test(profileId)) {
      throw new Error(`Invalid profileId "${profileId}" for Lima guest state purge.`);
    }

    await this.runExclusiveLimaLifecycle(async () => {
      await this.loadPendingPurgesFromDisk();

      const { rootDir, limaHome } = this.peekLimaDirectories();
      const vmInstanceDir = path.join(limaHome, this.limaVmName);
      const hasInstanceDir = fs.existsSync(vmInstanceDir);
      if (!hasInstanceDir && !this.limaCommandRunner) {
        if (this.pendingPurgeProfileIds.delete(profileId)) {
          await this.persistPendingPurgesToDisk().catch(() => undefined);
        }
        return;
      }

      const limactlBin = this.resolveLimactlBinary();
      if (!limactlBin) {
        if (hasInstanceDir) {
          this.pendingPurgeProfileIds.add(profileId);
          await this.persistPendingPurgesToDisk().catch(() => undefined);
        }
        return;
      }

      let limaEnv: Record<string, string>;
      try {
        limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      } catch {
        if (hasInstanceDir) {
          this.pendingPurgeProfileIds.add(profileId);
          await this.persistPendingPurgesToDisk().catch(() => undefined);
        }
        return;
      }

      try {
        const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
        const statuses = parseLimaListStatuses(String(listRes.stdout));
        const vmStatus = statuses.get(this.limaVmName);

        if (!vmStatus && !hasInstanceDir) {
          if (this.pendingPurgeProfileIds.delete(profileId)) {
            await this.persistPendingPurgesToDisk().catch(() => undefined);
          }
          return;
        }

        if (vmStatus !== 'Running') {
          this.pendingPurgeProfileIds.add(profileId);
          await this.persistPendingPurgesToDisk().catch(() => undefined);
          return;
        }

        this.pendingPurgeProfileIds.add(profileId);
        await this.flushPendingGuestPurgesAndUsersLocked(limactlBin, limaEnv);
      } catch {
        // Best-effort guest purge: queue for deferred reconciliation if VM exists
        if (hasInstanceDir) {
          this.pendingPurgeProfileIds.add(profileId);
          await this.persistPendingPurgesToDisk().catch(() => undefined);
        }
      }
    });
  }

  /**
   * Opt-in cold-start sweep for tearing down orphaned `/run/claudedeck/<profileId>` namespaces
   * left behind inside a running `claudedeck-base` VM after an unclean host crash, while preserving
   * any profile IDs currently running or passed in `preserveProfileIds`.
   */
  public async cleanupColdStartOrphans(
    preserveProfileIds: readonly string[] = [],
  ): Promise<string[]> {
    return await this.runExclusiveLimaLifecycle(async () => {
      const { rootDir, limaHome } = this.peekLimaDirectories();
      const vmInstanceDir = path.join(limaHome, this.limaVmName);
      if (!fs.existsSync(vmInstanceDir) && !this.limaCommandRunner) {
        return [];
      }
      const limactlBin = this.resolveLimactlBinary();
      if (!limactlBin) {
        return [];
      }

      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      if (statuses.get(this.limaVmName) !== 'Running') {
        return [];
      }

      const preserved = new Set<string>(preserveProfileIds);
      for (const [id, active] of this.runtimes.entries()) {
        if (active.info.status === 'running') {
          preserved.add(id);
        }
      }
      for (const id of this.inFlightLimaStarts.keys()) {
        preserved.add(id);
      }

      const scanRes = await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          this.limaVmName,
          '--',
          'sudo',
          '-n',
          '/bin/bash',
          '-c',
          'if [[ -d /run/claudedeck ]]; then ls -1 /run/claudedeck 2>/dev/null || true; fi',
        ],
        limaEnv,
        15_000,
      );

      const cleaned: string[] = [];
      for (const rawLine of scanRes.stdout.split(/\r?\n/)) {
        const candidateId = rawLine.trim();
        if (
          !candidateId ||
          preserved.has(candidateId) ||
          !SAFE_UUID_LIKE_PROFILE_ID_REGEX.test(candidateId)
        ) {
          continue;
        }
        const stopSpec = buildStopProfileNamespaceCommand(
          this.limaVmName,
          candidateId,
          limactlBin,
        );
        await this.execLimaSpec(stopSpec, limaEnv, 20_000).catch(() => undefined);
        cleaned.push(candidateId);
      }

      await this.flushPendingGuestPurgesAndUsersLocked(limactlBin, limaEnv);
      return cleaned;
    });
  }

  private collectProtectedGuestProfileIds(
    knownProfileIds?: readonly string[],
  ): { enforceKnownFilter: boolean; protectedIds: string[]; pendingIds: string[] } {
    const protectedSet = new Set<string>();
    const enforceKnownFilter = knownProfileIds !== undefined;

    if (knownProfileIds) {
      for (const id of knownProfileIds) {
        if (SAFE_PURGE_PROFILE_ID_REGEX.test(id)) {
          protectedSet.add(id);
        }
      }
    }
    for (const [id, active] of this.runtimes.entries()) {
      if (active.info.status === 'running') {
        protectedSet.add(id);
      }
    }
    for (const id of this.inFlightLimaStarts.keys()) {
      protectedSet.add(id);
    }

    const pendingIds: string[] = [];
    for (const id of this.pendingPurgeProfileIds) {
      if (!protectedSet.has(id) && SAFE_PURGE_PROFILE_ID_REGEX.test(id)) {
        pendingIds.push(id);
      }
    }

    return {
      enforceKnownFilter,
      protectedIds: Array.from(protectedSet).sort(),
      pendingIds: pendingIds.sort(),
    };
  }

  private collectSafeStoppedCachePruneProfileIds(
    stoppedProfileIds?: readonly string[],
  ): string[] {
    if (!stoppedProfileIds || stoppedProfileIds.length === 0) {
      return [];
    }
    const safeSet = new Set<string>();
    for (const rawId of stoppedProfileIds) {
      const trimmed = rawId.trim();
      if (!SAFE_UUID_LIKE_PROFILE_ID_REGEX.test(trimmed)) {
        continue;
      }
      const active = this.runtimes.get(trimmed);
      if (active?.info.status === 'running') {
        continue;
      }
      if (this.inFlightLimaStarts.has(trimmed) || this.profileMutexes.has(trimmed)) {
        continue;
      }
      safeSet.add(trimmed);
    }
    return Array.from(safeSet).sort();
  }

  private async probeRunningGuestStorage(
    limactlBin: string,
    limaEnv: Record<string, string>,
    knownProfileIds?: readonly string[],
    stoppedProfileIds?: readonly string[],
  ): Promise<{
    usedBytes: number | null;
    totalBytes: number | null;
    reclaimableBytes: number;
  }> {
    await this.loadPendingPurgesFromDisk();
    const { enforceKnownFilter, protectedIds, pendingIds } =
      this.collectProtectedGuestProfileIds(knownProfileIds);
    const safeStoppedIds = this.collectSafeStoppedCachePruneProfileIds(stoppedProfileIds);

    const res = await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        this.limaVmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/bash',
        '-c',
        [
          'set -euo pipefail',
          'ENFORCE_KNOWN="$1"',
          'PENDING_CSV="$2"',
          'STOPPED_CSV="$3"',
          'shift 3',
          'NL=$\'\\n\'',
          'PROTECTED_IDS="${NL}"',
          'for pid in "$@"; do',
          '  if [[ -n "${pid}" ]]; then PROTECTED_IDS="${PROTECTED_IDS}${pid}${NL}"; fi',
          'done',
          'PENDING_IDS="${NL}"',
          'if [[ -n "${PENDING_CSV}" ]]; then',
          '  IFS=\',\' read -r -a pend_arr <<< "${PENDING_CSV}"',
          '  for pid in "${pend_arr[@]}"; do',
          '    if [[ -n "${pid}" ]]; then PENDING_IDS="${PENDING_IDS}${pid}${NL}"; fi',
          '  done',
          'fi',
          'ROOT_USED=0',
          'ROOT_TOTAL=0',
          'if df_out="$(df -B1 --output=used,size / 2>/dev/null | tail -n 1)" && [[ -n "${df_out}" ]]; then',
          '  read -r ROOT_USED ROOT_TOTAL <<< "${df_out}"',
          'elif df_out="$(df -Pk / 2>/dev/null | awk \'NR==2 {print $3 * 1024, $2 * 1024}\')" && [[ -n "${df_out}" ]]; then',
          '  read -r ROOT_USED ROOT_TOTAL <<< "${df_out}"',
          'fi',
          'dir_bytes() {',
          '  local target="$1"',
          '  [[ -e "${target}" && ! -L "${target}" ]] || { echo 0; return 0; }',
          '  local b=""',
          '  b="$(du -B1 -s -- "${target}" 2>/dev/null | awk \'{print $1}\' || true)"',
          '  if [[ ! "${b}" =~ ^[0-9]+$ ]]; then',
          '    b="$(du -sk -- "${target}" 2>/dev/null | awk \'{print $1 * 1024}\' || true)"',
          '  fi',
          '  [[ "${b}" =~ ^[0-9]+$ ]] && echo "${b}" || echo 0',
          '}',
          'measure_app_cache_subdirs() {',
          '  local app_dir="$1"',
          '  [[ -d "${app_dir}" && ! -L "${app_dir}" ]] || return 0',
          '  local cname sub_profile part_dir',
          '  for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
          '    if [[ -d "${app_dir}/${cname}" && ! -L "${app_dir}/${cname}" ]]; then',
          '      RECLAIM=$(( RECLAIM + $(dir_bytes "${app_dir}/${cname}") ))',
          '    fi',
          '  done',
          '  for sub_profile in "${app_dir}/Default" "${app_dir}"/Profile\\ *; do',
          '    [[ -d "${sub_profile}" && ! -L "${sub_profile}" ]] || continue',
          '    for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
          '      if [[ -d "${sub_profile}/${cname}" && ! -L "${sub_profile}/${cname}" ]]; then',
          '        RECLAIM=$(( RECLAIM + $(dir_bytes "${sub_profile}/${cname}") ))',
          '      fi',
          '    done',
          '  done',
          '  if [[ -d "${app_dir}/Partitions" && ! -L "${app_dir}/Partitions" ]]; then',
          '    for part_dir in "${app_dir}/Partitions"/*; do',
          '      [[ -d "${part_dir}" && ! -L "${part_dir}" ]] || continue',
          '      for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
          '        if [[ -d "${part_dir}/${cname}" && ! -L "${part_dir}/${cname}" ]]; then',
          '          RECLAIM=$(( RECLAIM + $(dir_bytes "${part_dir}/${cname}") ))',
          '        fi',
          '      done',
          '    done',
          '  fi',
          '}',
          'RECLAIM=0',
          'shopt -s nullglob dotglob',
          'for deb_f in /var/cache/apt/archives/*.deb /var/cache/apt/*.bin; do',
          '  [[ -f "${deb_f}" && ! -L "${deb_f}" ]] || continue',
          '  RECLAIM=$(( RECLAIM + $(dir_bytes "${deb_f}") ))',
          'done',
          'for apt_l in /var/lib/apt/lists/*; do',
          '  [[ -f "${apt_l}" && ! -L "${apt_l}" && "$(basename "${apt_l}")" != "lock" ]] || continue',
          '  RECLAIM=$(( RECLAIM + $(dir_bytes "${apt_l}") ))',
          'done',
          'for cache_d in /root/.npm /root/.cache; do',
          '  RECLAIM=$(( RECLAIM + $(dir_bytes "${cache_d}") ))',
          'done',
          'if [[ -d /var/log/journal && ! -L /var/log/journal ]]; then',
          '  j_bytes="$(dir_bytes /var/log/journal)"',
          '  if (( j_bytes > 16777216 )); then',
          '    RECLAIM=$(( RECLAIM + j_bytes - 16777216 ))',
          '  fi',
          'fi',
          'for stage_d in /tmp/claudedeck-stage-*; do',
          '  [[ -e "${stage_d}" && ! -L "${stage_d}" ]] || continue',
          '  sid="${stage_d#/tmp/claudedeck-stage-}"',
          '  if [[ "${PROTECTED_IDS}" != *"${NL}${sid}${NL}"* ]]; then',
          '    RECLAIM=$(( RECLAIM + $(dir_bytes "${stage_d}") ))',
          '  fi',
          'done',
          'if [[ -d /var/lib/claudedeck && ! -L /var/lib/claudedeck ]]; then',
          '  for prof_dir in /var/lib/claudedeck/*; do',
          '    [[ -d "${prof_dir}" && ! -L "${prof_dir}" ]] || continue',
          '    pbase="$(basename "${prof_dir}")"',
          '    [[ "${pbase}" != "mounts" && "${pbase}" != "host-mounts" ]] || continue',
          '    [[ "${pbase}" =~ ^[0-9a-fA-F-]{8,64}$ ]] || continue',
          '    if [[ "${PROTECTED_IDS}" == *"${NL}${pbase}${NL}"* ]]; then continue; fi',
          '    if [[ "${PENDING_IDS}" == *"${NL}${pbase}${NL}"* || "${ENFORCE_KNOWN}" == "1" ]]; then',
          '      RECLAIM=$(( RECLAIM + $(dir_bytes "${prof_dir}") ))',
          '    fi',
          '  done',
          '  if [[ -n "${STOPPED_CSV}" ]]; then',
          '    IFS=\',\' read -r -a stopped_arr <<< "${STOPPED_CSV}"',
          '    for spid in "${stopped_arr[@]}"; do',
          '      [[ "${spid}" =~ ^[0-9a-fA-F-]{8,64}$ ]] || continue',
          '      [[ ! -e "/run/claudedeck/${spid}" ]] || continue',
          '      sp_dir="/var/lib/claudedeck/${spid}"',
          '      [[ -d "${sp_dir}" && ! -L "${sp_dir}" ]] || continue',
          '      [[ -d "${sp_dir}/homes" && ! -L "${sp_dir}/homes" ]] || continue',
          '      if [[ -d "${sp_dir}/homes/ws" && ! -L "${sp_dir}/homes/ws" && -d "${sp_dir}/homes/ws/.config" && ! -L "${sp_dir}/homes/ws/.config" ]]; then',
          '        measure_app_cache_subdirs "${sp_dir}/homes/ws/.config/Claude"',
          '        measure_app_cache_subdirs "${sp_dir}/homes/ws/.config/chromium-oauth"',
          '      fi',
          '      if [[ -d "${sp_dir}/homes/br" && ! -L "${sp_dir}/homes/br" && -d "${sp_dir}/homes/br/.config" && ! -L "${sp_dir}/homes/br/.config" ]]; then',
          '        measure_app_cache_subdirs "${sp_dir}/homes/br/.config/chromium"',
          '      fi',
          '    done',
          '  fi',
          'fi',
          'printf \'CLAUDEVM_STORAGE\\t%s\\t%s\\t%s\\n\' "${ROOT_USED}" "${ROOT_TOTAL}" "${RECLAIM}"',
        ].join('\n'),
        '--',
        enforceKnownFilter ? '1' : '0',
        pendingIds.join(','),
        safeStoppedIds.join(','),
        ...protectedIds,
      ],
      limaEnv,
      15_000,
    );

    const match = /^CLAUDEVM_STORAGE\t(\d+)\t(\d+)\t(\d+)$/m.exec(String(res.stdout));
    if (!match) {
      return {
        usedBytes: null,
        totalBytes: null,
        reclaimableBytes: 0,
      };
    }

    const usedBytes = Number.parseInt(match[1]!, 10);
    const totalBytes = Number.parseInt(match[2]!, 10);
    const reclaimableBytes = Number.parseInt(match[3]!, 10);
    return {
      usedBytes: Number.isFinite(usedBytes) && totalBytes > 0 ? usedBytes : null,
      totalBytes: Number.isFinite(totalBytes) && totalBytes > 0 ? totalBytes : null,
      reclaimableBytes: Number.isFinite(reclaimableBytes) ? Math.max(0, reclaimableBytes) : 0,
    };
  }

  public async inspectStorageFootprint(
    knownProfileIds?: readonly string[],
  ): Promise<VmStorageFootprint> {
    if (!this.shouldPurgeLimaGuestState()) {
      return {
        vmStatus: 'not-created',
        vmAllocatedBytes: 0,
        vmLogicalBytes: 0,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes: 0,
        limaCacheReclaimableBytes: 0,
        statusNote: 'Shared Lima VM hypervisor execution is disabled in this runtime context.',
      };
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);

    const vmDisk = await measureDirectoryFootprint(limaHome, vmInstanceDir, new Set<string>());
    const macCacheDir = path.join(rootDir, 'Library', 'Caches', 'lima');
    const xdgCacheDir = path.join(rootDir, '.cache', 'lima');
    const macDownloadDir = path.join(macCacheDir, 'download');
    const xdgDownloadDir = path.join(xdgCacheDir, 'download');

    const seenDownloadInodes = new Set<string>();
    const [dlMac, dlXdg] = await Promise.all([
      measureDirectoryFootprint(rootDir, macDownloadDir, seenDownloadInodes),
      measureDirectoryFootprint(rootDir, xdgDownloadDir, seenDownloadInodes),
    ]);
    const limaCacheReclaimableBytes = dlMac.allocatedBytes + dlXdg.allocatedBytes;

    const seenCacheInodes = new Set<string>();
    const [cacheMac, cacheXdg] = await Promise.all([
      measureDirectoryFootprint(rootDir, macCacheDir, seenCacheInodes),
      measureDirectoryFootprint(rootDir, xdgCacheDir, seenCacheInodes),
    ]);
    const limaCacheAllocatedBytes = cacheMac.allocatedBytes + cacheXdg.allocatedBytes;

    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return {
        vmStatus: 'unavailable',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote: 'Lima (limactl) is not installed on this host.',
      };
    }

    const hasInstanceDir = fs.existsSync(vmInstanceDir);
    if (!hasInstanceDir && !this.limaCommandRunner) {
      return {
        vmStatus: 'not-created',
        vmAllocatedBytes: 0,
        vmLogicalBytes: 0,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote: 'Shared Lima VM has not been created yet.',
      };
    }

    let limaEnv: Record<string, string>;
    try {
      limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
    } catch (err) {
      return {
        vmStatus: 'unavailable',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote: err instanceof Error ? err.message : String(err),
      };
    }

    let rawStatus: string | undefined;
    try {
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 10_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      rawStatus = statuses.get(this.limaVmName);
    } catch (err) {
      return {
        vmStatus: 'unavailable',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote:
          err instanceof Error ? `Unable to query Lima status: ${err.message}` : String(err),
      };
    }

    if (!rawStatus) {
      return {
        vmStatus: hasInstanceDir ? 'stopped' : 'not-created',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote: hasInstanceDir
          ? 'Shared Lima VM is stopped. Start a local VM profile to inspect guest filesystem usage.'
          : 'Shared Lima VM has not been created yet.',
      };
    }

    if (rawStatus.toLowerCase() !== 'running') {
      return {
        vmStatus: 'stopped',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote:
          'Shared Lima VM is stopped. Start a local VM profile to inspect live guest filesystem usage and reclaimable caches.',
      };
    }

    try {
      const guestProbe = await this.probeRunningGuestStorage(
        limactlBin,
        limaEnv,
        knownProfileIds,
      );
      return {
        vmStatus: 'running',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: guestProbe.reclaimableBytes,
        guestRootUsedBytes: guestProbe.usedBytes,
        guestRootTotalBytes: guestProbe.totalBytes,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote:
          guestProbe.usedBytes === null
            ? 'Shared Lima VM is running; live guest df telemetry was unavailable.'
            : null,
      };
    } catch (err) {
      return {
        vmStatus: 'running',
        vmAllocatedBytes: vmDisk.allocatedBytes,
        vmLogicalBytes: vmDisk.logicalBytes,
        vmReclaimableBytes: 0,
        guestRootUsedBytes: null,
        guestRootTotalBytes: null,
        limaCacheAllocatedBytes,
        limaCacheReclaimableBytes,
        statusNote:
          err instanceof Error
            ? `Unable to inspect guest filesystem: ${err.message}`
            : String(err),
      };
    }
  }

  public async pruneStorageCaches(
    options?: VmStoragePruneOptions,
  ): Promise<VmStoragePruneSummary> {
    if (!this.shouldPurgeLimaGuestState()) {
      return {
        limaReclaimedBytes: 0,
        guestReclaimedBytes: 0,
        limaStatus: 'skipped',
        limaDetail: 'Shared Lima VM hypervisor execution is disabled in this runtime context.',
        guestStatus: 'skipped',
        guestDetail: 'Shared Lima VM hypervisor execution is disabled in this runtime context.',
      };
    }
    const pruneLima = options?.limaDownloadCache ?? true;
    const pruneGuest = options?.guestVmCaches ?? true;
    const knownProfileIds = options?.knownProfileIds;
    const stoppedProfileIds = options?.stoppedProfileIds;

    return await this.runExclusiveLimaLifecycle(async () => {
      const { rootDir, limaHome } = this.peekLimaDirectories();
      const vmInstanceDir = path.join(limaHome, this.limaVmName);
      const macDownloadDir = path.join(rootDir, 'Library', 'Caches', 'lima', 'download');
      const xdgDownloadDir = path.join(rootDir, '.cache', 'lima', 'download');
      const limactlBin = this.resolveLimactlBinary();

      let limaReclaimedBytes = 0;
      let limaStatus: 'pruned' | 'skipped' | 'failed' = 'skipped';
      let limaDetail = 'Lima download cache prune was not requested.';

      if (pruneLima) {
        const hasRoot = fs.existsSync(rootDir);
        if (!hasRoot && !limactlBin) {
          limaStatus = 'skipped';
          limaDetail = 'No Lima cache directory found on host.';
        } else {
          try {
            const beforeSeen = new Set<string>();
            const [beforeMac, beforeXdg] = await Promise.all([
              measureDirectoryFootprint(rootDir, macDownloadDir, beforeSeen),
              measureDirectoryFootprint(rootDir, xdgDownloadDir, beforeSeen),
            ]);
            const beforeBytes = beforeMac.allocatedBytes + beforeXdg.allocatedBytes;

            if (limactlBin) {
              try {
                const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
                await this.execLimaRaw(limactlBin, ['prune'], limaEnv, 30_000).catch(
                  () => undefined,
                );
              } catch {
                // ignore env build errors for host-only fs cache cleanup
              }
            }

            await removeNonSymlinkCachedBlobs(rootDir, macDownloadDir);
            await removeNonSymlinkCachedBlobs(rootDir, xdgDownloadDir);

            const afterSeen = new Set<string>();
            const [afterMac, afterXdg] = await Promise.all([
              measureDirectoryFootprint(rootDir, macDownloadDir, afterSeen),
              measureDirectoryFootprint(rootDir, xdgDownloadDir, afterSeen),
            ]);
            const afterBytes = afterMac.allocatedBytes + afterXdg.allocatedBytes;

            limaReclaimedBytes = Math.max(0, beforeBytes - afterBytes);
            limaStatus = 'pruned';
            limaDetail =
              limaReclaimedBytes > 0
                ? `Reclaimed ${formatHumanBytes(limaReclaimedBytes)} from Lima download cache.`
                : 'Lima download cache is already clean (0 B reclaimed).';
          } catch (err) {
            limaStatus = 'failed';
            limaDetail = err instanceof Error ? err.message : String(err);
          }
        }
      }

      let guestReclaimedBytes = 0;
      let guestStatus: 'pruned' | 'skipped' | 'failed' = 'skipped';
      let guestDetail = 'Guest VM cache compaction was not requested.';

      if (pruneGuest) {
        const hasInstanceDir = fs.existsSync(vmInstanceDir);
        if (!limactlBin) {
          guestStatus = 'skipped';
          guestDetail = 'Lima (limactl) is not installed on this host.';
        } else if (!hasInstanceDir && !this.limaCommandRunner) {
          guestStatus = 'skipped';
          guestDetail = 'Shared Lima VM has not been created yet.';
        } else {
          try {
            const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
            const listRes = await this.execLimaRaw(
              limactlBin,
              ['list', '--json'],
              limaEnv,
              15_000,
            );
            const statuses = parseLimaListStatuses(String(listRes.stdout));
            const rawStatus = statuses.get(this.limaVmName);

            if (!rawStatus || rawStatus.toLowerCase() !== 'running') {
              guestStatus = 'skipped';
              guestDetail =
                'Shared Lima VM is stopped; skipped guest compaction without cold-booting VM.';
            } else {
              await this.cancelBaseVmIdleShutdownLocked(
                limactlBin,
                limaEnv,
                this.limaVmName,
              ).catch(() => undefined);

              const beforeProbe = await this.probeRunningGuestStorage(
                limactlBin,
                limaEnv,
                knownProfileIds,
                stoppedProfileIds,
              ).catch(() => ({ usedBytes: null, totalBytes: null, reclaimableBytes: 0 }));

              if (knownProfileIds !== undefined) {
                const { protectedIds } = this.collectProtectedGuestProfileIds(knownProfileIds);
                const orphanScanRes = await this.execLimaRaw(
                  limactlBin,
                  [
                    'shell',
                    '--workdir',
                    '/',
                    this.limaVmName,
                    '--',
                    'sudo',
                    '-n',
                    '/usr/bin/env',
                    '-i',
                    'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                    '/bin/bash',
                    '-c',
                    [
                      'set -euo pipefail',
                      'NL=$\'\\n\'',
                      'KEEP="${NL}"',
                      'for pid in "$@"; do',
                      '  if [[ -n "${pid}" ]]; then KEEP="${KEEP}${pid}${NL}"; fi',
                      'done',
                      'if [[ -d /var/lib/claudedeck && ! -L /var/lib/claudedeck ]]; then',
                      '  shopt -s nullglob',
                      '  for d in /var/lib/claudedeck/*; do',
                      '    [[ -d "${d}" && ! -L "${d}" ]] || continue',
                      '    base="$(basename "${d}")"',
                      '    [[ "${base}" != "mounts" && "${base}" != "host-mounts" ]] || continue',
                      '    [[ "${base}" =~ ^[0-9a-fA-F-]{8,64}$ ]] || continue',
                      '    if [[ "${KEEP}" != *"${NL}${base}${NL}"* ]]; then',
                      '      printf \'%s\\n\' "${base}"',
                      '    fi',
                      '  done',
                      'fi',
                    ].join('\n'),
                    '--',
                    ...protectedIds,
                  ],
                  limaEnv,
                  15_000,
                );
                for (const line of String(orphanScanRes.stdout).split(/\r?\n/)) {
                  const orphanId = line.trim();
                  if (SAFE_UUID_LIKE_PROFILE_ID_REGEX.test(orphanId)) {
                    this.pendingPurgeProfileIds.add(orphanId);
                  }
                }
              }

              await this.flushPendingGuestPurgesAndUsersLocked(limactlBin, limaEnv);

              const { protectedIds: stageKeepIds } =
                this.collectProtectedGuestProfileIds(knownProfileIds);
              const safeStoppedIds =
                this.collectSafeStoppedCachePruneProfileIds(stoppedProfileIds);
              await this.execLimaRaw(
                limactlBin,
                [
                  'shell',
                  '--workdir',
                  '/',
                  this.limaVmName,
                  '--',
                  'sudo',
                  '-n',
                  '/usr/bin/env',
                  '-i',
                  'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                  '/bin/bash',
                  '-c',
                  [
                    'set -euo pipefail',
                    'STOPPED_PRUNE_CSV="$1"',
                    'shift',
                    'NL=$\'\\n\'',
                    'KEEP_STAGE="${NL}"',
                    'for pid in "$@"; do',
                    '  if [[ -n "${pid}" ]]; then KEEP_STAGE="${KEEP_STAGE}${pid}${NL}"; fi',
                    'done',
                    'if [[ -x /opt/claudedeck/guest/install-claude-guest.sh ]] && grep -q -- "--compact-caches" /opt/claudedeck/guest/install-claude-guest.sh 2>/dev/null; then',
                    '  /opt/claudedeck/guest/install-claude-guest.sh --compact-caches',
                    'else',
                    '  apt-get clean 2>/dev/null || true',
                    '  rm -f /var/cache/apt/archives/*.deb /var/cache/apt/*.bin 2>/dev/null || true',
                    '  find /var/lib/apt/lists -maxdepth 1 -type f ! -name "lock" -delete 2>/dev/null || true',
                    '  rm -rf --one-file-system -- /root/.npm /root/.cache 2>/dev/null || true',
                    '  journalctl --vacuum-size=16M 2>/dev/null || true',
                    '  install -d -m 0755 /etc/claude-vm && printf "v2\\n" > /etc/claude-vm/guest-cache-compacted && chmod 0644 /etc/claude-vm/guest-cache-compacted',
                    'fi',
                    'shopt -s nullglob',
                    'for stage_d in /tmp/claudedeck-stage-*; do',
                    '  [[ -e "${stage_d}" && ! -L "${stage_d}" ]] || continue',
                    '  sid="${stage_d#/tmp/claudedeck-stage-}"',
                    '  if [[ "${KEEP_STAGE}" != *"${NL}${sid}${NL}"* ]]; then',
                    '    rm -rf --one-file-system -- "${stage_d}"',
                    '  fi',
                    'done',
                    'purge_app_regenerate_caches() {',
                    '  local app_dir="$1"',
                    '  [[ -d "${app_dir}" && ! -L "${app_dir}" ]] || return 0',
                    '  local cname sub_profile part_dir',
                    '  for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
                    '    if [[ -d "${app_dir}/${cname}" && ! -L "${app_dir}/${cname}" ]]; then',
                    '      rm -rf --one-file-system -- "${app_dir}/${cname}"',
                    '    fi',
                    '  done',
                    '  for sub_profile in "${app_dir}/Default" "${app_dir}"/Profile\\ *; do',
                    '    [[ -d "${sub_profile}" && ! -L "${sub_profile}" ]] || continue',
                    '    for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
                    '      if [[ -d "${sub_profile}/${cname}" && ! -L "${sub_profile}/${cname}" ]]; then',
                    '        rm -rf --one-file-system -- "${sub_profile}/${cname}"',
                    '      fi',
                    '    done',
                    '  done',
                    '  if [[ -d "${app_dir}/Partitions" && ! -L "${app_dir}/Partitions" ]]; then',
                    '    for part_dir in "${app_dir}/Partitions"/*; do',
                    '      [[ -d "${part_dir}" && ! -L "${part_dir}" ]] || continue',
                    '      for cname in "Cache" "Code Cache" "GPUCache" "DawnGraphiteCache" "DawnWebGPUCache"; do',
                    '        if [[ -d "${part_dir}/${cname}" && ! -L "${part_dir}/${cname}" ]]; then',
                    '          rm -rf --one-file-system -- "${part_dir}/${cname}"',
                    '        fi',
                    '      done',
                    '    done',
                    '  fi',
                    '}',
                    'if [[ -n "${STOPPED_PRUNE_CSV}" && -d /var/lib/claudedeck && ! -L /var/lib/claudedeck ]]; then',
                    '  ACTIVE_NETNS="$(ip netns list 2>/dev/null | awk \'{print $1}\' || true)"',
                    '  IFS=\',\' read -r -a sp_arr <<< "${STOPPED_PRUNE_CSV}"',
                    '  for spid in "${sp_arr[@]}"; do',
                    '    [[ "${spid}" =~ ^[0-9a-fA-F-]{8,64}$ ]] || continue',
                    '    [[ ! -e "/run/claudedeck/${spid}" ]] || continue',
                    '    short_spid="${spid//-/}"',
                    '    short_spid="${short_spid:0:8}"',
                    '    if [[ -n "${ACTIVE_NETNS}" ]] && printf \'%s\\n\' "${ACTIVE_NETNS}" | grep -Fxq "cd_prof_${short_spid}"; then',
                    '      continue',
                    '    fi',
                    '    sp_dir="/var/lib/claudedeck/${spid}"',
                    '    [[ -d "${sp_dir}" && ! -L "${sp_dir}" ]] || continue',
                    '    [[ -d "${sp_dir}/homes" && ! -L "${sp_dir}/homes" ]] || continue',
                    '    if [[ -d "${sp_dir}/homes/ws" && ! -L "${sp_dir}/homes/ws" && -d "${sp_dir}/homes/ws/.config" && ! -L "${sp_dir}/homes/ws/.config" ]]; then',
                    '      purge_app_regenerate_caches "${sp_dir}/homes/ws/.config/Claude"',
                    '      purge_app_regenerate_caches "${sp_dir}/homes/ws/.config/chromium-oauth"',
                    '    fi',
                    '    if [[ -d "${sp_dir}/homes/br" && ! -L "${sp_dir}/homes/br" && -d "${sp_dir}/homes/br/.config" && ! -L "${sp_dir}/homes/br/.config" ]]; then',
                    '      purge_app_regenerate_caches "${sp_dir}/homes/br/.config/chromium"',
                    '    fi',
                    '  done',
                    'fi',
                    'fstrim / 2>/dev/null || true',
                  ].join('\n'),
                  '--',
                  safeStoppedIds.join(','),
                  ...stageKeepIds,
                ],
                limaEnv,
                120_000,
              );

              const afterProbe = await this.probeRunningGuestStorage(
                limactlBin,
                limaEnv,
                knownProfileIds,
                stoppedProfileIds,
              ).catch(() => ({ usedBytes: null, totalBytes: null, reclaimableBytes: 0 }));

              const usedDelta =
                beforeProbe.usedBytes !== null && afterProbe.usedBytes !== null
                  ? Math.max(0, beforeProbe.usedBytes - afterProbe.usedBytes)
                  : 0;
              const reclaimDelta = Math.max(
                0,
                beforeProbe.reclaimableBytes - afterProbe.reclaimableBytes,
              );
              guestReclaimedBytes = Math.max(usedDelta, reclaimDelta);
              guestStatus = 'pruned';
              guestDetail =
                guestReclaimedBytes > 0
                  ? `Reclaimed ${formatHumanBytes(guestReclaimedBytes)} inside shared Lima VM.`
                  : 'Compacted guest caches inside shared Lima VM (0 B additional space reclaimed).';
            }
          } catch (err) {
            guestStatus = 'failed';
            guestDetail = err instanceof Error ? err.message : String(err);
          }
        }
      }

      return {
        limaReclaimedBytes,
        guestReclaimedBytes,
        limaStatus,
        limaDetail,
        guestStatus,
        guestDetail,
      };
    });
  }

  /**
   * Compacts guest APT/npm/journal caches inside a running `claudedeck-base` VM and, ONLY for
   * profile IDs explicitly passed in `stoppedProfileIds`, clears safe regenerate-on-demand
   * Chromium/Electron cache subdirs (`Cache`, `Code Cache`, `GPUCache`, `DawnGraphiteCache`,
   * `DawnWebGPUCache`) under `/var/lib/claudedeck/<stoppedProfileId>/homes/{ws,br}`.
   */
  public async pruneLimaGuestCaches(options?: {
    knownProfileIds?: readonly string[];
    stoppedProfileIds?: readonly string[];
  }): Promise<VmStoragePruneSummary> {
    return await this.pruneStorageCaches({
      limaDownloadCache: false,
      guestVmCaches: true,
      knownProfileIds: options?.knownProfileIds,
      stoppedProfileIds: options?.stoppedProfileIds,
    });
  }

  private readPersistedProfileRuntimeMode(profileId: string): Profile['runtimeMode'] | undefined {
    const runtimesRoot = path.resolve(this.workRootDir, 'runtimes');
    const profileDir = path.resolve(runtimesRoot, profileId);
    if (path.dirname(profileDir) !== runtimesRoot) {
      return undefined;
    }
    const manifestPath = path.join(profileDir, 'launch-manifest.json');
    try {
      const dirStat = fs.lstatSync(profileDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        return undefined;
      }
      const manifestStat = fs.lstatSync(manifestPath);
      if (
        manifestStat.isSymbolicLink() ||
        !manifestStat.isFile() ||
        manifestStat.size > 256 * 1024
      ) {
        return undefined;
      }
      const raw = fs.readFileSync(manifestPath, 'utf8');
      const parsed = JSON.parse(raw) as { runtimeMode?: unknown };
      const mode = parsed?.runtimeMode;
      if (
        mode === 'local-vm' ||
        mode === 'local-container' ||
        mode === 'remote-vps' ||
        mode === 'preview-sandbox'
      ) {
        return mode;
      }
    } catch {
      // Best-effort lookup when launch-manifest.json is absent or unreadable
    }
    return undefined;
  }

  public async removeProfileArtifacts(
    profileId: string,
    options?: { runtimeMode?: Profile['runtimeMode'] },
  ): Promise<void> {
    if (!profileId || !/^[a-zA-Z0-9_-]{1,128}$/.test(profileId)) {
      throw new Error(`Invalid profileId "${profileId}" for runtime artifact cleanup.`);
    }
    return this.runExclusiveForProfile(profileId, async () => {
      const existing = this.runtimes.get(profileId);
      if (existing?.info.status === 'running') {
        throw new Error(
          `Refusing to remove runtime artifacts for profile "${profileId}" while runtime is still running; stop the runtime first.`,
        );
      }

      this.teardownGuestOpenUrlWatcherForProfile(profileId);

      const effectiveRuntimeMode =
        options?.runtimeMode ??
        existing?.info.runtimeMode ??
        this.readPersistedProfileRuntimeMode(profileId);

      const skipLimaGuestPurge =
        effectiveRuntimeMode === 'remote-vps' || effectiveRuntimeMode === 'preview-sandbox';

      if (this.shouldPurgeLimaGuestState() && !skipLimaGuestPurge) {
        await this.purgeProfileGuestState(profileId);
      }

      const runtimesRoot = path.resolve(this.workRootDir, 'runtimes');
      const targetDir = path.resolve(runtimesRoot, profileId);
      if (path.dirname(targetDir) !== runtimesRoot) {
        throw new Error(`Refusing out-of-bounds artifact removal for "${profileId}".`);
      }

      await fs.promises.rm(targetDir, { recursive: true, force: true });

      const scratchBridgeRoot = path.resolve(os.tmpdir(), 'claudedeck-scratch', 'bridge');
      const scratchLimaRoot = path.resolve(os.tmpdir(), 'claudedeck-scratch', 'lima');
      const targetBridgeScratch = path.resolve(scratchBridgeRoot, profileId);
      const targetLimaScratch = path.resolve(scratchLimaRoot, profileId);
      if (path.dirname(targetBridgeScratch) === scratchBridgeRoot) {
        await fs.promises.rm(targetBridgeScratch, { recursive: true, force: true });
      }
      if (path.dirname(targetLimaScratch) === scratchLimaRoot) {
        await fs.promises.rm(targetLimaScratch, { recursive: true, force: true });
      }

      this.runtimes.delete(profileId);
      this.lastEgressByProfile.delete(profileId);
    });
  }

  public async dropFilesToGuestVnc(
    profile: Profile,
    rawInput: DropVncFilesInput,
  ): Promise<DropVncFilesResult> {
    if (profile.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: dropFilesToGuestVnc requires a local VM profile and is not supported for remote-vps profiles.',
      );
    }
    const parsed = DropVncFilesInputSchema.parse(rawInput);
    if (parsed.profileId !== profile.id) {
      throw new Error('Profile ID mismatch in dropFilesToGuestVnc request.');
    }
    const active = this.runtimes.get(profile.id);
    if (!active || active.info.status !== 'running') {
      throw new Error('当前隔离环境尚未运行，请先启动环境后再拖入文件。');
    }

    const workspaceUser = profile.fingerprint.guestUsers.workspaceUser;
    const workspaceHome = profile.fingerprint.guestUsers.workspaceHome;
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(workspaceUser)) {
      throw new Error('Invalid guest workspaceUser identifier.');
    }

    const MAX_SINGLE_DROP_BYTES = 256 * 1024 * 1024;
    const MAX_TOTAL_DROP_BYTES = 512 * 1024 * 1024;
    const MAX_BASE64_DROP_BYTES = 25 * 1024 * 1024;

    const sanitizeDroppedFileName = (rawName: string, used: Set<string>): string => {
      const leaf = rawName.split(/[\\/]/).pop() ?? 'dropped-file';
      const cleaned = Array.from(leaf)
        .filter((ch) => {
          const code = ch.charCodeAt(0);
          return code >= 0x20 && code !== 0x7f && ch !== '/' && ch !== '\\';
        })
        .join('')
        .trim();
      const baseCandidate =
        !cleaned || cleaned === '.' || cleaned === '..' ? 'dropped-file' : cleaned;
      const dotIdx = baseCandidate.lastIndexOf('.');
      const stemRaw = dotIdx > 0 ? baseCandidate.slice(0, dotIdx) : baseCandidate;
      const extRaw = dotIdx > 0 ? baseCandidate.slice(dotIdx).slice(0, 32) : '';
      let stem = stemRaw;
      while (Buffer.byteLength(`${stem}${extRaw}`, 'utf8') > 180 && stem.length > 1) {
        stem = stem.slice(0, -1);
      }
      let candidate = `${stem}${extRaw}`;
      let suffix = 2;
      while (used.has(candidate.toLowerCase())) {
        candidate = `${stem}-${suffix}${extRaw}`;
        suffix += 1;
      }
      used.add(candidate.toLowerCase());
      return candidate;
    };

    const hostStageDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-drop-'));
    await fs.promises.chmod(hostStageDir, 0o700).catch(() => undefined);

    try {
      const usedNames = new Set<string>();
      const stagedNames: string[] = [];
      let totalBytes = 0;

      for (const item of parsed.files) {
        const safeName = sanitizeDroppedFileName(item.name, usedNames);
        const stagedDest = path.join(hostStageDir, safeName);

        if (item.hostPath && item.hostPath.trim().length > 0) {
          let realFile: string;
          try {
            realFile = await fs.promises.realpath(item.hostPath.trim());
          } catch {
            throw new Error(`无法读取拖入文件 "${safeName}"，请确认文件存在且具有读取权限。`);
          }
          if (this.isForbiddenHostPath(realFile)) {
            throw new Error(`安全策略拦截：禁止将敏感凭据或系统配置目录文件 "${safeName}" 拖入虚拟机。`);
          }
          const st = await fs.promises.stat(realFile);
          if (st.isDirectory()) {
            throw new Error(
              `暂不支持直接拖入文件夹 "${safeName}"，请压缩为 .zip 后拖入，或在环境设置中挂载为项目目录。`,
            );
          }
          if (!st.isFile()) {
            throw new Error(`仅支持拖入普通文件（"${safeName}" 类型不受支持）。`);
          }
          if (st.size > MAX_SINGLE_DROP_BYTES) {
            throw new Error(`单文件大小超出 256 MiB 限制（"${safeName}"）。`);
          }
          totalBytes += st.size;
          if (totalBytes > MAX_TOTAL_DROP_BYTES) {
            throw new Error('单次拖入文件总大小超出 512 MiB 限制。');
          }
          await fs.promises.copyFile(realFile, stagedDest);
          await fs.promises.chmod(stagedDest, 0o600).catch(() => undefined);
        } else if (item.base64Data !== undefined) {
          const buf = Buffer.from(item.base64Data, 'base64');
          if (buf.byteLength > MAX_BASE64_DROP_BYTES) {
            throw new Error(`内存拖放对象超出 25 MiB 限制（"${safeName}"）。`);
          }
          totalBytes += buf.byteLength;
          if (totalBytes > MAX_TOTAL_DROP_BYTES) {
            throw new Error('单次拖入文件总大小超出限制。');
          }
          await fs.promises.writeFile(stagedDest, buf, { mode: 0o600 });
        } else {
          throw new Error(`无法解析拖入文件 "${safeName}" 的本地路径，请从 Finder 重新拖入。`);
        }

        stagedNames.push(safeName);
      }

      const guestPaths = stagedNames.map((n) => `${workspaceHome}/Downloads/${n}`);
      const vmName = active.limaVmName;
      const limactlBin = this.resolveLimactlBinary();
      if (!vmName || !limactlBin) {
        return {
          ok: true,
          deliveredCount: guestPaths.length,
          guestPaths,
          method: 'staged-only',
        };
      }

      const { rootDir, limaHome } = await this.resolveLimaDirectories();
      const limaEnv = this.buildCleanLimaEnv(
        rootDir,
        limaHome,
        profile.geo.resolvedTimezone ?? 'UTC',
        profile.geo.resolvedLocale,
      );

      const nonce = crypto.randomBytes(6).toString('hex');
      const vmStageDir = `/tmp/claudedeck-drop-${nonce}`;
      const shortId = profile.id.replace(/-/g, '').slice(0, 8);
      const netnsName = `cd_prof_${shortId}`;
      const fallbackScreenW = Math.max(320, profile.fingerprint.display.screenWidth);
      const fallbackScreenH = Math.max(240, profile.fingerprint.display.screenHeight);
      const rawDropX = Math.round(parsed.dropX);
      const rawDropY = Math.round(parsed.dropY);

      await this.execLimaRaw(
        limactlBin,
        ['copy', '-r', hostStageDir, `${vmName}:${vmStageDir}`],
        limaEnv,
        60_000,
      );

      const guestDropScript = [
        'set -euo pipefail',
        'PROFILE_ID="$1"; NETNS_NAME="$2"; WS_USER="$3"; RAW_DROP_X="$4"; RAW_DROP_Y="$5"; FALLBACK_W="$6"; FALLBACK_H="$7"; STAGE_DIR="$8"',
        'shift 8',
        'ROOT_STAGE_PARENT="/run/claudedeck-staging"',
        'if [[ -L "${ROOT_STAGE_PARENT}" ]]; then',
        '  echo "Error: refusing symlinked staging parent directory." >&2',
        '  exit 1',
        'fi',
        'install -d -m 0700 -o root -g root "${ROOT_STAGE_PARENT}"',
        'ROOT_STAGE_DIR="${ROOT_STAGE_PARENT}/drop-${PROFILE_ID}-$$"',
        'cleanup() { rm -rf -- "${STAGE_DIR}" "${ROOT_STAGE_DIR}" 2>/dev/null || true; }',
        'trap cleanup EXIT',
        'if [[ ! -d "${STAGE_DIR}" || -L "${STAGE_DIR}" ]]; then',
        '  echo "Error: staged drop directory missing or symlinked." >&2',
        '  exit 1',
        'fi',
        'if [[ -L "${ROOT_STAGE_DIR}" || -e "${ROOT_STAGE_DIR}" ]]; then',
        '  rm -rf -- "${ROOT_STAGE_DIR}"',
        'fi',
        'install -d -m 0700 -o root -g root "${ROOT_STAGE_DIR}"',
        'STAGED_NAMES=()',
        'for fname in "$@"; do',
        '  if [[ -z "${fname}" || "${fname}" == "." || "${fname}" == ".." || "${fname}" == */* ]]; then',
        '    continue',
        '  fi',
        '  src="${STAGE_DIR}/${fname}"',
        '  if [[ -f "${src}" && ! -L "${src}" ]]; then',
        '    install -m 0600 -o root -g root -- "${src}" "${ROOT_STAGE_DIR}/${fname}"',
        '    STAGED_NAMES+=("${fname}")',
        '  fi',
        'done',
        'rm -rf -- "${STAGE_DIR}" 2>/dev/null || true',
        'if [[ "${#STAGED_NAMES[@]}" -eq 0 ]]; then',
        '  echo "Error: no regular staged drop files found." >&2',
        '  exit 1',
        'fi',
        'NPID=""',
        'if [[ -f "/run/claudedeck/${PROFILE_ID}/ns-inner.pid" ]]; then',
        '  CAND_PID="$(cat "/run/claudedeck/${PROFILE_ID}/ns-inner.pid" 2>/dev/null || true)"',
        '  if [[ "${CAND_PID}" =~ ^[0-9]+$ && "${CAND_PID}" -gt 1 ]] && kill -0 "${CAND_PID}" 2>/dev/null; then',
        '    NPID="${CAND_PID}"',
        '  fi',
        'fi',
        'if [[ -z "${NPID}" && -f "/run/claudedeck/${PROFILE_ID}/namespace.pid" ]]; then',
        '  PARENT_NS_PID="$(cat "/run/claudedeck/${PROFILE_ID}/namespace.pid" 2>/dev/null || true)"',
        '  if [[ "${PARENT_NS_PID}" =~ ^[0-9]+$ ]]; then',
        '    CHILD_NS_PID="$(pgrep -P "${PARENT_NS_PID}" 2>/dev/null | head -n 1 || ps -o pid= --ppid "${PARENT_NS_PID}" 2>/dev/null | awk \'NR==1{print $1}\' || true)"',
        '    if [[ "${CHILD_NS_PID}" =~ ^[0-9]+$ && "${CHILD_NS_PID}" -gt 1 ]] && kill -0 "${CHILD_NS_PID}" 2>/dev/null; then',
        '      NPID="${CHILD_NS_PID}"',
        '    fi',
        '  fi',
        'fi',
        'if [[ -z "${NPID}" ]]; then',
        '  CAND_PID="$(cat "/var/lib/claudedeck/${PROFILE_ID}/ns-inner.pid" 2>/dev/null || ip netns pids "${NETNS_NAME}" 2>/dev/null | tail -n 1 || true)"',
        '  if [[ "${CAND_PID}" =~ ^[0-9]+$ && "${CAND_PID}" -gt 1 ]] && kill -0 "${CAND_PID}" 2>/dev/null; then',
        '    NPID="${CAND_PID}"',
        '  fi',
        'fi',
        'if [[ -z "${NPID}" ]]; then',
        '  echo "Error: active guest namespace not found for profile." >&2',
        '  exit 1',
        'fi',
        'INNER_DROP_STAGE_SCRIPT="$(cat <<\'INNER_DROP_EOF\'',
        'set -euo pipefail',
        'umask 077',
        'FNAME="$1"',
        'DL_DIR="${HOME}/Downloads"',
        'if [[ -L "${DL_DIR}" ]]; then',
        '  echo "Error: refusing symlinked Downloads directory." >&2',
        '  exit 1',
        'fi',
        'mkdir -p "${DL_DIR}"',
        'DST="${DL_DIR}/${FNAME}"',
        'if [[ -L "${DST}" || -d "${DST}" ]]; then',
        '  echo "Error: refusing symlinked or directory drop destination." >&2',
        '  exit 1',
        'fi',
        'TMP_DST="${DL_DIR}/.${FNAME}.$$.part"',
        'inner_drop_cleanup() { rm -f -- "${TMP_DST}" 2>/dev/null || true; }',
        'trap inner_drop_cleanup EXIT',
        'rm -f -- "${TMP_DST}"',
        '(set -C; cat > "${TMP_DST}")',
        'chmod 0600 "${TMP_DST}"',
        'mv -f -- "${TMP_DST}" "${DST}"',
        'INNER_DROP_EOF',
        ')"',
        'GUEST_FILES=()',
        'for fname in "${STAGED_NAMES[@]}"; do',
        '  src="${ROOT_STAGE_DIR}/${fname}"',
        '  nsenter -t "${NPID}" -m -u -i -n -p -- runuser -u "${WS_USER}" -- env -i HOME="/home/${WS_USER}" USER="${WS_USER}" LOGNAME="${WS_USER}" PATH="/usr/bin:/bin" /bin/bash -c "${INNER_DROP_STAGE_SCRIPT}" -- "${fname}" < "${src}"',
        '  GUEST_FILES+=("/home/${WS_USER}/Downloads/${fname}")',
        'done',
        'WS_DISPLAY=":2"',
        'BOOT_ENV_FILE="/var/lib/claudedeck/${PROFILE_ID}/bootstrap.env"',
        'if [[ -f "${BOOT_ENV_FILE}" && ! -L "${BOOT_ENV_FILE}" ]]; then',
        '  while IFS=\'=\' read -r bk bv || [[ -n "${bk}" ]]; do',
        '    if [[ "${bk}" == "VNC_DISPLAY" && "${bv}" =~ ^:[0-9]{1,4}$ ]]; then WS_DISPLAY="${bv}"; fi',
        '  done < "${BOOT_ENV_FILE}"',
        'fi',
        'LIVE_W="${FALLBACK_W}"',
        'LIVE_H="${FALLBACK_H}"',
        'GEOM_OUT="$(nsenter -t "${NPID}" -m -u -i -n -p -- runuser -u "${WS_USER}" -- env -i HOME="/home/${WS_USER}" USER="${WS_USER}" LOGNAME="${WS_USER}" DISPLAY="${WS_DISPLAY}" XAUTHORITY="/run/desktop-session/ws/Xauthority" PATH="/usr/bin:/bin" sh -c \'if command -v xwininfo >/dev/null 2>&1; then xwininfo -root 2>/dev/null; elif command -v xdpyinfo >/dev/null 2>&1; then xdpyinfo 2>/dev/null; fi\' || true)"',
        'if [[ "${GEOM_OUT}" =~ Width:[[:space:]]*([0-9]+) ]]; then',
        '  PARSED_W="${BASH_REMATCH[1]}"',
        '  if [[ "${GEOM_OUT}" =~ Height:[[:space:]]*([0-9]+) ]]; then',
        '    PARSED_H="${BASH_REMATCH[1]}"',
        '    if (( PARSED_W >= 320 && PARSED_H >= 240 )); then LIVE_W="${PARSED_W}"; LIVE_H="${PARSED_H}"; fi',
        '  fi',
        'elif [[ "${GEOM_OUT}" =~ dimensions:[[:space:]]*([0-9]+)x([0-9]+)[[:space:]]+pixels ]]; then',
        '  PARSED_W="${BASH_REMATCH[1]}"',
        '  PARSED_H="${BASH_REMATCH[2]}"',
        '  if (( PARSED_W >= 320 && PARSED_H >= 240 )); then LIVE_W="${PARSED_W}"; LIVE_H="${PARSED_H}"; fi',
        'fi',
        'DROP_X="${RAW_DROP_X}"',
        'DROP_Y="${RAW_DROP_Y}"',
        'MAX_X=$(( LIVE_W - 12 ))',
        'MAX_Y=$(( LIVE_H - 12 ))',
        'if (( DROP_X < 12 )); then DROP_X=12; elif (( DROP_X > MAX_X )); then DROP_X="${MAX_X}"; fi',
        'if (( DROP_Y < 12 )); then DROP_Y=12; elif (( DROP_Y > MAX_Y )); then DROP_Y="${MAX_Y}"; fi',
        'echo "CLAUDEDECK_DROP_GEOMETRY=${LIVE_W}x${LIVE_H}"',
        'echo "CLAUDEDECK_DROP_COORDS=${DROP_X},${DROP_Y}"',
        'nsenter -t "${NPID}" -m -u -i -n -p -- runuser -u "${WS_USER}" -- env -i HOME="/home/${WS_USER}" USER="${WS_USER}" LOGNAME="${WS_USER}" DISPLAY="${WS_DISPLAY}" XAUTHORITY="/run/desktop-session/ws/Xauthority" XDG_RUNTIME_DIR="/tmp/xdg-${WS_USER}" PATH="/usr/bin:/bin" python3 - "${DROP_X}" "${DROP_Y}" "${GUEST_FILES[@]}" <<\'PYEOF\'',
        'import ctypes, ctypes.util, os, select, subprocess, sys, tempfile, time, urllib.parse',
        'drop_x, drop_y = int(sys.argv[1]), int(sys.argv[2])',
        'files = [os.path.abspath(p) for p in sys.argv[3:]]',
        'uri_str = "".join("file://" + urllib.parse.quote(p) + "\\r\\n" for p in files)',
        'uri_payload = uri_str.encode("utf-8")',
        'x11_lib = ctypes.util.find_library("X11") or "libX11.so.6"',
        'X11 = ctypes.cdll.LoadLibrary(x11_lib)',
        'DisplayP, Window, Atom, Time, Bool = ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_int',
        'class XClientMessageData(ctypes.Union): _fields_ = [("b", ctypes.c_char * 20), ("s", ctypes.c_short * 10), ("l", ctypes.c_long * 5)]',
        'class XClientMessageEvent(ctypes.Structure): _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", Bool), ("display", DisplayP), ("window", Window), ("message_type", Atom), ("format", ctypes.c_int), ("data", XClientMessageData)]',
        'class XSelectionRequestEvent(ctypes.Structure): _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", Bool), ("display", DisplayP), ("owner", Window), ("requestor", Window), ("selection", Atom), ("target", Atom), ("property", Atom), ("time", Time)]',
        'class XSelectionEvent(ctypes.Structure): _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", Bool), ("display", DisplayP), ("requestor", Window), ("selection", Atom), ("target", Atom), ("property", Atom), ("time", Time)]',
        'class XPropertyEvent(ctypes.Structure): _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", Bool), ("display", DisplayP), ("window", Window), ("atom", Atom), ("time", Time), ("state", ctypes.c_int)]',
        'class XEvent(ctypes.Union): _fields_ = [("type", ctypes.c_int), ("xclient", XClientMessageEvent), ("xselectionrequest", XSelectionRequestEvent), ("xselection", XSelectionEvent), ("xproperty", XPropertyEvent), ("pad", ctypes.c_long * 24)]',
        'X11.XOpenDisplay.argtypes, X11.XOpenDisplay.restype = [ctypes.c_char_p], DisplayP',
        'X11.XDefaultRootWindow.argtypes, X11.XDefaultRootWindow.restype = [DisplayP], Window',
        'X11.XInternAtom.argtypes, X11.XInternAtom.restype = [DisplayP, ctypes.c_char_p, Bool], Atom',
        'X11.XCreateSimpleWindow.argtypes, X11.XCreateSimpleWindow.restype = [DisplayP, Window, ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong], Window',
        'X11.XSelectInput.argtypes = [DisplayP, Window, ctypes.c_long]',
        'X11.XSetSelectionOwner.argtypes = [DisplayP, Atom, Window, Time]',
        'X11.XGetWindowProperty.argtypes, X11.XGetWindowProperty.restype = [DisplayP, Window, Atom, ctypes.c_long, ctypes.c_long, Bool, Atom, ctypes.POINTER(Atom), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p)], ctypes.c_int',
        'X11.XFree.argtypes = [ctypes.c_void_p]',
        'X11.XTranslateCoordinates.argtypes, X11.XTranslateCoordinates.restype = [DisplayP, Window, Window, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(Window)], Bool',
        'X11.XChangeProperty.argtypes = [DisplayP, Window, Atom, Atom, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]',
        'X11.XSendEvent.argtypes, X11.XSendEvent.restype = [DisplayP, Window, Bool, ctypes.c_long, ctypes.POINTER(XEvent)], ctypes.c_int',
        'X11.XFlush.argtypes, X11.XPending.argtypes, X11.XPending.restype = [DisplayP], [DisplayP], ctypes.c_int',
        'X11.XNextEvent.argtypes, X11.XConnectionNumber.argtypes, X11.XConnectionNumber.restype = [DisplayP, ctypes.POINTER(XEvent)], [DisplayP], ctypes.c_int',
        'X11.XDestroyWindow.argtypes, X11.XCloseDisplay.argtypes = [DisplayP, Window], [DisplayP]',
        'dpy = X11.XOpenDisplay(None)',
        'if not dpy:',
        '    print("CLAUDEDECK_DROP_METHOD=staged-only"); sys.exit(0)',
        'root = X11.XDefaultRootWindow(dpy)',
        'atom = lambda n: X11.XInternAtom(dpy, n.encode(), 0)',
        'a_aware, a_sel, a_enter, a_pos, a_status, a_drop, a_finished, a_copy, a_typelist, a_uri, a_targets, a_utf8, a_active, a_ts = [',
        '    atom(x) for x in ("XdndAware","XdndSelection","XdndEnter","XdndPosition","XdndStatus","XdndDrop","XdndFinished","XdndActionCopy","XdndTypeList","text/uri-list","TARGETS","UTF8_STRING","_NET_ACTIVE_WINDOW","_CD_DROP_TS")',
        ']',
        'def get_ver(w):',
        '    at, af, ni, ba, pr = Atom(), ctypes.c_int(), ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_void_p()',
        '    v = None',
        '    if X11.XGetWindowProperty(dpy, w, a_aware, 0, 1, 0, 0, ctypes.byref(at), ctypes.byref(af), ctypes.byref(ni), ctypes.byref(ba), ctypes.byref(pr)) == 0 and pr.value and ni.value >= 1:',
        '        v = min(5, int(ctypes.cast(pr, ctypes.POINTER(ctypes.c_ulong))[0]))',
        '    if pr.value: X11.XFree(pr)',
        '    return v',
        'cur, target_win, ver = root, None, 5',
        'for _ in range(32):',
        '    vv = get_ver(cur)',
        '    if vv is not None: target_win, ver = cur, vv',
        '    dx, dy, ch = ctypes.c_int(), ctypes.c_int(), Window()',
        '    if not X11.XTranslateCoordinates(dpy, root, cur, drop_x, drop_y, ctypes.byref(dx), ctypes.byref(dy), ctypes.byref(ch)) or not ch.value: break',
        '    cur = ch.value',
        'if not target_win:',
        '    at, af, ni, ba, pr = Atom(), ctypes.c_int(), ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_void_p()',
        '    if X11.XGetWindowProperty(dpy, root, a_active, 0, 1, 0, 0, ctypes.byref(at), ctypes.byref(af), ctypes.byref(ni), ctypes.byref(ba), ctypes.byref(pr)) == 0 and pr.value and ni.value >= 1:',
        '        aw = ctypes.cast(pr, ctypes.POINTER(ctypes.c_ulong))[0]',
        '        vv = get_ver(aw) if aw else None',
        '        if vv is not None: target_win, ver = aw, vv',
        '    if pr.value: X11.XFree(pr)',
        'accepted_xdnd = False',
        'if target_win:',
        '    src_win = X11.XCreateSimpleWindow(dpy, root, -10, -10, 1, 1, 0, 0, 0)',
        '    X11.XSelectInput(dpy, src_win, 1 << 22); dummy = ctypes.c_ubyte(1)',
        '    X11.XChangeProperty(dpy, src_win, a_ts, 4, 8, 0, ctypes.byref(dummy), 1); X11.XFlush(dpy)',
        '    ev, fd, server_time = XEvent(), X11.XConnectionNumber(dpy), 0',
        '    t_end = time.monotonic() + 0.5',
        '    while not server_time and time.monotonic() < t_end:',
        '        while X11.XPending(dpy) > 0:',
        '            X11.XNextEvent(dpy, ctypes.byref(ev))',
        '            if ev.type == 28: server_time = ev.xproperty.time',
        '        if not server_time: select.select([fd], [], [], 0.03)',
        '    X11.XChangeProperty(dpy, src_win, a_typelist, 4, 32, 0, (Atom * 1)(a_uri), 1)',
        '    X11.XSetSelectionOwner(dpy, a_sel, src_win, server_time)',
        '    def send_cm(mtype, l0, l1, l2, l3, l4):',
        '        cm = XEvent(); cm.xclient.type, cm.xclient.display, cm.xclient.window, cm.xclient.message_type, cm.xclient.format = 33, dpy, target_win, mtype, 32',
        '        cm.xclient.data.l[0], cm.xclient.data.l[1], cm.xclient.data.l[2], cm.xclient.data.l[3], cm.xclient.data.l[4] = l0, l1, l2, l3, l4',
        '        X11.XSendEvent(dpy, target_win, 0, 0, ctypes.byref(cm)); X11.XFlush(dpy)',
        '    coords = ((drop_x & 0xFFFF) << 16) | (drop_y & 0xFFFF)',
        '    send_cm(a_enter, src_win, (ver << 24), a_uri, 0, 0)',
        '    send_cm(a_pos, src_win, 0, coords, server_time, a_copy)',
        '    dropped, finished, pos_retries, last_pos, start = False, False, 0, time.monotonic(), time.monotonic()',
        '    while time.monotonic() - start < 2.2 and not finished:',
        '        while X11.XPending(dpy) > 0:',
        '            X11.XNextEvent(dpy, ctypes.byref(ev))',
        '            if ev.type == 30:',
        '                req = ev.xselectionrequest; prop = req.property or req.target; nt = XEvent()',
        '                nt.xselection.type, nt.xselection.display, nt.xselection.requestor, nt.xselection.selection, nt.xselection.target, nt.xselection.time, nt.xselection.property = 31, dpy, req.requestor, req.selection, req.target, req.time, prop',
        '                if req.target == a_targets: X11.XChangeProperty(dpy, req.requestor, prop, 4, 32, 0, (Atom * 3)(a_targets, a_uri, a_utf8), 3)',
        '                elif req.target in (a_uri, a_utf8):',
        '                    buf = ctypes.create_string_buffer(uri_payload, len(uri_payload))',
        '                    X11.XChangeProperty(dpy, req.requestor, prop, req.target, 8, 0, buf, len(uri_payload))',
        '                else: nt.xselection.property = 0',
        '                X11.XSendEvent(dpy, req.requestor, 0, 0, ctypes.byref(nt)); X11.XFlush(dpy)',
        '            elif ev.type == 33:',
        '                if ev.xclient.message_type == a_status and not dropped:',
        '                    if (ev.xclient.data.l[1] & 1) == 1:',
        '                        accepted_xdnd = True',
        '                        send_cm(a_drop, src_win, 0, server_time + pos_retries + 1, 0, 0); dropped = True',
        '                    elif pos_retries >= 6:',
        '                        send_cm(a_drop, src_win, 0, server_time + pos_retries + 1, 0, 0); dropped = True',
        '                elif ev.xclient.message_type == a_finished:',
        '                    finished = True; break',
        '        if not dropped and time.monotonic() - last_pos >= 0.05 and pos_retries < 7:',
        '            pos_retries += 1; last_pos = time.monotonic()',
        '            send_cm(a_pos, src_win, 0, coords + (pos_retries % 2), server_time + pos_retries, a_copy)',
        '        select.select([fd], [], [], 0.02)',
        '    X11.XDestroyWindow(dpy, src_win)',
        'X11.XCloseDisplay(dpy)',
        'if accepted_xdnd:',
        '    print("CLAUDEDECK_DROP_METHOD=xdnd")',
        'else:',
        '    tmp_uri = None',
        '    try:',
        '        fd_u, tmp_uri = tempfile.mkstemp(prefix=".claudedeck-drop-uri-")',
        '        try:',
        '            os.fchmod(fd_u, 0o600)',
        '            os.write(fd_u, uri_payload)',
        '        finally:',
        '            os.close(fd_u)',
        '        subprocess.run(["xclip", "-selection", "clipboard", "-t", "text/uri-list", "-i", tmp_uri], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, timeout=1.5, check=True)',
        '        print("CLAUDEDECK_DROP_METHOD=clipboard")',
        '    except Exception:',
        '        print("CLAUDEDECK_DROP_METHOD=staged-only")',
        '    finally:',
        '        if tmp_uri:',
        '            try: os.unlink(tmp_uri)',
        '            except OSError: pass',
        'PYEOF',
      ].join('\n');

      const { stdout } = await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/env',
          '-i',
          'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
          '/bin/bash',
          '-c',
          guestDropScript,
          '--',
          profile.id,
          netnsName,
          workspaceUser,
          String(rawDropX),
          String(rawDropY),
          String(fallbackScreenW),
          String(fallbackScreenH),
          vmStageDir,
          ...stagedNames,
        ],
        limaEnv,
        30_000,
      );

      const method: DropVncFilesResult['method'] = stdout.includes('CLAUDEDECK_DROP_METHOD=xdnd')
        ? 'xdnd'
        : stdout.includes('CLAUDEDECK_DROP_METHOD=clipboard')
          ? 'clipboard'
          : 'staged-only';

      return {
        ok: true,
        deliveredCount: guestPaths.length,
        guestPaths,
        method,
      };
    } finally {
      await fs.promises.rm(hostStageDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  public async pasteImageToGuestVnc(
    profile: Profile,
    input: { profileId?: string; pngBase64: string; width?: number; height?: number },
  ): Promise<PasteVncImageResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (input?.profileId !== undefined && input.profileId !== profile.id) {
      throw new Error('Profile ID mismatch in pasteImageToGuestVnc request.');
    }

    const { buffer: pngBuffer, width, height } = decodeAndValidatePngBase64(input);

    if (profile.runtimeMode === 'preview-sandbox') {
      return PasteVncImageResultSchema.parse({
        ok: true,
        method: 'xclip-image',
        width,
        height,
        detail: 'Preview sandbox clipboard PNG staged',
      });
    }

    if (!this.isLocalLimaRuntime(profile)) {
      throw new Error(
        `Fail-closed: VNC PNG clipboard paste requires a local VM profile (received runtimeMode "${profile.runtimeMode}").`,
      );
    }

    const active = this.runtimes.get(safeProfileId);
    if (!active || active.info.status !== 'running') {
      throw new Error(
        `Fail-closed: Cannot paste PNG into guest VNC clipboard because profile "${safeProfileId}" runtime is not running.`,
      );
    }

    const workspaceUser = profile.fingerprint.guestUsers.workspaceUser;
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(workspaceUser)) {
      throw new Error('Invalid guest workspaceUser identifier.');
    }

    const vmName = active.limaVmName;
    const limactlBin = this.resolveLimactlBinary();
    if (!vmName || !limactlBin) {
      throw new Error(
        `Fail-closed: Cannot paste PNG into guest VNC clipboard because no active Lima VM is attached to profile "${safeProfileId}".`,
      );
    }

    const { rootDir, limaHome } = this.limaCommandRunner
      ? this.peekLimaDirectories()
      : await this.resolveLimaDirectories();
    const limaEnv = this.buildCleanLimaEnv(
      rootDir,
      limaHome,
      profile.geo.resolvedTimezone ?? 'UTC',
      profile.geo.resolvedLocale,
    );

    const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
    const netnsName = `cd_prof_${shortId}`;
    const clipNonce = crypto.randomBytes(6).toString('hex');
    const tsSlug = new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);

    const guestPasteScript = [
      'set -euo pipefail',
      'PROFILE_ID="$1"; NETNS_NAME="$2"; WS_USER="$3"; CLIP_NONCE="$4"; TS_SLUG="$5"',
      'ROOT_STAGE_DIR="/run/claudedeck-staging"',
      'if [[ -L "${ROOT_STAGE_DIR}" ]]; then',
      '  echo "Error: refusing symlinked staging directory." >&2',
      '  exit 1',
      'fi',
      'install -d -m 0700 -o root -g root "${ROOT_STAGE_DIR}"',
      'ROOT_TMP_PNG="${ROOT_STAGE_DIR}/clip-${PROFILE_ID}-${CLIP_NONCE}-$$.png"',
      'cleanup() { rm -f -- "${ROOT_TMP_PNG}" 2>/dev/null || true; }',
      'trap cleanup EXIT',
      'if [[ -L "${ROOT_TMP_PNG}" || -e "${ROOT_TMP_PNG}" ]]; then',
      '  rm -f -- "${ROOT_TMP_PNG}"',
      'fi',
      '(umask 077; set -C; cat > "${ROOT_TMP_PNG}")',
      'if [[ ! -s "${ROOT_TMP_PNG}" ]]; then',
      '  echo "Error: empty PNG stdin payload." >&2',
      '  exit 1',
      'fi',
      'INNER_PID=""',
      'if [[ -f "/run/claudedeck/${PROFILE_ID}/ns-inner.pid" ]]; then',
      '  CAND_PID="$(cat "/run/claudedeck/${PROFILE_ID}/ns-inner.pid" 2>/dev/null || true)"',
      '  if [[ "${CAND_PID}" =~ ^[0-9]+$ && "${CAND_PID}" -gt 1 ]] && kill -0 "${CAND_PID}" 2>/dev/null; then',
      '    INNER_PID="${CAND_PID}"',
      '  fi',
      'fi',
      'if [[ -z "${INNER_PID}" && -f "/run/claudedeck/${PROFILE_ID}/namespace.pid" ]]; then',
      '  PARENT_NS_PID="$(cat "/run/claudedeck/${PROFILE_ID}/namespace.pid" 2>/dev/null || true)"',
      '  if [[ "${PARENT_NS_PID}" =~ ^[0-9]+$ ]]; then',
      '    CHILD_NS_PID="$(pgrep -P "${PARENT_NS_PID}" 2>/dev/null | head -n 1 || ps -o pid= --ppid "${PARENT_NS_PID}" 2>/dev/null | awk \'NR==1{print $1}\' || true)"',
      '    if [[ "${CHILD_NS_PID}" =~ ^[0-9]+$ && "${CHILD_NS_PID}" -gt 1 ]] && kill -0 "${CHILD_NS_PID}" 2>/dev/null; then',
      '      INNER_PID="${CHILD_NS_PID}"',
      '    fi',
      '  fi',
      'fi',
      'if [[ -z "${INNER_PID}" ]]; then',
      '  CAND_PID="$(cat "/var/lib/claudedeck/${PROFILE_ID}/ns-inner.pid" 2>/dev/null || ip netns pids "${NETNS_NAME}" 2>/dev/null | tail -n 1 || true)"',
      '  if [[ "${CAND_PID}" =~ ^[0-9]+$ && "${CAND_PID}" -gt 1 ]] && kill -0 "${CAND_PID}" 2>/dev/null; then',
      '    INNER_PID="${CAND_PID}"',
      '  fi',
      'fi',
      'if [[ -z "${INNER_PID}" ]]; then',
      '  echo "Error: active guest namespace not found for profile." >&2',
      '  exit 1',
      'fi',
      'WS_DISPLAY=":2"',
      'BOOT_ENV_FILE="/var/lib/claudedeck/${PROFILE_ID}/bootstrap.env"',
      'if [[ -f "${BOOT_ENV_FILE}" && ! -L "${BOOT_ENV_FILE}" ]]; then',
      '  while IFS=\'=\' read -r bk bv || [[ -n "${bk}" ]]; do',
      '    if [[ "${bk}" == "VNC_DISPLAY" && "${bv}" =~ ^:[0-9]{1,4}$ ]]; then WS_DISPLAY="${bv}"; fi',
      '  done < "${BOOT_ENV_FILE}"',
      'fi',
      'WS_HOME="/home/${WS_USER}"',
      'WS_XAUTH="/run/desktop-session/ws/Xauthority"',
      'INNER_PASTE_SCRIPT="$(cat <<\'INNER_PASTE_EOF\'',
      'set -euo pipefail',
      'umask 077',
      'CLIP_NONCE="$1"; TS_SLUG="$2"',
      'CACHE_DIR="${HOME}/.cache"',
      'if [[ -L "${CACHE_DIR}" ]]; then',
      '  echo "Error: refusing symlinked .cache directory." >&2',
      '  exit 1',
      'fi',
      'mkdir -p "${CACHE_DIR}"',
      'chmod 0700 "${CACHE_DIR}" 2>/dev/null || true',
      'INNER_TMP_PNG="${CACHE_DIR}/.claudedeck-clip-${CLIP_NONCE}.png"',
      'TMP_DST_PNG=""',
      'inner_cleanup() {',
      '  rm -f -- "${INNER_TMP_PNG}" 2>/dev/null || true',
      '  if [[ -n "${TMP_DST_PNG}" ]]; then',
      '    rm -f -- "${TMP_DST_PNG}" 2>/dev/null || true',
      '  fi',
      '}',
      'trap inner_cleanup EXIT',
      'if [[ -L "${INNER_TMP_PNG}" || -d "${INNER_TMP_PNG}" ]]; then',
      '  echo "Error: refusing symlinked or directory clipboard temp file." >&2',
      '  exit 1',
      'fi',
      'rm -f -- "${INNER_TMP_PNG}"',
      '(set -C; cat > "${INNER_TMP_PNG}")',
      'chmod 0600 "${INNER_TMP_PNG}"',
      'if [[ ! -s "${INNER_TMP_PNG}" ]]; then',
      '  echo "Error: empty PNG stdin payload." >&2',
      '  exit 1',
      'fi',
      'XCLIP_OK=0',
      'if command -v xclip >/dev/null 2>&1; then',
      '  pkill -u "${USER}" -f \'[x]clip -selection clipboard -t image/png\' >/dev/null 2>&1 || true',
      '  if xclip -selection clipboard -t image/png -i "${INNER_TMP_PNG}" </dev/null >/dev/null 2>&1; then',
      '    for _attempt in 1 2 3 4 5 6; do',
      '      TARGETS_OUT="$(timeout 2 xclip -o -selection clipboard -t TARGETS </dev/null 2>/dev/null || true)"',
      '      if printf \'%s\\n\' "${TARGETS_OUT}" | grep -Fxq \'image/png\'; then',
      '        XCLIP_OK=1',
      '        break',
      '      fi',
      '      if [[ "${_attempt}" -lt 6 ]]; then',
      '        sleep 0.05',
      '      fi',
      '    done',
      '  fi',
      'fi',
      'if [[ "${XCLIP_OK}" -eq 1 ]]; then',
      '  echo "CLAUDEDECK_CLIP_METHOD=xclip-image"',
      'else',
      '  DL_DIR="${HOME}/Downloads"',
      '  if [[ -L "${DL_DIR}" ]]; then',
      '    echo "Error: refusing symlinked Downloads directory." >&2',
      '    exit 1',
      '  fi',
      '  mkdir -p "${DL_DIR}"',
      '  DST_PNG="${DL_DIR}/clipboard-${TS_SLUG}.png"',
      '  if [[ -L "${DST_PNG}" || -d "${DST_PNG}" ]]; then',
      '    echo "Error: refusing symlinked or directory clipboard destination." >&2',
      '    exit 1',
      '  fi',
      '  TMP_DST_PNG="${DL_DIR}/.clipboard-${TS_SLUG}-${CLIP_NONCE}.part"',
      '  rm -f -- "${TMP_DST_PNG}"',
      '  (set -C; cat "${INNER_TMP_PNG}" > "${TMP_DST_PNG}")',
      '  chmod 0600 "${TMP_DST_PNG}"',
      '  mv -f -- "${TMP_DST_PNG}" "${DST_PNG}"',
      '  TMP_DST_PNG=""',
      '  echo "CLAUDEDECK_CLIP_METHOD=staged-fallback"',
      '  echo "CLAUDEDECK_CLIP_STAGED_PATH=${HOME}/Downloads/clipboard-${TS_SLUG}.png"',
      'fi',
      'INNER_PASTE_EOF',
      ')"',
      'nsenter -t "${INNER_PID}" --mount --uts --ipc --net --pid -- runuser -u "${WS_USER}" -- env -i HOME="${WS_HOME}" USER="${WS_USER}" LOGNAME="${WS_USER}" DISPLAY="${WS_DISPLAY}" XAUTHORITY="${WS_XAUTH}" PATH="/usr/bin:/bin" /bin/bash -c "${INNER_PASTE_SCRIPT}" -- "${CLIP_NONCE}" "${TS_SLUG}" < "${ROOT_TMP_PNG}"',
    ].join('\n');

    const { stdout } = await this.execLimaRaw(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        vmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/env',
        '-i',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        '/bin/bash',
        '-c',
        guestPasteScript,
        '--',
        safeProfileId,
        netnsName,
        workspaceUser,
        clipNonce,
        tsSlug,
      ],
      limaEnv,
      20_000,
      pngBuffer,
    );

    const method: PasteVncImageResult['method'] = stdout.includes(
      'CLAUDEDECK_CLIP_METHOD=xclip-image',
    )
      ? 'xclip-image'
      : 'staged-fallback';
    const detail =
      method === 'xclip-image'
        ? 'PNG placed into guest X11 clipboard'
        : 'Staged PNG into guest Downloads';

    return PasteVncImageResultSchema.parse({
      ok: true,
      method,
      width,
      height,
      detail,
    });
  }

  public inspectDiagnostics(
    profile: Profile,
    lastEgress?: EgressCheckResult | null,
  ): ProfileDiagnosticsReport {
    const effectiveEgress =
      lastEgress !== undefined
        ? lastEgress
        : (this.lastEgressByProfile.get(profile.id) ?? null);
    const managed = this.runtimes.get(profile.id);
    const runtimeInfo = managed ? this.snapshotRuntimeInfo(managed) : null;
    const isRuntimeRunning = runtimeInfo?.status === 'running';

    // Check 1: Fail-Closed Proxy Guard
    const hasProxyTarget = Boolean(profile.proxy.targetId && profile.proxy.targetId.trim());
    const egressVerified = Boolean(effectiveEgress?.ok && effectiveEgress.exitIp);
    const countryMatches =
      !profile.proxy.expectedCountryCode ||
      effectiveEgress?.countryCode?.toUpperCase() ===
        profile.proxy.expectedCountryCode.toUpperCase();
    const proxyPassed = hasProxyTarget && egressVerified && countryMatches;
    const proxyDetail = !hasProxyTarget
      ? 'No proxy node or chain assigned (launch blocked fail-closed).'
      : !egressVerified
        ? `Proxy target "${profile.proxy.targetId}" egress not yet verified or unreachable (${effectiveEgress?.error ?? 'pending verification'}).`
        : !countryMatches
          ? `Exit IP ${effectiveEgress?.exitIp} (${effectiveEgress?.countryCode ?? '??'}) mismatches expected country ${profile.proxy.expectedCountryCode}.`
          : `Verified exit IP ${effectiveEgress?.exitIp} (${effectiveEgress?.countryCode ?? 'US'}) via dedicated mixed port ${profile.proxy.dedicatedMixedPort}; MATCH,REJECT + nftables policy drop active.`;

    // Check 2: Proxy Exit TZ & Locale Alignment
    const resolvedTz =
      (isRuntimeRunning ? runtimeInfo.appliedEnv.TZ : undefined) ??
      effectiveEgress?.timezone ??
      profile.geo.resolvedTimezone ??
      '';
    const resolvedLocale =
      (isRuntimeRunning ? runtimeInfo.appliedEnv.LANG : undefined) ??
      effectiveEgress?.alignedLocale ??
      profile.geo.resolvedLocale;
    const tzValid = Boolean(resolvedTz && isValidIanaTimezone(resolvedTz));
    const localeValid = isAllowedPosixLocaleForMode(resolvedLocale, profile.geo.localeMode);
    const geoPassed = tzValid && localeValid;
    const geoDetail = geoPassed
      ? `Locked TZ=${resolvedTz} and LANG=LC_ALL=${resolvedLocale} (${profile.geo.resolvedBrowserLang}); host TZ/locale stripped.`
      : `Missing or unaligned IANA timezone ("${resolvedTz || 'none'}") or locale ("${resolvedLocale}").`;

    // Check 3: Project-Only Mount Whitelist
    let mountsPassed = true;
    let mountsDetail = 'Zero host folders mounted (complete host filesystem isolation).';
    if (profile.authorizedMounts.length > 0) {
      const validatedSoFar: AuthorizedMount[] = [];
      try {
        for (const m of profile.authorizedMounts) {
          const checked = validateAuthorizedMount(
            {
              hostPath: m.hostPath,
              guestAlias: m.guestAlias,
              readOnly: m.readOnly,
            },
            validatedSoFar,
            { id: m.id, homeDir: this.hostHomeDir },
          );
          validatedSoFar.push(checked);
        }
        const summary = validatedSoFar
          .map((m) => `/workspace/projects/${m.guestAlias}${m.readOnly ? ' (ro)' : ' (rw)'}`)
          .join(', ');
        mountsDetail = `${validatedSoFar.length} validated project mount(s): ${summary}. $HOME and dotfiles blocked.`;
      } catch (err) {
        mountsPassed = false;
        mountsDetail = err instanceof Error ? err.message : String(err);
      }
    }

    // Check 4: Zero Host Environment Inheritance
    let envPassed = true;
    let envDetail = 'Clean-room scratch environment policy enforced (process.env never inherited).';
    if (isRuntimeRunning && Object.keys(runtimeInfo.appliedEnv).length > 0) {
      try {
        assertZeroHostEnvLeak(runtimeInfo.appliedEnv, {
          hostHomeDir: this.hostHomeDir,
          hostUsername: this.hostUsername,
          localeMode: profile.geo.localeMode,
        });
        envDetail = `Verified ${Object.keys(runtimeInfo.appliedEnv).length} isolated guest env vars (HOME=${runtimeInfo.appliedEnv.HOME ?? ''}, USER=${runtimeInfo.appliedEnv.USER ?? ''}).`;
      } catch (err) {
        envPassed = false;
        envDetail = err instanceof Error ? err.message : String(err);
      }
    }

    // Check 5: Isolation Bundle & Hypervisor / Remote Tunnel Readiness
    const expectedBundleDir =
      runtimeInfo?.bundleDir ?? path.join(this.workRootDir, 'runtimes', profile.id);
    const hasNftables = fs.existsSync(path.join(expectedBundleDir, 'nftables.conf'));
    const hasLimaYaml = fs.existsSync(path.join(expectedBundleDir, 'lima-base.yaml'));
    const limactlBin = this.resolveLimactlBinary();

    let runtimeReadyPassed = true;
    let runtimeReadyDetail: string;
    if (profile.runtimeMode === 'remote-vps') {
      const tunnelMetrics =
        isRuntimeRunning && managed?.tunnelClient
          ? managed.tunnelClient.getConnectionMetrics()
          : null;
      const liveConnected = tunnelMetrics
        ? tunnelMetrics.connected
        : Boolean(runtimeInfo?.tunnelConnected);
      runtimeReadyPassed = Boolean(profile.remoteVps) && (isRuntimeRunning ? liveConnected : true);

      const metricParts: string[] = [];
      if (tunnelMetrics) {
        metricParts.push(
          tunnelMetrics.lastPingMs !== null
            ? `ping ${tunnelMetrics.lastPingMs}ms`
            : 'ping pending',
        );
        metricParts.push(`reconnects=${tunnelMetrics.reconnectCount}`);
        if (tunnelMetrics.reconnecting) {
          metricParts.push('reconnecting');
        }
      }
      const metricsSuffix = metricParts.length > 0 ? ` [${metricParts.join(', ')}]` : '';

      runtimeReadyDetail =
        isRuntimeRunning && liveConnected
          ? `Connected to remote VPS ${profile.remoteVps?.endpointUrl ?? ''} with SHA-256 certificate pin verified${metricsSuffix}.`
          : isRuntimeRunning
            ? `Remote VPS tunnel to ${profile.remoteVps?.endpointUrl ?? 'unknown'} disconnected (fail-closed)${metricsSuffix}.`
            : profile.remoteVps
              ? `Configured for remote VPS ${profile.remoteVps.endpointUrl} (tunnel currently stopped).`
              : 'Remote VPS mode selected without endpoint/pin configuration.';
    } else {
      const bundleSummary =
        hasNftables && hasLimaYaml
          ? `Isolation bundle materialized at ${expectedBundleDir}`
          : `Isolation bundle pending materialization (${expectedBundleDir})`;
      const hypervisorSummary = limactlBin
        ? `host limactl detected at ${limactlBin}`
        : 'host limactl not installed (local workspace bundle & jailed project bridge active)';
      runtimeReadyDetail = `${bundleSummary}; ${hypervisorSummary}.`;
    }

    return {
      profile,
      runtime: runtimeInfo,
      lastEgress: effectiveEgress,
      securityChecks: [
        {
          id: 'fail-closed-proxy',
          label: 'Fail-Closed Proxy & Egress Guard',
          passed: proxyPassed,
          detail: proxyDetail,
        },
        {
          id: 'geo-tz-locale',
          label:
            profile.geo.localeMode === 'zh_CN'
              ? 'Proxy Exit Timezone & Locale Lock (zh_CN.UTF-8 Opt-In)'
              : 'Proxy Exit Timezone & en_US.UTF-8 Lock',
          passed: geoPassed,
          detail: geoDetail,
        },
        {
          id: 'project-only-mounts',
          label: 'Strict Project-Only Mount Whitelist',
          passed: mountsPassed,
          detail: mountsDetail,
        },
        {
          id: 'zero-host-env',
          label: 'Zero Host Environment Inheritance',
          passed: envPassed,
          detail: envDetail,
        },
        {
          id: 'runtime-bundle-readiness',
          label: 'Isolation Bundle & Runtime Driver',
          passed: runtimeReadyPassed,
          detail: runtimeReadyDetail,
        },
      ],
    };
  }

  private async resolveRunningLimaExecutionContext(options?: {
    assumeRunningIfActive?: boolean;
  }): Promise<{
    limactlBin: string;
    limaEnv: Record<string, string>;
    rootDir: string;
    limaHome: string;
    vmName: string;
    vmStatus: BaseVmStatus;
  } | null> {
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin || (!this.autoExecLima && !this.limaCommandRunner)) {
      return null;
    }

    const { rootDir, limaHome } = this.peekLimaDirectories();
    if (!fs.existsSync(limaHome) && !this.limaCommandRunner) {
      return {
        limactlBin,
        limaEnv: {},
        rootDir,
        limaHome,
        vmName: this.limaVmName,
        vmStatus: 'not-created',
      };
    }

    if (!this.limaCommandRunner) {
      await this.resolveLimaDirectories();
    }
    const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
    if (options?.assumeRunningIfActive && !this.limaCommandRunner) {
      for (const rt of this.runtimes.values()) {
        if (rt.info.status === 'running' && rt.limaVmName === this.limaVmName) {
          return {
            limactlBin,
            limaEnv,
            rootDir,
            limaHome,
            vmName: this.limaVmName,
            vmStatus: 'running',
          };
        }
      }
    }
    const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
    const statuses = parseLimaListStatuses(String(listRes.stdout));
    const rawStatus = statuses.get(this.limaVmName);
    const vmStatus: BaseVmStatus = !rawStatus
      ? 'not-created'
      : rawStatus.trim().toLowerCase() === 'running'
        ? 'running'
        : 'stopped';
    return {
      limactlBin,
      limaEnv,
      rootDir,
      limaHome,
      vmName: this.limaVmName,
      vmStatus,
    };
  }

  private isForbiddenHostPath(realOrResolvedPath: string): boolean {
    const safeRealpath = (candidate: string): string | null => {
      try {
        return fs.realpathSync(candidate);
      } catch {
        return null;
      }
    };
    const homeBases = new Set<string>([path.resolve(this.hostHomeDir)]);
    const realHome = safeRealpath(this.hostHomeDir);
    if (realHome) homeBases.add(realHome);

    const workBases = new Set<string>([path.resolve(this.workRootDir)]);
    const realWork = safeRealpath(this.workRootDir);
    if (realWork) workBases.add(realWork);

    const forbiddenPrefixes: string[] = [...workBases];
    for (const hb of homeBases) {
      forbiddenPrefixes.push(
        path.join(hb, '.ssh'),
        path.join(hb, '.gnupg'),
        path.join(hb, '.aws'),
        path.join(hb, '.kube'),
        path.join(hb, '.claude'),
        path.join(hb, '.claude.json'),
        path.join(hb, '.config'),
        path.join(hb, '.netrc'),
        path.join(hb, '.git-credentials'),
        path.join(hb, '.npmrc'),
        path.join(hb, '.pypirc'),
        path.join(hb, 'Library', 'Keychains'),
        path.join(hb, 'Library', 'Application Support', 'Claude-VM'),
        path.join(hb, 'Library', 'Application Support', 'claudedeck-desktop'),
        path.join(hb, 'AppData', 'Roaming', 'Claude-VM'),
        path.join(hb, 'AppData', 'Local', 'Claude-VM'),
      );
    }

    const cmpTarget =
      process.platform === 'win32' ? realOrResolvedPath.toLowerCase() : realOrResolvedPath;
    for (const prefix of forbiddenPrefixes) {
      const cmpPrefix = process.platform === 'win32' ? prefix.toLowerCase() : prefix;
      if (cmpTarget === cmpPrefix || cmpTarget.startsWith(`${cmpPrefix}${path.sep}`)) {
        return true;
      }
    }
    return false;
  }

  public async pollGuestClaudeStreamEvents(
    profile: Profile,
    cursorByteOffset?: number,
  ): Promise<PollGuestClaudeStreamEventsResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    const safeOffset =
      typeof cursorByteOffset === 'number' &&
      Number.isFinite(cursorByteOffset) &&
      cursorByteOffset > 0
        ? Math.floor(cursorByteOffset)
        : 0;

    const parseJsonlSlice = (
      rawBuffer: Buffer,
      baseOffset: number,
    ): PollGuestClaudeStreamEventsResult => {
      const lastNewlineIdx = rawBuffer.lastIndexOf(0x0a);
      if (lastNewlineIdx < 0) {
        return { events: [], nextByteOffset: baseOffset };
      }
      const completeSlice = rawBuffer.subarray(0, lastNewlineIdx + 1);
      const nextByteOffset = baseOffset + completeSlice.byteLength;
      const events: GuestClaudeStreamEvent[] = [];
      for (const rawLine of completeSlice.toString('utf8').split('\n')) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as Record<string, unknown>;
          if (
            typeof parsed.turnId === 'string' &&
            parsed.turnId.length > 0 &&
            typeof parsed.text === 'string' &&
            typeof parsed.isFinal === 'boolean' &&
            typeof parsed.updatedAt === 'string'
          ) {
            events.push({
              turnId: parsed.turnId,
              text: parsed.text,
              isFinal: parsed.isFinal,
              updatedAt: parsed.updatedAt,
            });
          }
        } catch {
          // Ignore malformed JSONL lines
        }
      }
      return { events, nextByteOffset };
    };

    if (profile.runtimeMode === 'remote-vps') {
      return { events: [], nextByteOffset: safeOffset };
    }

    const limaCtx = this.isLocalLimaRuntime(profile)
      ? await this.resolveRunningLimaExecutionContext({ assumeRunningIfActive: true })
      : null;

    if (limaCtx && limaCtx.vmStatus === 'running') {
      const pyPollScript = [
        'import json, os, sys',
        'pid = sys.argv[1]',
        'req_off = int(sys.argv[2])',
        'candidates = [',
        '    f"/var/lib/claudedeck/{pid}/homes/ws/.cache/claudedeck-stream.jsonl",',
        '    f"/var/lib/claudedeck/profiles/{pid}/homes/ws/.cache/claudedeck-stream.jsonl",',
        ']',
        'stream_path = None',
        'for cand in candidates:',
        '    if os.path.exists(cand) and not os.path.islink(cand):',
        '        stream_path = cand',
        '        break',
        'if not stream_path:',
        '    print(json.dumps({"events": [], "nextByteOffset": 0}))',
        '    sys.exit(0)',
        'st = os.lstat(stream_path)',
        'if not os.path.isfile(stream_path) or os.path.islink(stream_path):',
        '    print(json.dumps({"events": [], "nextByteOffset": 0}))',
        '    sys.exit(0)',
        'start_off = 0 if st.st_size < req_off else req_off',
        'with open(stream_path, "rb") as fh:',
        '    fh.seek(start_off)',
        '    chunk = fh.read(524288)',
        'nl = chunk.rfind(b"\\n")',
        'if nl < 0:',
        '    print(json.dumps({"events": [], "nextByteOffset": start_off}))',
        '    sys.exit(0)',
        'valid_bytes = chunk[:nl + 1]',
        'next_off = start_off + len(valid_bytes)',
        'out_events = []',
        'for line in valid_bytes.decode("utf-8", errors="replace").split("\\n"):',
        '    s = line.strip()',
        '    if not s: continue',
        '    try:',
        '        obj = json.loads(s)',
        '        if isinstance(obj, dict) and isinstance(obj.get("turnId"), str) and isinstance(obj.get("text"), str) and isinstance(obj.get("isFinal"), bool) and isinstance(obj.get("updatedAt"), str):',
        '            out_events.append({"turnId": obj["turnId"], "text": obj["text"], "isFinal": obj["isFinal"], "updatedAt": obj["updatedAt"]})',
        '    except Exception:',
        '        pass',
        'print(json.dumps({"events": out_events, "nextByteOffset": next_off}))',
      ].join('\n');

      const { stdout } = await this.execLimaRaw(
        limaCtx.limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/python3',
          '-c',
          pyPollScript,
          safeProfileId,
          String(safeOffset),
        ],
        limaCtx.limaEnv,
        15_000,
      );
      const parsed = JSON.parse(stdout.trim() || '{"events":[],"nextByteOffset":0}') as {
        events?: GuestClaudeStreamEvent[];
        nextByteOffset?: number;
      };
      return {
        events: Array.isArray(parsed.events) ? parsed.events : [],
        nextByteOffset:
          typeof parsed.nextByteOffset === 'number' && Number.isFinite(parsed.nextByteOffset)
            ? Math.max(0, Math.floor(parsed.nextByteOffset))
            : 0,
      };
    }

    const localStreamPath = path.join(
      this.workRootDir,
      'runtimes',
      safeProfileId,
      'homes',
      'ws',
      '.cache',
      'claudedeck-stream.jsonl',
    );
    let st: fs.Stats;
    try {
      st = await fs.promises.lstat(localStreamPath);
    } catch {
      return { events: [], nextByteOffset: 0 };
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return { events: [], nextByteOffset: 0 };
    }
    const effectiveOffset = st.size < safeOffset ? 0 : safeOffset;
    const maxRead = Math.min(512 * 1024, Math.max(0, st.size - effectiveOffset));
    if (maxRead === 0) {
      return { events: [], nextByteOffset: effectiveOffset };
    }
    const fh = await fs.promises.open(localStreamPath, 'r');
    try {
      const buf = Buffer.alloc(maxRead);
      const { bytesRead } = await fh.read(buf, 0, maxRead, effectiveOffset);
      return parseJsonlSlice(buf.subarray(0, bytesRead), effectiveOffset);
    } finally {
      await fh.close();
    }
  }

  public async probeGuestClaudeAuthTelemetry(
    profile: Profile,
  ): Promise<GuestClaudeAuthTelemetry | null> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (profile.runtimeMode === 'remote-vps') {
      return null;
    }
    const limaCtx = this.isLocalLimaRuntime(profile)
      ? await this.resolveRunningLimaExecutionContext()
      : null;

    if (limaCtx && limaCtx.vmStatus === 'running') {
      const pyAuthProbe = [
        'import json, os, re, sqlite3, sys',
        'pid = sys.argv[1]',
        'candidates = [',
        '    f"/var/lib/claudedeck/{pid}/homes/ws",',
        '    f"/var/lib/claudedeck/profiles/{pid}/homes/ws",',
        ']',
        'ws_home = None',
        'for c in candidates:',
        '    if os.path.isdir(c) and not os.path.islink(c):',
        '        ws_home = c',
        '        break',
        'if not ws_home:',
        '    print("null")',
        '    sys.exit(0)',
        'email_re = re.compile(r"^[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,128}\\.[A-Za-z]{2,24}$")',
        'plan_re = re.compile(r"^[A-Za-z0-9 _+-]{1,32}$")',
        'desktop_ok = False',
        'code_ok = False',
        'email_val = None',
        'plan_val = None',
        'def pick_meta(obj):',
        '    global email_val, plan_val',
        '    if not isinstance(obj, dict): return',
        '    for k in ("emailAddress", "email"):',
        '        v = obj.get(k)',
        '        if not email_val and isinstance(v, str) and email_re.match(v.strip()):',
        '            email_val = v.strip()',
        '    for k in ("subscriptionType", "billingType", "planType", "plan"):',
        '        v = obj.get(k)',
        '        if not plan_val and isinstance(v, str) and plan_re.match(v.strip()) and not v.strip().startswith(("sk-", "eyJ", "Bearer")):',
        '            plan_val = v.strip()',
        'creds_file = os.path.join(ws_home, ".claude", ".credentials.json")',
        'if os.path.isfile(creds_file) and not os.path.islink(creds_file) and os.path.getsize(creds_file) > 2:',
        '    try:',
        '        cdata = json.load(open(creds_file, "r", encoding="utf-8"))',
        '        if isinstance(cdata, dict) and bool(cdata.get("claudeAiOauth") or cdata.get("accessToken") or cdata.get("authorized")):',
        '            code_ok = True',
        '    except Exception:',
        '        code_ok = True',
        'for meta_rel in (".claude.json", os.path.join(".claude", "config.json")):',
        '    mp = os.path.join(ws_home, meta_rel)',
        '    if os.path.isfile(mp) and not os.path.islink(mp) and os.path.getsize(mp) <= 2097152:',
        '        try:',
        '            mdata = json.load(open(mp, "r", encoding="utf-8"))',
        '            if isinstance(mdata, dict):',
        '                oa = mdata.get("oauthAccount")',
        '                if isinstance(oa, dict):',
        '                    pick_meta(oa)',
        '                    if oa.get("emailAddress") or oa.get("accountUuid"):',
        '                        code_ok = True',
        '                pick_meta(mdata)',
        '        except Exception:',
        '            pass',
        'claude_cfg_dir = os.path.join(ws_home, ".config", "Claude")',
        'if os.path.isdir(claude_cfg_dir) and not os.path.islink(claude_cfg_dir):',
        '    desk_cfg = os.path.join(claude_cfg_dir, "config.json")',
        '    if os.path.isfile(desk_cfg) and not os.path.islink(desk_cfg) and os.path.getsize(desk_cfg) <= 2097152:',
        '        try:',
        '            ddata = json.load(open(desk_cfg, "r", encoding="utf-8"))',
        '            if isinstance(ddata, dict):',
        '                pick_meta(ddata)',
        '                if isinstance(ddata.get("account"), dict): pick_meta(ddata["account"])',
        '                if any(k.startswith("oauth") or k in ("sessionAuthenticated", "userId", "accountUuid") for k in ddata.keys()):',
        '                    desktop_ok = True',
        '        except Exception:',
        '            pass',
        '    cookies_db = os.path.join(claude_cfg_dir, "Cookies")',
        '    if not desktop_ok and os.path.isfile(cookies_db) and not os.path.islink(cookies_db) and os.path.getsize(cookies_db) > 0:',
        '        try:',
        '            conn = sqlite3.connect(f"file:{cookies_db}?mode=ro&immutable=1", uri=True, timeout=1.0)',
        '            cur = conn.execute("SELECT 1 FROM cookies WHERE host_key LIKE \'%claude.ai\' AND name IN (\'sessionKey\', \'lastActiveOrg\') LIMIT 1")',
        '            if cur.fetchone() is not None:',
        '                desktop_ok = True',
        '            conn.close()',
        '        except Exception:',
        '            pass',
        'print(json.dumps({"desktopAuthorized": desktop_ok, "codeAuthorized": code_ok, "email": email_val, "plan": plan_val}))',
      ].join('\n');

      const { stdout } = await this.execLimaRaw(
        limaCtx.limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/python3',
          '-c',
          pyAuthProbe,
          safeProfileId,
        ],
        limaCtx.limaEnv,
        15_000,
      );
      const trimmed = stdout.trim();
      if (!trimmed || trimmed === 'null') {
        return null;
      }
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      return {
        desktopAuthorized: Boolean(parsed.desktopAuthorized),
        codeAuthorized: Boolean(parsed.codeAuthorized),
        email: sanitizeTelemetryEmail(parsed.email),
        plan: sanitizeTelemetryPlan(parsed.plan),
      };
    }

    const localWsHome = path.join(this.workRootDir, 'runtimes', safeProfileId, 'homes', 'ws');
    let wsStat: fs.Stats;
    try {
      wsStat = await fs.promises.lstat(localWsHome);
    } catch {
      return null;
    }
    if (wsStat.isSymbolicLink() || !wsStat.isDirectory()) {
      return null;
    }

    let desktopAuthorized = false;
    let codeAuthorized = false;
    let email: string | null = null;
    let plan: string | null = null;

    const inspectJsonMeta = async (filePath: string): Promise<Record<string, unknown> | null> => {
      try {
        const st = await fs.promises.lstat(filePath);
        if (st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > 2 * 1024 * 1024) {
          return null;
        }
        const parsed = JSON.parse(await fs.promises.readFile(filePath, 'utf8')) as unknown;
        return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : null;
      } catch {
        return null;
      }
    };

    const pickMeta = (obj: Record<string, unknown>): void => {
      email ??= sanitizeTelemetryEmail(obj.emailAddress ?? obj.email);
      plan ??= sanitizeTelemetryPlan(
        obj.subscriptionType ?? obj.billingType ?? obj.planType ?? obj.plan,
      );
    };

    const credsObj = await inspectJsonMeta(path.join(localWsHome, '.claude', '.credentials.json'));
    if (credsObj && Boolean(credsObj.claudeAiOauth || credsObj.accessToken || credsObj.authorized)) {
      codeAuthorized = true;
    }

    for (const rel of ['.claude.json', path.join('.claude', 'config.json')]) {
      const metaObj = await inspectJsonMeta(path.join(localWsHome, rel));
      if (metaObj) {
        const oauthAcc = metaObj.oauthAccount;
        if (typeof oauthAcc === 'object' && oauthAcc !== null && !Array.isArray(oauthAcc)) {
          const accRec = oauthAcc as Record<string, unknown>;
          pickMeta(accRec);
          if (accRec.emailAddress || accRec.accountUuid) {
            codeAuthorized = true;
          }
        }
        pickMeta(metaObj);
      }
    }

    const desktopCfg = await inspectJsonMeta(
      path.join(localWsHome, '.config', 'Claude', 'config.json'),
    );
    if (desktopCfg) {
      pickMeta(desktopCfg);
      if (typeof desktopCfg.account === 'object' && desktopCfg.account !== null) {
        pickMeta(desktopCfg.account as Record<string, unknown>);
      }
      if (
        Object.keys(desktopCfg).some(
          (k) =>
            k.startsWith('oauth') ||
            k === 'sessionAuthenticated' ||
            k === 'userId' ||
            k === 'accountUuid',
        )
      ) {
        desktopAuthorized = true;
      }
    }

    return {
      desktopAuthorized,
      codeAuthorized,
      email,
      plan,
    };
  }

  private resolveLocalFallbackWsHome(profileId: string): string {
    return path.join(this.workRootDir, 'runtimes', profileId, 'homes', 'ws');
  }

  private async inspectLocalFallbackWsAncestors(
    safeProfileId: string,
  ): Promise<{ wsBase: string; wsExists: boolean }> {
    const resolvedWorkRoot = path.resolve(this.workRootDir);
    try {
      const rootSt = await fs.promises.lstat(resolvedWorkRoot);
      if (rootSt.isSymbolicLink() || !rootSt.isDirectory()) {
        throw new Error('Security violation: symlinked or invalid workRootDir.');
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        return {
          wsBase: path.join(resolvedWorkRoot, 'runtimes', safeProfileId, 'homes', 'ws'),
          wsExists: false,
        };
      }
      throw err;
    }

    let cur = resolvedWorkRoot;
    for (const seg of ['runtimes', safeProfileId, 'homes', 'ws']) {
      cur = path.join(cur, seg);
      try {
        const st = await fs.promises.lstat(cur);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error('Security violation: symlinked guest ws home.');
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
          return {
            wsBase: path.join(resolvedWorkRoot, 'runtimes', safeProfileId, 'homes', 'ws'),
            wsExists: false,
          };
        }
        throw err;
      }
    }
    return { wsBase: cur, wsExists: true };
  }

  private async ensureLocalFallbackJailRoot(
    safeProfileId: string,
    leafDirName: string,
  ): Promise<string> {
    const resolvedWorkRoot = path.resolve(this.workRootDir);
    await fs.promises.mkdir(resolvedWorkRoot, { recursive: true, mode: 0o700 });
    const rootSt = await fs.promises.lstat(resolvedWorkRoot);
    if (rootSt.isSymbolicLink() || !rootSt.isDirectory()) {
      throw new Error('Security violation: symlinked or invalid workRootDir.');
    }

    let cur = resolvedWorkRoot;
    for (const seg of ['runtimes', safeProfileId, 'homes', 'ws']) {
      cur = path.join(cur, seg);
      try {
        const preSt = await fs.promises.lstat(cur);
        if (preSt.isSymbolicLink() || !preSt.isDirectory()) {
          throw new Error('Security violation: symlinked guest workspace home.');
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          throw err;
        }
        await fs.promises.mkdir(cur, { recursive: true, mode: 0o700 });
        const postSt = await fs.promises.lstat(cur);
        if (postSt.isSymbolicLink() || !postSt.isDirectory()) {
          throw new Error('Security violation: symlinked guest workspace home.');
        }
      }
    }

    const jailRoot = path.join(cur, leafDirName);
    try {
      const preJail = await fs.promises.lstat(jailRoot);
      if (preJail.isSymbolicLink() || !preJail.isDirectory()) {
        throw new Error('Security violation: symlinked guest jail root.');
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        throw err;
      }
      await fs.promises.mkdir(jailRoot, { recursive: true, mode: 0o755 });
      const postJail = await fs.promises.lstat(jailRoot);
      if (postJail.isSymbolicLink() || !postJail.isDirectory()) {
        throw new Error('Security violation: symlinked guest jail root.');
      }
    }
    return jailRoot;
  }

  private async assertLocalNoSymlinkChain(
    jailRoot: string,
    relSegments: readonly string[],
  ): Promise<string> {
    const jailSt = await fs.promises.lstat(jailRoot);
    if (jailSt.isSymbolicLink() || !jailSt.isDirectory()) {
      throw new Error('Security violation: symlinked guest jail root.');
    }
    let cur = jailRoot;
    for (const seg of relSegments) {
      cur = path.join(cur, seg);
      let segSt: fs.Stats;
      try {
        segSt = await fs.promises.lstat(cur);
      } catch (err) {
        if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
          throw new Error('Requested guest path does not exist.');
        }
        throw err;
      }
      if (segSt.isSymbolicLink()) {
        throw new Error('Security violation: symlink encountered in relativePath.');
      }
    }
    return cur;
  }

  private async assertLocalRealpathContained(
    jailRoot: string,
    targetPath: string,
    allowEqual: boolean,
  ): Promise<void> {
    const realJail = await fs.promises.realpath(jailRoot);
    const realTarget = await fs.promises.realpath(targetPath);
    const rel = path.relative(realJail, realTarget);
    if (allowEqual) {
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        throw new Error('Security violation: target resolves outside jailRoot.');
      }
      return;
    }
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new Error('Security violation: target resolves outside jailRoot.');
    }
  }

  private async openRegularFileReadNoFollow(filePath: string): Promise<fs.promises.FileHandle> {
    const preSt = await fs.promises.lstat(filePath);
    if (preSt.isSymbolicLink() || !preSt.isFile()) {
      throw new Error('Security violation: target is not a regular file.');
    }
    if (preSt.size > MAX_GUEST_FILE_EXCHANGE_BYTES) {
      throw new Error('File exceeds 256 MiB maximum size limit.');
    }
    const openFlags =
      process.platform === 'win32'
        ? 'r'
        : fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    const fh = await fs.promises.open(filePath, openFlags);
    try {
      const fst = await fh.stat();
      if (!fst.isFile() || fst.size > MAX_GUEST_FILE_EXCHANGE_BYTES) {
        throw new Error('Security violation: file exceeds 256 MiB limit or is non-regular.');
      }
      return fh;
    } catch (err) {
      await fh.close().catch(() => undefined);
      throw err;
    }
  }

  private async streamFileHandleToPartFile(
    srcFh: fs.promises.FileHandle,
    partPath: string,
    sizeLimitMessage: string,
  ): Promise<{ bytesWritten: number; sha256: string }> {
    const hash = crypto.createHash('sha256');
    let bytesWritten = 0;
    const chunkBuf = Buffer.allocUnsafe(64 * 1024);
    const partFh = await fs.promises.open(partPath, 'wx', 0o600);
    try {
      while (true) {
        const { bytesRead } = await srcFh.read(chunkBuf, 0, chunkBuf.byteLength, null);
        if (bytesRead === 0) {
          break;
        }
        bytesWritten += bytesRead;
        if (bytesWritten > MAX_GUEST_FILE_EXCHANGE_BYTES) {
          throw new Error(sizeLimitMessage);
        }
        const slice = chunkBuf.subarray(0, bytesRead);
        hash.update(slice);
        let offset = 0;
        while (offset < bytesRead) {
          const { bytesWritten: chunkOut } = await partFh.write(slice, offset, bytesRead - offset);
          if (chunkOut <= 0) {
            throw new Error('Short write while streaming guest file exchange payload.');
          }
          offset += chunkOut;
        }
      }
    } finally {
      await partFh.close().catch(() => undefined);
    }
    await fs.promises.chmod(partPath, 0o600);
    return {
      bytesWritten,
      sha256: hash.digest('hex'),
    };
  }

  private async listLocalFallbackGuestFiles(
    safeProfileId: string,
    root: GuestFileExchangeRoot,
    leafDirName: string,
    subpath: string,
  ): Promise<ListGuestFilesResult> {
    const { wsBase, wsExists } = await this.inspectLocalFallbackWsAncestors(safeProfileId);
    const jailRoot = path.join(wsBase, leafDirName);
    if (!wsExists) {
      if (subpath) {
        throw new Error('Requested guest directory does not exist.');
      }
      return { root, subpath, jailRoot, entries: [] };
    }

    let jailSt: fs.Stats;
    try {
      jailSt = await fs.promises.lstat(jailRoot);
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        if (subpath) {
          throw new Error('Requested guest directory does not exist.');
        }
        return { root, subpath, jailRoot, entries: [] };
      }
      throw err;
    }
    if (jailSt.isSymbolicLink()) {
      throw new Error('Security violation: symlinked guest jail root.');
    }
    if (!jailSt.isDirectory()) {
      throw new Error('Requested guest path is not a regular directory.');
    }

    const relSegments = subpath ? subpath.split('/') : [];
    const targetDir = await this.assertLocalNoSymlinkChain(jailRoot, relSegments);
    const targetSt = await fs.promises.lstat(targetDir);
    if (targetSt.isSymbolicLink() || !targetSt.isDirectory()) {
      throw new Error('Requested guest path is not a regular directory.');
    }
    await this.assertLocalRealpathContained(jailRoot, targetDir, true);

    const names = await fs.promises.readdir(targetDir);
    const entries: GuestFileEntry[] = [];
    for (const name of names) {
      const entryPath = path.join(targetDir, name);
      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(entryPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
          continue;
        }
        throw err;
      }
      if (st.isSymbolicLink()) {
        continue;
      }
      let kind: 'file' | 'directory';
      if (st.isDirectory()) {
        kind = 'directory';
      } else if (st.isFile()) {
        kind = 'file';
      } else {
        continue;
      }
      entries.push({
        name,
        relativePath: subpath ? `${subpath}/${name}` : name,
        kind,
        sizeBytes: st.size,
        modifiedAt: st.mtime.toISOString(),
      });
    }

    entries.sort((a, b) => {
      const kindDiff = (a.kind === 'directory' ? 0 : 1) - (b.kind === 'directory' ? 0 : 1);
      if (kindDiff !== 0) return kindDiff;
      const aLower = a.name.toLowerCase();
      const bLower = b.name.toLowerCase();
      return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
    });

    return {
      root,
      subpath,
      jailRoot,
      entries,
    };
  }

  private async pullLocalFallbackGuestFileToHost(
    safeProfileId: string,
    leafDirName: string,
    relativePath: string,
    partPath: string,
    resolvedDest: string,
  ): Promise<PullGuestFileToHostResult> {
    const { wsBase, wsExists } = await this.inspectLocalFallbackWsAncestors(safeProfileId);
    if (!wsExists) {
      throw new Error('Security violation: guest workspace home missing or symlinked.');
    }
    const jailRoot = path.join(wsBase, leafDirName);
    let jailSt: fs.Stats;
    try {
      jailSt = await fs.promises.lstat(jailRoot);
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        throw new Error('Security violation: guest jail root missing or symlinked.');
      }
      throw err;
    }
    if (jailSt.isSymbolicLink() || !jailSt.isDirectory()) {
      throw new Error('Security violation: guest jail root missing or symlinked.');
    }

    const targetPath = await this.assertLocalNoSymlinkChain(jailRoot, relativePath.split('/'));
    await this.assertLocalRealpathContained(jailRoot, targetPath, false);

    const srcFh = await this.openRegularFileReadNoFollow(targetPath);
    try {
      const streamed = await this.streamFileHandleToPartFile(
        srcFh,
        partPath,
        'Guest file exceeds 256 MiB maximum pull size limit.',
      );
      await fs.promises.rename(partPath, resolvedDest);
      return streamed;
    } finally {
      await srcFh.close().catch(() => undefined);
    }
  }

  private async pushHostFileToLocalFallbackGuest(
    safeProfileId: string,
    leafDirName: string,
    candidateGuestName: string,
    realHost: string,
    guestPath: string,
  ): Promise<PushHostFileToGuestResult> {
    const jailRoot = await this.ensureLocalFallbackJailRoot(safeProfileId, leafDirName);
    const realJail = await fs.promises.realpath(jailRoot);
    const destTarget = path.join(jailRoot, candidateGuestName);

    const assertDestTargetNotSymlinkOrDir = async (): Promise<void> => {
      try {
        const destSt = await fs.promises.lstat(destTarget);
        if (destSt.isSymbolicLink() || destSt.isDirectory()) {
          throw new Error(
            'Security violation: refusing to overwrite symlink or directory in guest.',
          );
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          throw err;
        }
      }
    };

    await assertDestTargetNotSymlinkOrDir();
    const realParent = await fs.promises.realpath(path.dirname(destTarget));
    if (realParent !== realJail) {
      throw new Error('Security violation: destination parent escapes jailRoot.');
    }

    const partTarget = path.join(
      jailRoot,
      `.${candidateGuestName}.${process.pid}-${crypto.randomBytes(6).toString('hex')}.part`,
    );
    const srcFh = await this.openRegularFileReadNoFollow(realHost);
    try {
      const streamed = await this.streamFileHandleToPartFile(
        srcFh,
        partTarget,
        'Host file exceeds 256 MiB maximum push size limit.',
      );
      await assertDestTargetNotSymlinkOrDir();
      await fs.promises.rename(partTarget, destTarget);
      return {
        guestPath,
        bytesWritten: streamed.bytesWritten,
      };
    } catch (err) {
      await fs.promises.rm(partTarget, { force: true }).catch(() => undefined);
      throw err;
    } finally {
      await srcFh.close().catch(() => undefined);
    }
  }

  public async listGuestFiles(
    profile: Profile,
    input?: ListGuestFilesInput,
  ): Promise<ListGuestFilesResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (profile.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: listGuestFiles requires a local VM or preview-sandbox profile and is not supported for remote-vps profiles.',
      );
    }
    const root: GuestFileExchangeRoot = input?.root === 'workspace' ? 'workspace' : 'downloads';
    if (input?.root !== undefined && input.root !== 'downloads' && input.root !== 'workspace') {
      throw new Error(`Invalid guest file root "${String(input.root)}".`);
    }
    const subpath = validateGuestRelativePath(input?.subpath, {
      allowEmpty: true,
      label: 'subpath',
    });
    const leafDirName = root === 'downloads' ? 'Downloads' : 'workspace';

    const pyListScript = [
      'import datetime, json, os, sys',
      'mode, pid, leaf_name, rel_sub, local_ws = sys.argv[1:6]',
      'if mode == "vm":',
      '    prof_jail_ws = f"/var/lib/claudedeck/profiles/{pid}/homes/ws"',
      '    legacy_ws = f"/var/lib/claudedeck/{pid}/homes/ws"',
      '    ws_base = prof_jail_ws if (os.path.exists(prof_jail_ws) or not os.path.exists(legacy_ws)) else legacy_ws',
      'else:',
      '    ws_base = local_ws',
      'def assert_no_symlink_chain(start_root, target_path):',
      '    cur = os.path.abspath(start_root)',
      '    rel = os.path.relpath(os.path.abspath(target_path), cur)',
      '    if rel.startswith("..") or os.path.isabs(rel):',
      '        raise RuntimeError("Security violation: path escapes jail root")',
      '    if os.path.islink(cur):',
      '        raise RuntimeError("Security violation: symlinked workspace root")',
      '    if rel == ".": return',
      '    for seg in rel.split(os.sep):',
      '        cur = os.path.join(cur, seg)',
      '        if os.path.islink(cur):',
      '            raise RuntimeError("Security violation: symlink encountered in jailed path")',
      'if os.path.islink(ws_base):',
      '    raise RuntimeError("Security violation: symlinked guest ws home")',
      'jail_root = os.path.join(ws_base, leaf_name)',
      'if os.path.islink(jail_root):',
      '    raise RuntimeError("Security violation: symlinked guest jail root")',
      'if not os.path.exists(jail_root):',
      '    if rel_sub:',
      '        raise RuntimeError("Requested guest directory does not exist")',
      '    print(json.dumps({"jailRoot": jail_root, "entries": []}))',
      '    sys.exit(0)',
      'real_jail = os.path.realpath(jail_root)',
      'target_dir = os.path.join(jail_root, *rel_sub.split("/")) if rel_sub else jail_root',
      'assert_no_symlink_chain(jail_root, target_dir)',
      'if os.path.islink(target_dir) or not os.path.isdir(target_dir):',
      '    raise RuntimeError("Requested guest path is not a regular directory")',
      'real_target = os.path.realpath(target_dir)',
      'if real_target != real_jail and not real_target.startswith(real_jail + os.sep):',
      '    raise RuntimeError("Security violation: target resolves outside jail root")',
      'items = []',
      'with os.scandir(target_dir) as it:',
      '    for entry in it:',
      '        if entry.is_symlink():',
      '            continue',
      '        st = entry.stat(follow_symlinks=False)',
      '        if entry.is_dir(follow_symlinks=False):',
      '            kind = "directory"',
      '        elif entry.is_file(follow_symlinks=False):',
      '            kind = "file"',
      '        else:',
      '            continue',
      '        entry_rel = f"{rel_sub}/{entry.name}" if rel_sub else entry.name',
      '        mtime = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat().replace("+00:00", "Z")',
      '        items.append({"name": entry.name, "relativePath": entry_rel, "kind": kind, "sizeBytes": int(st.st_size), "modifiedAt": mtime})',
      'items.sort(key=lambda x: (0 if x["kind"] == "directory" else 1, x["name"].lower()))',
      'print(json.dumps({"jailRoot": jail_root, "entries": items}))',
    ].join('\n');

    const limaCtx = this.isLocalLimaRuntime(profile)
      ? await this.resolveRunningLimaExecutionContext()
      : null;

    if (!limaCtx) {
      return await this.listLocalFallbackGuestFiles(safeProfileId, root, leafDirName, subpath);
    }
    if (limaCtx.vmStatus !== 'running') {
      throw new Error(
        `Cannot list guest files because Lima VM "${limaCtx.vmName}" is ${limaCtx.vmStatus}.`,
      );
    }
    const { stdout } = await this.execLimaRaw(
      limaCtx.limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        limaCtx.vmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/python3',
        '-c',
        pyListScript,
        'vm',
        safeProfileId,
        leafDirName,
        subpath,
        '',
      ],
      limaCtx.limaEnv,
      20_000,
    );

    const parsed = JSON.parse(stdout.trim()) as {
      jailRoot: string;
      entries: GuestFileEntry[];
    };
    return {
      root,
      subpath,
      jailRoot: parsed.jailRoot,
      entries: parsed.entries,
    };
  }

  public async pullGuestFileToHost(
    profile: Profile,
    input: PullGuestFileToHostInput,
  ): Promise<PullGuestFileToHostResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (profile.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: pullGuestFileToHost requires a local VM or preview-sandbox profile and is not supported for remote-vps profiles.',
      );
    }
    const root: GuestFileExchangeRoot = input.root === 'workspace' ? 'workspace' : 'downloads';
    if (input.root !== undefined && input.root !== 'downloads' && input.root !== 'workspace') {
      throw new Error(`Invalid guest file root "${String(input.root)}".`);
    }
    const relativePath = validateGuestRelativePath(input.relativePath, {
      allowEmpty: false,
      label: 'relativePath',
    });

    const rawDest = typeof input.destHostFilePath === 'string' ? input.destHostFilePath.trim() : '';
    if (!rawDest || rawDest.includes('\0')) {
      throw new Error('destHostFilePath must be a valid non-empty host file path.');
    }
    const resolvedDest = path.resolve(rawDest);
    if (this.isForbiddenHostPath(resolvedDest)) {
      throw new Error(
        `Security violation: refusing to write pulled guest file into protected host path "${resolvedDest}".`,
      );
    }

    const destParent = path.dirname(resolvedDest);
    await fs.promises.mkdir(destParent, { recursive: true });
    const realDestParent = await fs.promises.realpath(destParent);
    if (this.isForbiddenHostPath(realDestParent)) {
      throw new Error(
        `Security violation: destination parent resolves inside a protected host directory.`,
      );
    }

    try {
      const existingStat = await fs.promises.lstat(resolvedDest);
      if (existingStat.isSymbolicLink() || existingStat.isDirectory()) {
        throw new Error(
          `Security violation: refusing to overwrite symlink or directory at "${resolvedDest}".`,
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        throw err;
      }
    }

    const leafDirName = root === 'downloads' ? 'Downloads' : 'workspace';
    const pyPullScript = [
      'import os, stat, sys',
      `MAX_BYTES = ${MAX_GUEST_FILE_EXCHANGE_BYTES}`,
      'mode, pid, leaf_name, rel_path, local_ws = sys.argv[1:6]',
      'if mode == "vm":',
      '    prof_jail_ws = f"/var/lib/claudedeck/profiles/{pid}/homes/ws"',
      '    legacy_ws = f"/var/lib/claudedeck/{pid}/homes/ws"',
      '    ws_base = prof_jail_ws if (os.path.exists(prof_jail_ws) or not os.path.exists(legacy_ws)) else legacy_ws',
      'else:',
      '    ws_base = local_ws',
      'if os.path.islink(ws_base) or not os.path.isdir(ws_base):',
      '    sys.stderr.write("Security violation: guest workspace home missing or symlinked\\n")',
      '    sys.exit(2)',
      'jail_root = os.path.join(ws_base, leaf_name)',
      'if os.path.islink(jail_root) or not os.path.isdir(jail_root):',
      '    sys.stderr.write("Security violation: guest jail root missing or symlinked\\n")',
      '    sys.exit(2)',
      'cur = jail_root',
      'for seg in rel_path.split("/"):',
      '    cur = os.path.join(cur, seg)',
      '    if os.path.islink(cur):',
      '        sys.stderr.write("Security violation: symlink encountered in relativePath\\n")',
      '        sys.exit(2)',
      'target = cur',
      'real_jail = os.path.realpath(jail_root)',
      'real_target = os.path.realpath(target)',
      'if not real_target.startswith(real_jail + os.sep):',
      '    sys.stderr.write("Security violation: target resolves outside jailRoot\\n")',
      '    sys.exit(2)',
      'if os.path.islink(target) or not os.path.isfile(target):',
      '    sys.stderr.write("Security violation: target is not a regular file\\n")',
      '    sys.exit(2)',
      'st = os.lstat(target)',
      'if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:',
      '    sys.stderr.write("Security violation: file exceeds 256 MiB limit or is non-regular\\n")',
      '    sys.exit(2)',
      'open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)',
      'fd = os.open(target, open_flags)',
      'try:',
      '    fst = os.fstat(fd)',
      '    if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_BYTES:',
      '        sys.stderr.write("Security violation: fstat verification failed\\n")',
      '        sys.exit(2)',
      '    sent = 0',
      '    while True:',
      '        buf = os.read(fd, 65536)',
      '        if not buf:',
      '            break',
      '        sent += len(buf)',
      '        if sent > MAX_BYTES:',
      '            sys.stderr.write("Security violation: file grew beyond 256 MiB during read\\n")',
      '            sys.exit(2)',
      '        sys.stdout.buffer.write(buf)',
      '    sys.stdout.buffer.flush()',
      'finally:',
      '    os.close(fd)',
    ].join('\n');

    const partPath = path.join(
      realDestParent,
      `.${path.basename(resolvedDest)}.${process.pid}-${crypto.randomBytes(6).toString('hex')}.part`,
    );

    const streamProcessStdoutToPart = async (
      binary: string,
      args: readonly string[],
      env: Record<string, string>,
    ): Promise<PullGuestFileToHostResult> => {
      const hash = crypto.createHash('sha256');
      let bytesWritten = 0;
      const outStream = fs.createWriteStream(partPath, { mode: 0o600, flags: 'wx' });

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const stderrChunks: Buffer[] = [];
        const child = spawn(binary, [...args], {
          env,
          shell: false,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });

        const timer = setTimeout(() => {
          child.kill('SIGKILL');
          finishErr(new Error('Timed out streaming guest file to host.'));
        }, 120_000);

        const finishErr = (err: Error): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          outStream.destroy();
          reject(err);
        };

        outStream.once('error', (err) => {
          child.kill('SIGKILL');
          finishErr(err);
        });

        child.stderr.on('data', (chunk: Buffer) => {
          if (stderrChunks.length < 32) {
            stderrChunks.push(chunk);
          }
        });

        child.stdout.on('data', (chunk: Buffer) => {
          bytesWritten += chunk.byteLength;
          if (bytesWritten > MAX_GUEST_FILE_EXCHANGE_BYTES) {
            child.kill('SIGKILL');
            finishErr(new Error('Guest file exceeds 256 MiB maximum pull size limit.'));
            return;
          }
          hash.update(chunk);
          if (!outStream.write(chunk)) {
            child.stdout.pause();
            outStream.once('drain', () => child.stdout.resume());
          }
        });

        child.once('error', (err) => finishErr(err));
        child.once('close', (code) => {
          if (settled) return;
          clearTimeout(timer);
          if (code !== 0) {
            settled = true;
            outStream.destroy();
            const stderrMsg = Buffer.concat(stderrChunks).toString('utf8').trim();
            reject(
              new Error(
                stderrMsg || `Guest file pull failed with exit code ${String(code)}.`,
              ),
            );
            return;
          }
          outStream.end(() => {
            if (settled) return;
            settled = true;
            resolve();
          });
        });
      });

      await fs.promises.chmod(partPath, 0o600);
      await fs.promises.rename(partPath, resolvedDest);
      return {
        bytesWritten,
        sha256: hash.digest('hex'),
      };
    };

    const limaCtx = this.isLocalLimaRuntime(profile)
      ? await this.resolveRunningLimaExecutionContext()
      : null;

    try {
      if (limaCtx) {
        if (limaCtx.vmStatus !== 'running') {
          throw new Error(
            `Cannot pull guest file because Lima VM "${limaCtx.vmName}" is ${limaCtx.vmStatus}.`,
          );
        }
        const vmArgs = [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/python3',
          '-c',
          pyPullScript,
          'vm',
          safeProfileId,
          leafDirName,
          relativePath,
          '',
        ];
        if (this.limaCommandRunner) {
          const { stdout } = await this.execLimaRaw(
            limaCtx.limactlBin,
            vmArgs,
            limaCtx.limaEnv,
            60_000,
          );
          const payload = Buffer.from(stdout, 'utf8');
          if (payload.byteLength > MAX_GUEST_FILE_EXCHANGE_BYTES) {
            throw new Error('Guest file exceeds 256 MiB maximum pull size limit.');
          }
          const sha256 = crypto.createHash('sha256').update(payload).digest('hex');
          await fs.promises.writeFile(partPath, payload, { mode: 0o600, flag: 'wx' });
          await fs.promises.chmod(partPath, 0o600);
          await fs.promises.rename(partPath, resolvedDest);
          return {
            bytesWritten: payload.byteLength,
            sha256,
          };
        }
        return await streamProcessStdoutToPart(limaCtx.limactlBin, vmArgs, limaCtx.limaEnv);
      }

      return await this.pullLocalFallbackGuestFileToHost(
        safeProfileId,
        leafDirName,
        relativePath,
        partPath,
        resolvedDest,
      );
    } catch (err) {
      await fs.promises.rm(partPath, { force: true }).catch(() => undefined);
      throw err;
    }
  }

  public async pushHostFileToGuest(
    profile: Profile,
    input: PushHostFileToGuestInput,
  ): Promise<PushHostFileToGuestResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (profile.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: pushHostFileToGuest requires a local VM or preview-sandbox profile and is not supported for remote-vps profiles.',
      );
    }
    const root: GuestFileExchangeRoot = input.root === 'workspace' ? 'workspace' : 'downloads';
    if (input.root !== undefined && input.root !== 'downloads' && input.root !== 'workspace') {
      throw new Error(`Invalid guest file root "${String(input.root)}".`);
    }

    const rawHostPath = typeof input.hostFilePath === 'string' ? input.hostFilePath.trim() : '';
    if (!rawHostPath || rawHostPath.includes('\0')) {
      throw new Error('hostFilePath must be a valid non-empty file path.');
    }
    const resolvedHost = path.resolve(rawHostPath);
    const hostLstat = await fs.promises.lstat(resolvedHost);
    if (hostLstat.isSymbolicLink() || !hostLstat.isFile()) {
      throw new Error('Security violation: hostFilePath must be a regular non-symlink file.');
    }
    const realHost = await fs.promises.realpath(resolvedHost);
    if (this.isForbiddenHostPath(realHost)) {
      throw new Error(
        'Security violation: refusing to push file from a protected host credential or runtime directory.',
      );
    }
    if (hostLstat.size > MAX_GUEST_FILE_EXCHANGE_BYTES) {
      throw new Error('Host file exceeds 256 MiB maximum push size limit.');
    }

    const candidateGuestName =
      input.guestFileName !== undefined ? input.guestFileName : path.basename(resolvedHost);
    if (
      !candidateGuestName ||
      candidateGuestName.includes('\0') ||
      candidateGuestName.includes('\r') ||
      candidateGuestName.includes('\n') ||
      candidateGuestName.includes('/') ||
      candidateGuestName.includes('\\') ||
      candidateGuestName === '.' ||
      candidateGuestName === '..' ||
      candidateGuestName.startsWith('-')
    ) {
      throw new Error(`Invalid guestFileName "${candidateGuestName}".`);
    }

    const leafDirName = root === 'downloads' ? 'Downloads' : 'workspace';
    const workspaceHome = profile.fingerprint.guestUsers.workspaceHome;
    const guestPath = `${workspaceHome}/${leafDirName}/${candidateGuestName}`;

    const pyInstallPushedFile = [
      'import errno, os, secrets, stat, sys',
      `MAX_BYTES = ${MAX_GUEST_FILE_EXCHANGE_BYTES}`,
      'mode, pid, leaf_name, dest_name, src_stage, local_ws = sys.argv[1:7]',
      'if leaf_name not in ("Downloads", "workspace"):',
      '    raise RuntimeError("Security violation: invalid guest leaf root")',
      'if not dest_name or "/" in dest_name or "\\\\" in dest_name or "\\x00" in dest_name or dest_name in (".", ".."):',
      '    raise RuntimeError("Security violation: invalid guest destination filename")',
      'DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW',
      'def open_dir_nofollow(parent_fd, name):',
      '    try:',
      '        return os.open(name, DIR_FLAGS, dir_fd=parent_fd)',
      '    except OSError as exc:',
      '        if exc.errno in (errno.ELOOP, errno.ENOTDIR):',
      '            raise RuntimeError(f"Security violation: symlink or non-directory at {name}")',
      '        raise',
      'def ensure_dir_nofollow(parent_fd, name, dir_mode, uid=None, gid=None):',
      '    created = False',
      '    try:',
      '        os.mkdir(name, dir_mode, dir_fd=parent_fd)',
      '        created = True',
      '    except FileExistsError:',
      '        pass',
      '    fd = open_dir_nofollow(parent_fd, name)',
      '    if created:',
      '        try:',
      '            st = os.fstat(fd)',
      '            if uid is not None and gid is not None and os.geteuid() == 0 and st.st_uid == 0:',
      '                os.fchown(fd, uid, gid)',
      '            os.fchmod(fd, dir_mode)',
      '        except Exception:',
      '            os.close(fd)',
      '            raise',
      '    return fd',
      'def walk_existing_nofollow(parent_fd, segments):',
      '    cur_fd = os.dup(parent_fd)',
      '    try:',
      '        for seg in segments:',
      '            nxt_fd = open_dir_nofollow(cur_fd, seg)',
      '            os.close(cur_fd)',
      '            cur_fd = nxt_fd',
      '        return cur_fd',
      '    except Exception:',
      '        os.close(cur_fd)',
      '        raise',
      'src_fd = None',
      'root_fd = None',
      'homes_fd = None',
      'ws_fd = None',
      'target_dir_fd = None',
      'part_fd = None',
      'part_name = None',
      'renamed = False',
      'try:',
      '    try:',
      '        src_fd = os.open(src_stage, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))',
      '    except OSError as exc:',
      '        if exc.errno == errno.ELOOP:',
      '            raise RuntimeError("Security violation: staged push input is symlinked")',
      '        raise RuntimeError("Security violation: staged push input is missing or unreadable")',
      '    src_stat = os.fstat(src_fd)',
      '    if not stat.S_ISREG(src_stat.st_mode) or src_stat.st_size > MAX_BYTES:',
      '        raise RuntimeError("Security violation: staged push file is non-regular or exceeds 256 MiB")',
      '    root_fd = os.open("/", DIR_FLAGS)',
      '    if mode == "vm":',
      '        base_fd = os.dup(root_fd)',
      '        try:',
      '            for seg in ("var", "lib", "claudedeck"):',
      '                nxt_fd = ensure_dir_nofollow(base_fd, seg, 0o755)',
      '                os.close(base_fd)',
      '                base_fd = nxt_fd',
      '            try:',
      '                homes_fd = walk_existing_nofollow(base_fd, (pid, "homes"))',
      '            except FileNotFoundError:',
      '                try:',
      '                    homes_fd = walk_existing_nofollow(base_fd, ("profiles", pid, "homes"))',
      '                except FileNotFoundError:',
      '                    pid_fd = ensure_dir_nofollow(base_fd, pid, 0o700)',
      '                    try:',
      '                        homes_fd = ensure_dir_nofollow(pid_fd, "homes", 0o700)',
      '                    finally:',
      '                        os.close(pid_fd)',
      '        finally:',
      '            os.close(base_fd)',
      '        ws_fd = ensure_dir_nofollow(homes_fd, "ws", 0o700)',
      '    else:',
      '        segs = [s for s in os.path.normpath(local_ws).split(os.sep) if s]',
      '        cur_fd = os.dup(root_fd)',
      '        try:',
      '            for seg in segs:',
      '                nxt_fd = ensure_dir_nofollow(cur_fd, seg, 0o700)',
      '                os.close(cur_fd)',
      '                cur_fd = nxt_fd',
      '            ws_fd = cur_fd',
      '        except Exception:',
      '            os.close(cur_fd)',
      '            raise',
      '    ws_stat = os.fstat(ws_fd)',
      '    ws_uid, ws_gid = ws_stat.st_uid, ws_stat.st_gid',
      '    target_dir_fd = ensure_dir_nofollow(ws_fd, leaf_name, 0o755, uid=ws_uid, gid=ws_gid)',
      '    try:',
      '        dst_stat = os.lstat(dest_name, dir_fd=target_dir_fd)',
      '    except FileNotFoundError:',
      '        dst_stat = None',
      '    if dst_stat is not None and (stat.S_ISLNK(dst_stat.st_mode) or stat.S_ISDIR(dst_stat.st_mode)):',
      '        raise RuntimeError("Security violation: refusing to overwrite symlink or directory in guest")',
      '    part_name = f".{dest_name}.{os.getpid()}.{secrets.token_hex(6)}.part"',
      '    part_fd = os.open(part_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target_dir_fd)',
      '    copied = 0',
      '    while True:',
      '        chunk = os.read(src_fd, 65536)',
      '        if not chunk:',
      '            break',
      '        copied += len(chunk)',
      '        if copied > MAX_BYTES:',
      '            raise RuntimeError("Security violation: staged push file exceeds 256 MiB")',
      '        view = memoryview(chunk)',
      '        written = 0',
      '        while written < len(view):',
      '            written += os.write(part_fd, view[written:])',
      '    if mode == "vm" and os.geteuid() == 0:',
      '        os.fchown(part_fd, ws_uid, ws_gid)',
      '    os.fchmod(part_fd, 0o600)',
      '    os.close(part_fd)',
      '    part_fd = None',
      '    os.replace(part_name, dest_name, src_dir_fd=target_dir_fd, dst_dir_fd=target_dir_fd)',
      '    renamed = True',
      'finally:',
      '    if part_fd is not None:',
      '        try: os.close(part_fd)',
      '        except OSError: pass',
      '    if not renamed and part_name is not None and target_dir_fd is not None:',
      '        try: os.unlink(part_name, dir_fd=target_dir_fd)',
      '        except OSError: pass',
      '    for fd in (target_dir_fd, ws_fd, homes_fd, root_fd, src_fd):',
      '        if fd is not None:',
      '            try: os.close(fd)',
      '            except OSError: pass',
      '    if mode == "vm" and src_stage.startswith("/tmp/claudedeck-push-"):',
      '        try: os.unlink(src_stage)',
      '        except OSError: pass',
    ].join('\n');

    const limaCtx = this.isLocalLimaRuntime(profile)
      ? await this.resolveRunningLimaExecutionContext()
      : null;

    if (limaCtx) {
      if (limaCtx.vmStatus !== 'running') {
        throw new Error(
          `Cannot push file to guest because Lima VM "${limaCtx.vmName}" is ${limaCtx.vmStatus}.`,
        );
      }
      const vmStageFile = `/tmp/claudedeck-push-${crypto.randomBytes(8).toString('hex')}`;
      await this.execLimaRaw(
        limaCtx.limactlBin,
        ['copy', realHost, `${limaCtx.vmName}:${vmStageFile}`],
        limaCtx.limaEnv,
        60_000,
      );
      await this.execLimaRaw(
        limaCtx.limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/python3',
          '-c',
          pyInstallPushedFile,
          'vm',
          safeProfileId,
          leafDirName,
          candidateGuestName,
          vmStageFile,
          '',
        ],
        limaCtx.limaEnv,
        30_000,
      );
      return {
        guestPath,
        bytesWritten: hostLstat.size,
      };
    }

    return await this.pushHostFileToLocalFallbackGuest(
      safeProfileId,
      leafDirName,
      candidateGuestName,
      realHost,
      guestPath,
    );
  }

  public async getGuestPackageInfo(
    options?: GetGuestPackageInfoOptions,
  ): Promise<GuestPackageInfoResult> {
    const checkedAt = new Date().toISOString();
    const rawProxy = options?.proxyUrl;
    const validatedProxyUrl =
      rawProxy !== undefined && rawProxy !== null && rawProxy.trim().length > 0
        ? assertValidGuestProxyUrl(rawProxy, 'getGuestPackageInfo')
        : null;

    const limaCtx = await this.resolveRunningLimaExecutionContext();
    if (!limaCtx) {
      return {
        vmStatus: 'unavailable',
        claudeDesktopVersion: null,
        claudeCodeInstalledVersion: null,
        claudeCodeLatestVersion: null,
        updateAvailable: false,
        checkedAt,
      };
    }
    if (limaCtx.vmStatus !== 'running') {
      return {
        vmStatus: limaCtx.vmStatus,
        claudeDesktopVersion: null,
        claudeCodeInstalledVersion: null,
        claudeCodeLatestVersion: null,
        updateAvailable: false,
        checkedAt,
      };
    }

    return await this.runExclusiveLimaLifecycle(async () => {
      await this.syncGuestScriptsIntoLimaVmLocked(
        limaCtx.limactlBin,
        limaCtx.limaEnv,
        limaCtx.vmName,
      ).catch(() => false);

      const checkRemote = options?.checkRemoteLatest ?? Boolean(validatedProxyUrl);
      const scriptArgs = ['--check-versions'];
      if (checkRemote && validatedProxyUrl) {
        scriptArgs.push('--proxy-url', validatedProxyUrl);
      }

      const { stdout } = await this.execLimaRaw(
        limaCtx.limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          ...scriptArgs,
        ],
        limaCtx.limaEnv,
        30_000,
      );

      const jsonLine =
        stdout
          .trim()
          .split(/\r?\n/)
          .map((l) => l.trim())
          .reverse()
          .find((l) => l.startsWith('{') && l.endsWith('}')) ?? '{}';

      const parsed = JSON.parse(jsonLine) as {
        claudeDesktopVersion?: string | null;
        claudeCodeInstalledVersion?: string | null;
        claudeCodeLatestVersion?: string | null;
      };
      const claudeDesktopVersion =
        typeof parsed.claudeDesktopVersion === 'string' && parsed.claudeDesktopVersion.trim()
          ? parsed.claudeDesktopVersion.trim()
          : null;
      const claudeCodeInstalledVersion =
        typeof parsed.claudeCodeInstalledVersion === 'string' &&
        parsed.claudeCodeInstalledVersion.trim()
          ? parsed.claudeCodeInstalledVersion.trim()
          : null;
      const claudeCodeLatestVersion =
        typeof parsed.claudeCodeLatestVersion === 'string' && parsed.claudeCodeLatestVersion.trim()
          ? parsed.claudeCodeLatestVersion.trim()
          : null;
      const updateAvailable = Boolean(
        claudeCodeLatestVersion &&
          claudeCodeInstalledVersion !== claudeCodeLatestVersion,
      );

      return {
        vmStatus: 'running',
        claudeDesktopVersion,
        claudeCodeInstalledVersion,
        claudeCodeLatestVersion,
        updateAvailable,
        checkedAt,
      };
    });
  }

  public async upgradeGuestPackages(
    options: UpgradeGuestPackagesOptions,
  ): Promise<UpgradeGuestPackagesResult> {
    const validatedProxyUrl = assertValidGuestProxyUrl(
      options?.proxyUrl ?? '',
      'upgradeGuestPackages',
    );
    const upgradeClaudeDesktop = options.upgradeClaudeDesktop ?? true;
    const upgradeClaudeCode = options.upgradeClaudeCode ?? true;
    if (!upgradeClaudeDesktop && !upgradeClaudeCode) {
      throw new Error(
        'upgradeGuestPackages requires at least one of upgradeClaudeDesktop or upgradeClaudeCode to be true.',
      );
    }

    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin || (!this.autoExecLima && !this.limaCommandRunner)) {
      throw new Error(
        'Fail-closed: Cannot upgrade guest packages because Lima (limactl) is unavailable.',
      );
    }

    const { rootDir, limaHome } = this.limaCommandRunner
      ? this.peekLimaDirectories()
      : await this.resolveLimaDirectories();
    const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');

    return await this.runExclusiveLimaLifecycle(async () => {
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const rawStatus = statuses.get(this.limaVmName);
      if (!rawStatus) {
        throw new Error(
          `Cannot upgrade guest packages because Lima VM "${this.limaVmName}" has not been created yet.`,
        );
      }
      if (rawStatus.trim().toLowerCase() !== 'running') {
        await this.execLimaRaw(
          limactlBin,
          ['start', '--tty=false', this.limaVmName],
          limaEnv,
          240_000,
        );
      }

      await this.cancelBaseVmIdleShutdownLocked(limactlBin, limaEnv, this.limaVmName).catch(
        () => undefined,
      );

      await this.syncGuestScriptsIntoLimaVmLocked(limactlBin, limaEnv, this.limaVmName);

      const upgradeArgs = ['--upgrade-claude', '--proxy-url', validatedProxyUrl];
      if (!upgradeClaudeDesktop) {
        upgradeArgs.push('--no-desktop');
      }
      if (!upgradeClaudeCode) {
        upgradeArgs.push('--no-code');
      }

      await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          this.limaVmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          ...upgradeArgs,
        ],
        limaEnv,
        600_000,
      );

      const checkRes = await this.execLimaRaw(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          this.limaVmName,
          '--',
          'sudo',
          '-n',
          '/opt/claudedeck/guest/install-claude-guest.sh',
          '--check-versions',
        ],
        limaEnv,
        20_000,
      );

      const jsonLine =
        checkRes.stdout
          .trim()
          .split(/\r?\n/)
          .map((l) => l.trim())
          .reverse()
          .find((l) => l.startsWith('{') && l.endsWith('}')) ?? '{}';
      const parsed = JSON.parse(jsonLine) as {
        claudeDesktopVersion?: string | null;
        claudeCodeInstalledVersion?: string | null;
      };

      return {
        ok: true,
        proxyUrl: validatedProxyUrl,
        proxyExitIp:
          typeof options.proxyExitIp === 'string' && options.proxyExitIp.trim()
            ? options.proxyExitIp.trim()
            : null,
        upgradedClaudeDesktop: upgradeClaudeDesktop,
        upgradedClaudeCode: upgradeClaudeCode,
        claudeDesktopVersion:
          typeof parsed.claudeDesktopVersion === 'string' && parsed.claudeDesktopVersion.trim()
            ? parsed.claudeDesktopVersion.trim()
            : null,
        claudeCodeInstalledVersion:
          typeof parsed.claudeCodeInstalledVersion === 'string' &&
          parsed.claudeCodeInstalledVersion.trim()
            ? parsed.claudeCodeInstalledVersion.trim()
            : null,
        upgradedAt: new Date().toISOString(),
      };
    });
  }

  public async manageProfileSnapshots(
    profile: Profile,
    input: ManageProfileSnapshotsInput,
  ): Promise<ManageProfileSnapshotsResult> {
    const safeProfileId = assertStrictProfileUuid(profile.id);
    if (profile.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: manageProfileSnapshots requires a local VM or preview-sandbox profile and is not supported for remote-vps profiles.',
      );
    }
    const action = input.action;
    if (action !== 'list' && action !== 'create' && action !== 'restore' && action !== 'delete') {
      throw new Error(`Unsupported snapshot action "${String(action)}".`);
    }

    const assertProfileNotActive = (): void => {
      const active = this.runtimes.get(safeProfileId);
      if (
        this.inFlightLimaStarts.has(safeProfileId) ||
        active?.info.status === 'running' ||
        active?.info.status === 'provisioning' ||
        active?.info.status === 'verifying_egress' ||
        active?.limaVmName !== null && active?.limaVmName !== undefined
      ) {
        throw new Error(
          `Fail-closed: Cannot ${action} snapshot for profile "${safeProfileId}" while its runtime is active. Stop the profile runtime first.`,
        );
      }
    };

    if (action !== 'list') {
      assertProfileNotActive();
    }

    const snapshotId =
      action === 'create'
        ? input.snapshotId !== undefined
          ? assertValidSnapshotId(input.snapshotId)
          : `snap-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`
        : action === 'restore' || action === 'delete'
          ? assertValidSnapshotId(input.snapshotId ?? '')
          : input.snapshotId !== undefined
            ? assertValidSnapshotId(input.snapshotId)
            : '';

    const sanitizedLabel = Array.from(input.label ?? 'Stopped Checkpoint')
      .filter((ch) => {
        const c = ch.charCodeAt(0);
        return c >= 0x20 && c !== 0x7f;
      })
      .join('')
      .trim()
      .slice(0, 120) || 'Stopped Checkpoint';

    const executeOperation = async (): Promise<ManageProfileSnapshotsResult> => {
      if (action !== 'list') {
        assertProfileNotActive();
      }

      const limaCtx = this.isLocalLimaRuntime(profile)
        ? await this.resolveRunningLimaExecutionContext()
        : null;

      if (limaCtx && limaCtx.vmStatus === 'running') {
        const guestSnapshotScript = [
          'set -euo pipefail',
          'ACTION="$1"',
          'PROFILE_ID="$2"',
          'SNAP_ID="$3"',
          'SNAP_LABEL="$4"',
          'NOW_ISO="$5"',
          'SHORT_ID="${PROFILE_ID//-/}"',
          'SHORT_ID="${SHORT_ID:0:8}"',
          'NETNS_NAME="cd_prof_${SHORT_ID}"',
          'if [[ "${ACTION}" != "list" ]]; then',
          '  if [[ -e "/run/claudedeck/${PROFILE_ID}" ]] || (command -v ip >/dev/null 2>&1 && ip netns list 2>/dev/null | awk \'{print $1}\' | grep -Fxq "${NETNS_NAME}"); then',
          '    echo "Fail-closed: profile namespace is currently active inside VM." >&2',
          '    exit 1',
          '  fi',
          'fi',
          'SNAPS_ROOT="/var/lib/claudedeck/profiles/${PROFILE_ID}/snapshots"',
          'LIVE_STATE_DIR="/var/lib/claudedeck/${PROFILE_ID}"',
          'LIVE_HOMES="${LIVE_STATE_DIR}/homes"',
          'install -d -m 0700 -o root -g root "/var/lib/claudedeck/profiles" "/var/lib/claudedeck/profiles/${PROFILE_ID}" "${SNAPS_ROOT}"',
          'if [[ "${ACTION}" == "create" ]]; then',
          '  DEST_SNAP="${SNAPS_ROOT}/${SNAP_ID}"',
          '  if [[ -e "${DEST_SNAP}" || -L "${DEST_SNAP}" ]]; then',
          '    echo "Snapshot ${SNAP_ID} already exists." >&2',
          '    exit 1',
          '  fi',
          '  TMP_SNAP="${SNAPS_ROOT}/.tmp-${SNAP_ID}-$$"',
          '  rm -rf --one-file-system -- "${TMP_SNAP}"',
          '  install -d -m 0700 -o root -g root "${TMP_SNAP}"',
          '  if [[ -d "${LIVE_HOMES}" && ! -L "${LIVE_HOMES}" ]]; then',
          '    cp -a --reflink=auto "${LIVE_HOMES}" "${TMP_SNAP}/homes" 2>/dev/null || cp -a "${LIVE_HOMES}" "${TMP_SNAP}/homes"',
          '  else',
          '    install -d -m 0711 -o root -g root "${TMP_SNAP}/homes"',
          '  fi',
          '  SIZE_BYTES="$(du -sb "${TMP_SNAP}/homes" 2>/dev/null | awk \'{print $1}\' || echo 0)"',
          '  python3 -c \'import json, os, sys; p, sid, pid, lbl, ts, sz = sys.argv[1:7]; open(p, "w", encoding="utf-8").write(json.dumps({"snapshotId": sid, "profileId": pid, "label": lbl, "createdAt": ts, "sizeBytes": int(sz)}, indent=2) + "\\n"); os.chmod(p, 0o600)\' "${TMP_SNAP}/meta.json" "${SNAP_ID}" "${PROFILE_ID}" "${SNAP_LABEL}" "${NOW_ISO}" "${SIZE_BYTES}"',
          '  mv "${TMP_SNAP}" "${DEST_SNAP}"',
          'elif [[ "${ACTION}" == "restore" ]]; then',
          '  SRC_SNAP="${SNAPS_ROOT}/${SNAP_ID}"',
          '  if [[ ! -d "${SRC_SNAP}" || -L "${SRC_SNAP}" || ! -f "${SRC_SNAP}/meta.json" || ! -d "${SRC_SNAP}/homes" || -L "${SRC_SNAP}/homes" ]]; then',
          '    echo "Snapshot ${SNAP_ID} not found or incomplete." >&2',
          '    exit 1',
          '  fi',
          '  install -d -m 0711 -o root -g root "${LIVE_STATE_DIR}"',
          '  TMP_RESTORE="${LIVE_STATE_DIR}/.homes-restore-$$"',
          '  PREV_HOMES="${LIVE_STATE_DIR}/.homes-prev-$$"',
          '  rm -rf --one-file-system -- "${TMP_RESTORE}" "${PREV_HOMES}"',
          '  cp -a --reflink=auto "${SRC_SNAP}/homes" "${TMP_RESTORE}" 2>/dev/null || cp -a "${SRC_SNAP}/homes" "${TMP_RESTORE}"',
          '  if [[ -e "${LIVE_HOMES}" ]]; then mv "${LIVE_HOMES}" "${PREV_HOMES}"; fi',
          '  mv "${TMP_RESTORE}" "${LIVE_HOMES}"',
          '  rm -rf --one-file-system -- "${PREV_HOMES}"',
          'elif [[ "${ACTION}" == "delete" ]]; then',
          '  DEL_SNAP="${SNAPS_ROOT}/${SNAP_ID}"',
          '  if [[ ! -d "${DEL_SNAP}" || -L "${DEL_SNAP}" ]]; then',
          '    echo "Snapshot ${SNAP_ID} not found." >&2',
          '    exit 1',
          '  fi',
          '  DEL_META_CACHE=""',
          '  if [[ -f "${DEL_SNAP}/meta.json" && ! -L "${DEL_SNAP}/meta.json" ]]; then',
          '    DEL_META_CACHE="$(cat "${DEL_SNAP}/meta.json")"',
          '  fi',
          '  rm -rf --one-file-system -- "${DEL_SNAP}"',
          '  export CLAUDEDECK_DELETED_META="${DEL_META_CACHE}"',
          'fi',
          'python3 - "${ACTION}" "${PROFILE_ID}" "${SNAP_ID}" "${SNAPS_ROOT}" <<\'PYLIST\'',
          'import json, os, re, sys',
          'action, pid, target_sid, snaps_root = sys.argv[1:5]',
          'pat = re.compile(r"^snap-[0-9a-z-]{6,64}$")',
          'snaps = []',
          'if os.path.isdir(snaps_root) and not os.path.islink(snaps_root):',
          '    for name in os.listdir(snaps_root):',
          '        if not pat.match(name): continue',
          '        sdir = os.path.join(snaps_root, name)',
          '        mpath = os.path.join(sdir, "meta.json")',
          '        if os.path.islink(sdir) or not os.path.isdir(sdir) or os.path.islink(mpath) or not os.path.isfile(mpath): continue',
          '        try:',
          '            m = json.load(open(mpath, "r", encoding="utf-8"))',
          '            snaps.append({"snapshotId": str(m["snapshotId"]), "profileId": str(m["profileId"]), "label": str(m.get("label") or ""), "createdAt": str(m["createdAt"]), "sizeBytes": int(m.get("sizeBytes") or 0)})',
          '        except Exception: pass',
          'snaps.sort(key=lambda x: x["createdAt"], reverse=True)',
          'selected = None',
          'if action in ("create", "restore"):',
          '    for s in snaps:',
          '        if s["snapshotId"] == target_sid: selected = s; break',
          'elif action == "delete":',
          '    raw_del = os.environ.get("CLAUDEDECK_DELETED_META", "")',
          '    if raw_del:',
          '        try: selected = json.loads(raw_del)',
          '        except Exception: selected = None',
          'print(json.dumps({"action": action, "profileId": pid, "snapshot": selected, "snapshots": snaps}))',
          'PYLIST',
        ].join('\n');

        const { stdout } = await this.execLimaRaw(
          limaCtx.limactlBin,
          [
            'shell',
            '--workdir',
            '/',
            limaCtx.vmName,
            '--',
            'sudo',
            '-n',
            '/bin/bash',
            '-c',
            guestSnapshotScript,
            '--',
            action,
            safeProfileId,
            snapshotId,
            sanitizedLabel,
            new Date().toISOString(),
          ],
          limaCtx.limaEnv,
          60_000,
        );
        const jsonOut =
          stdout
            .trim()
            .split(/\r?\n/)
            .map((l) => l.trim())
            .reverse()
            .find((l) => l.startsWith('{') && l.endsWith('}')) ?? '{}';
        return JSON.parse(jsonOut) as ManageProfileSnapshotsResult;
      }

      // Local bundle directory fallback (preview-sandbox & non-Lima host environments)
      const localProfileRoot = path.join(this.workRootDir, 'runtimes', safeProfileId);
      const localSnapshotsRoot = path.join(localProfileRoot, 'snapshots');
      const localLiveHomes = path.join(localProfileRoot, 'homes');
      await fs.promises.mkdir(localSnapshotsRoot, { recursive: true, mode: 0o700 });

      const copyNonSymlinkTree = async (srcDir: string, dstDir: string): Promise<number> => {
        const srcStat = await fs.promises.lstat(srcDir);
        if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
          throw new Error(`Security violation: refusing symlinked snapshot directory "${srcDir}".`);
        }
        await fs.promises.mkdir(dstDir, { recursive: true, mode: srcStat.mode & 0o777 || 0o700 });
        let bytes = 0;
        const entries = await fs.promises.readdir(srcDir);
        for (const name of entries) {
          const sChild = path.join(srcDir, name);
          const dChild = path.join(dstDir, name);
          const st = await fs.promises.lstat(sChild);
          if (st.isSymbolicLink()) {
            continue;
          }
          if (st.isDirectory()) {
            bytes += await copyNonSymlinkTree(sChild, dChild);
          } else if (st.isFile()) {
            await fs.promises.copyFile(sChild, dChild);
            await fs.promises.chmod(dChild, st.mode & 0o777 || 0o600);
            bytes += st.size;
          }
        }
        return bytes;
      };

      const listLocalSnapshots = async (): Promise<ProfileSnapshotMetadata[]> => {
        const items: ProfileSnapshotMetadata[] = [];
        let dirNames: string[] = [];
        try {
          dirNames = await fs.promises.readdir(localSnapshotsRoot);
        } catch {
          return [];
        }
        for (const name of dirNames) {
          if (!SAFE_SNAPSHOT_ID_REGEX.test(name)) continue;
          const snapDir = path.join(localSnapshotsRoot, name);
          const metaPath = path.join(snapDir, 'meta.json');
          try {
            const dStat = await fs.promises.lstat(snapDir);
            const mStat = await fs.promises.lstat(metaPath);
            if (
              dStat.isSymbolicLink() ||
              !dStat.isDirectory() ||
              mStat.isSymbolicLink() ||
              !mStat.isFile()
            ) {
              continue;
            }
            const parsed = JSON.parse(
              await fs.promises.readFile(metaPath, 'utf8'),
            ) as ProfileSnapshotMetadata;
            if (parsed && SAFE_SNAPSHOT_ID_REGEX.test(parsed.snapshotId)) {
              items.push({
                snapshotId: parsed.snapshotId,
                profileId: parsed.profileId,
                label: String(parsed.label ?? ''),
                createdAt: String(parsed.createdAt),
                sizeBytes: Number(parsed.sizeBytes ?? 0),
              });
            }
          } catch {
            // Skip unreadable snapshot metadata
          }
        }
        items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
        return items;
      };

      let targetSnapshotMeta: ProfileSnapshotMetadata | null = null;

      if (action === 'create') {
        const destSnapDir = path.join(localSnapshotsRoot, snapshotId);
        if (fs.existsSync(destSnapDir)) {
          throw new Error(`Snapshot "${snapshotId}" already exists.`);
        }
        const tmpSnapDir = path.join(
          localSnapshotsRoot,
          `.tmp-${snapshotId}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`,
        );
        try {
          await fs.promises.mkdir(tmpSnapDir, { recursive: true, mode: 0o700 });
          const snapHomesDir = path.join(tmpSnapDir, 'homes');
          let sizeBytes = 0;
          if (fs.existsSync(localLiveHomes)) {
            sizeBytes = await copyNonSymlinkTree(localLiveHomes, snapHomesDir);
          } else {
            await fs.promises.mkdir(snapHomesDir, { recursive: true, mode: 0o700 });
          }
          const createdMeta: ProfileSnapshotMetadata = {
            snapshotId,
            profileId: safeProfileId,
            label: sanitizedLabel,
            createdAt: new Date().toISOString(),
            sizeBytes,
          };
          const metaPath = path.join(tmpSnapDir, 'meta.json');
          await fs.promises.writeFile(metaPath, `${JSON.stringify(createdMeta, null, 2)}\n`, {
            mode: 0o600,
          });
          await fs.promises.chmod(metaPath, 0o600);
          await fs.promises.rename(tmpSnapDir, destSnapDir);
          targetSnapshotMeta = createdMeta;
        } catch (err) {
          await fs.promises.rm(tmpSnapDir, { recursive: true, force: true }).catch(() => undefined);
          throw err;
        }
      } else if (action === 'restore') {
        const srcSnapDir = path.join(localSnapshotsRoot, snapshotId);
        const srcHomesDir = path.join(srcSnapDir, 'homes');
        const srcMetaPath = path.join(srcSnapDir, 'meta.json');
        let sStat: fs.Stats;
        try {
          sStat = await fs.promises.lstat(srcSnapDir);
        } catch {
          throw new Error(`Snapshot "${snapshotId}" not found.`);
        }
        if (sStat.isSymbolicLink() || !sStat.isDirectory() || !fs.existsSync(srcHomesDir)) {
          throw new Error(`Snapshot "${snapshotId}" is invalid or incomplete.`);
        }
        targetSnapshotMeta = JSON.parse(
          await fs.promises.readFile(srcMetaPath, 'utf8'),
        ) as ProfileSnapshotMetadata;

        const tmpRestoreHomes = path.join(
          localProfileRoot,
          `.homes-restore-${process.pid}-${crypto.randomBytes(4).toString('hex')}`,
        );
        const prevHomes = path.join(
          localProfileRoot,
          `.homes-prev-${process.pid}-${crypto.randomBytes(4).toString('hex')}`,
        );
        await copyNonSymlinkTree(srcHomesDir, tmpRestoreHomes);
        if (fs.existsSync(localLiveHomes)) {
          await fs.promises.rename(localLiveHomes, prevHomes);
        }
        try {
          await fs.promises.rename(tmpRestoreHomes, localLiveHomes);
          await fs.promises.rm(prevHomes, { recursive: true, force: true }).catch(() => undefined);
        } catch (err) {
          if (!fs.existsSync(localLiveHomes) && fs.existsSync(prevHomes)) {
            await fs.promises.rename(prevHomes, localLiveHomes).catch(() => undefined);
          }
          await fs.promises
            .rm(tmpRestoreHomes, { recursive: true, force: true })
            .catch(() => undefined);
          throw err;
        }
      } else if (action === 'delete') {
        const delSnapDir = path.join(localSnapshotsRoot, snapshotId);
        let dStat: fs.Stats;
        try {
          dStat = await fs.promises.lstat(delSnapDir);
        } catch {
          throw new Error(`Snapshot "${snapshotId}" not found.`);
        }
        if (dStat.isSymbolicLink() || !dStat.isDirectory()) {
          throw new Error(`Security violation: refusing to delete symlinked snapshot "${snapshotId}".`);
        }
        const delMetaPath = path.join(delSnapDir, 'meta.json');
        if (fs.existsSync(delMetaPath)) {
          try {
            targetSnapshotMeta = JSON.parse(
              await fs.promises.readFile(delMetaPath, 'utf8'),
            ) as ProfileSnapshotMetadata;
          } catch {
            targetSnapshotMeta = null;
          }
        }
        await fs.promises.rm(delSnapDir, { recursive: true, force: true });
      }

      const snapshots = await listLocalSnapshots();
      if ((action === 'create' || action === 'restore') && !targetSnapshotMeta) {
        targetSnapshotMeta = snapshots.find((s) => s.snapshotId === snapshotId) ?? null;
      }
      return {
        action,
        profileId: safeProfileId,
        snapshot: targetSnapshotMeta,
        snapshots,
      };
    };

    if (action === 'list') {
      return await executeOperation();
    }
    return await this.runExclusiveForProfile(safeProfileId, executeOperation);
  }

  private resolveTargetProfileContext(profileOrId: ProfileIdOrObject): {
    safeProfileId: string;
    active: ActiveManagedRuntime | undefined;
    runtimeMode: Profile['runtimeMode'];
    profileStateDir: string;
    workspaceUser: string;
  } {
    const rawId = typeof profileOrId === 'string' ? profileOrId : profileOrId?.id ?? '';
    const safeProfileId = assertStrictProfileUuid(rawId);
    const active = this.runtimes.get(safeProfileId);
    const runtimeMode: Profile['runtimeMode'] =
      typeof profileOrId === 'object' && profileOrId !== null && profileOrId.runtimeMode
        ? profileOrId.runtimeMode
        : (active?.info.runtimeMode ?? 'local-container');
    const profileStateDir =
      active?.bundle?.profileStateDir ?? `/var/lib/claudedeck/${safeProfileId}`;
    const shortId = safeProfileId.replace(/-/g, '').slice(0, 8);
    const rawUser = active?.info.appliedEnv.USER;
    const workspaceUser =
      typeof rawUser === 'string' && SAFE_GUEST_ACCOUNT_REGEX.test(rawUser.trim())
        ? rawUser.trim()
        : `cd_ws_${shortId}`;
    return {
      safeProfileId,
      active,
      runtimeMode,
      profileStateDir,
      workspaceUser,
    };
  }

  public async pollGuestOpenUrlEvents(
    profileId: ProfileIdOrObject,
    fromByteOffset = 0,
  ): Promise<PollGuestOpenUrlEventsResult> {
    const { safeProfileId, active, runtimeMode, profileStateDir } =
      this.resolveTargetProfileContext(profileId);
    const safeOffset =
      typeof fromByteOffset === 'number' &&
      Number.isFinite(fromByteOffset) &&
      fromByteOffset > 0
        ? Math.floor(fromByteOffset)
        : 0;

    const parseOpenUrlJsonlSlice = (
      rawBuffer: Buffer,
      baseOffset: number,
    ): PollGuestOpenUrlEventsResult => {
      const lastNewlineIdx = rawBuffer.lastIndexOf(0x0a);
      if (lastNewlineIdx < 0) {
        return { events: [], nextByteOffset: baseOffset };
      }
      const completeSlice = rawBuffer.subarray(0, lastNewlineIdx + 1);
      const nextByteOffset = baseOffset + completeSlice.byteLength;
      const events: GuestOpenUrlEvent[] = [];
      for (const rawLine of completeSlice.toString('utf8').split('\n')) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as Record<string, unknown>;
          const validatedUrl = validateGuestOpenHttpUrl(parsed.url);
          if (
            validatedUrl !== null &&
            typeof parsed.id === 'string' &&
            parsed.id.trim().length > 0 &&
            typeof parsed.createdAt === 'string' &&
            parsed.createdAt.trim().length > 0
          ) {
            events.push({
              id: parsed.id.trim().slice(0, 128),
              url: validatedUrl,
              source: normalizeGuestOpenUrlSource(parsed.source),
              createdAt: parsed.createdAt.trim().slice(0, 64),
            });
          }
        } catch {
          // Ignore malformed JSONL lines
        }
      }
      return { events, nextByteOffset };
    };

    if (runtimeMode === 'remote-vps') {
      return { events: [], nextByteOffset: safeOffset };
    }

    const limaCtx = this.isLocalLimaRuntime({ runtimeMode })
      ? await this.resolveRunningLimaExecutionContext({ assumeRunningIfActive: true })
      : null;

    if (limaCtx && limaCtx.vmStatus === 'running') {
      const pyPollOpenUrlScript = [
        'import json, os, stat, sys, urllib.parse',
        'pid = sys.argv[1]',
        'req_off = int(sys.argv[2])',
        'state_dir_arg = sys.argv[3]',
        'candidates = [',
        '    os.path.join(state_dir_arg, "homes/ws/.cache/claudedeck-open-url.jsonl"),',
        '    f"/var/lib/claudedeck/{pid}/homes/ws/.cache/claudedeck-open-url.jsonl",',
        '    f"/var/lib/claudedeck/profiles/{pid}/homes/ws/.cache/claudedeck-open-url.jsonl",',
        ']',
        'target_path = None',
        'for cand in candidates:',
        '    if not cand or not os.path.exists(cand) or os.path.islink(cand):',
        '        continue',
        '    cache_dir = os.path.dirname(cand)',
        '    ws_dir = os.path.dirname(cache_dir)',
        '    if os.path.islink(cache_dir) or os.path.islink(ws_dir):',
        '        continue',
        '    target_path = cand',
        '    break',
        'if not target_path:',
        '    print(json.dumps({"events": [], "nextByteOffset": 0}))',
        '    sys.exit(0)',
        'st = os.lstat(target_path)',
        'if not stat.S_ISREG(st.st_mode):',
        '    print(json.dumps({"events": [], "nextByteOffset": 0}))',
        '    sys.exit(0)',
        'start_off = 0 if st.st_size < req_off else req_off',
        'flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)',
        'fd = os.open(target_path, flags)',
        'try:',
        '    os.lseek(fd, start_off, os.SEEK_SET)',
        '    chunk = os.read(fd, 524288)',
        'finally:',
        '    os.close(fd)',
        'nl = chunk.rfind(b"\\n")',
        'if nl < 0:',
        '    print(json.dumps({"events": [], "nextByteOffset": start_off}))',
        '    sys.exit(0)',
        'valid_bytes = chunk[:nl + 1]',
        'next_off = start_off + len(valid_bytes)',
        'out_events = []',
        'for line in valid_bytes.decode("utf-8", errors="replace").split("\\n"):',
        '    s = line.strip()',
        '    if not s: continue',
        '    try:',
        '        obj = json.loads(s)',
        '        if not isinstance(obj, dict): continue',
        '        eid = obj.get("id")',
        '        url = obj.get("url")',
        '        src = obj.get("source")',
        '        cat = obj.get("createdAt")',
        '        if not (isinstance(eid, str) and eid.strip() and isinstance(url, str) and isinstance(cat, str) and cat.strip()):',
        '            continue',
        '        sp = urllib.parse.urlsplit(url.strip())',
        '        if sp.scheme not in ("http", "https") or not sp.netloc:',
        '            continue',
        '        norm_src = src if src in ("claude-desktop", "claude-code", "xdg-open") else "xdg-open"',
        '        out_events.append({"id": eid.strip()[:128], "url": url.strip(), "source": norm_src, "createdAt": cat.strip()[:64]})',
        '    except Exception:',
        '        pass',
        'print(json.dumps({"events": out_events, "nextByteOffset": next_off}))',
      ].join('\n');

      const { stdout } = await this.execLimaRaw(
        limaCtx.limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          limaCtx.vmName,
          '--',
          'sudo',
          '-n',
          '/usr/bin/python3',
          '-c',
          pyPollOpenUrlScript,
          safeProfileId,
          String(safeOffset),
          profileStateDir,
        ],
        limaCtx.limaEnv,
        15_000,
      );

      const parsed = JSON.parse(stdout.trim() || '{"events":[],"nextByteOffset":0}') as {
        events?: unknown[];
        nextByteOffset?: number;
      };
      const sanitizedEvents: GuestOpenUrlEvent[] = [];
      if (Array.isArray(parsed.events)) {
        for (const item of parsed.events) {
          if (typeof item !== 'object' || item === null) continue;
          const rec = item as Record<string, unknown>;
          const validUrl = validateGuestOpenHttpUrl(rec.url);
          if (
            validUrl !== null &&
            typeof rec.id === 'string' &&
            rec.id.trim().length > 0 &&
            typeof rec.createdAt === 'string' &&
            rec.createdAt.trim().length > 0
          ) {
            sanitizedEvents.push({
              id: rec.id.trim().slice(0, 128),
              url: validUrl,
              source: normalizeGuestOpenUrlSource(rec.source),
              createdAt: rec.createdAt.trim().slice(0, 64),
            });
          }
        }
      }

      return {
        events: sanitizedEvents,
        nextByteOffset:
          typeof parsed.nextByteOffset === 'number' && Number.isFinite(parsed.nextByteOffset)
            ? Math.max(0, Math.floor(parsed.nextByteOffset))
            : 0,
      };
    }

    const localCandidates: string[] = [
      path.join(
        this.workRootDir,
        'runtimes',
        safeProfileId,
        'homes',
        'ws',
        '.cache',
        'claudedeck-open-url.jsonl',
      ),
    ];
    if (active?.bundle?.bundleDir) {
      localCandidates.unshift(
        path.join(
          active.bundle.bundleDir,
          'homes',
          'ws',
          '.cache',
          'claudedeck-open-url.jsonl',
        ),
      );
    }
    if (process.platform === 'linux' && this.isLocalLimaRuntime({ runtimeMode })) {
      localCandidates.push(
        path.join(profileStateDir, 'homes', 'ws', '.cache', 'claudedeck-open-url.jsonl'),
      );
    }

    let resolvedLocalFile: string | null = null;
    let resolvedStat: fs.Stats | null = null;
    for (const candidate of localCandidates) {
      try {
        const cacheDir = path.dirname(candidate);
        const wsDir = path.dirname(cacheDir);
        const [wsSt, cacheSt, fileSt] = await Promise.all([
          fs.promises.lstat(wsDir),
          fs.promises.lstat(cacheDir),
          fs.promises.lstat(candidate),
        ]);
        if (
          wsSt.isSymbolicLink() ||
          !wsSt.isDirectory() ||
          cacheSt.isSymbolicLink() ||
          !cacheSt.isDirectory() ||
          fileSt.isSymbolicLink() ||
          !fileSt.isFile()
        ) {
          continue;
        }
        resolvedLocalFile = candidate;
        resolvedStat = fileSt;
        break;
      } catch {
        // Try next candidate
      }
    }

    if (!resolvedLocalFile || !resolvedStat) {
      return { events: [], nextByteOffset: 0 };
    }

    const effectiveOffset = resolvedStat.size < safeOffset ? 0 : safeOffset;
    const maxRead = Math.min(512 * 1024, Math.max(0, resolvedStat.size - effectiveOffset));
    if (maxRead === 0) {
      return { events: [], nextByteOffset: effectiveOffset };
    }
    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    const fh = await fs.promises.open(resolvedLocalFile, openFlags);
    try {
      const buf = Buffer.alloc(maxRead);
      const { bytesRead } = await fh.read(buf, 0, maxRead, effectiveOffset);
      return parseOpenUrlJsonlSlice(buf.subarray(0, bytesRead), effectiveOffset);
    } finally {
      await fh.close();
    }
  }

  private teardownGuestOpenUrlWatcherForProfile(profileId: string): void {
    const dispose = this.guestOpenUrlWatchers.get(profileId);
    if (!dispose) {
      return;
    }
    this.guestOpenUrlWatchers.delete(profileId);
    try {
      dispose();
    } catch {
      // Best-effort watcher cleanup
    }
  }

  public watchGuestOpenUrlEvents(
    profileId: ProfileIdOrObject,
    options: {
      fromByteOffset?: number;
      onEvent: (event: GuestOpenUrlEvent, nextByteOffset: number) => void;
    },
  ): (() => void) | null {
    const { safeProfileId, runtimeMode, profileStateDir } =
      this.resolveTargetProfileContext(profileId);
    this.teardownGuestOpenUrlWatcherForProfile(safeProfileId);

    if (!this.isLocalLimaRuntime({ runtimeMode }) || !this.autoExecLima || this.limaCommandRunner) {
      return null;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return null;
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    if (!fs.existsSync(limaHome)) {
      return null;
    }
    const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
    const safeOffset =
      typeof options.fromByteOffset === 'number' &&
      Number.isFinite(options.fromByteOffset) &&
      options.fromByteOffset > 0
        ? Math.floor(options.fromByteOffset)
        : 0;

    const pyWatchOpenUrlScript = [
      'import json, os, select, stat, sys, urllib.parse',
      'pid = sys.argv[1]',
      'cur_off = int(sys.argv[2])',
      'state_dir_arg = sys.argv[3]',
      'q_path = f"/run/claudedeck/{pid}/namespace.pid" if os.path.isdir("/run") else os.path.join(state_dir_arg, "bootstrap.env")',
      'candidates = [',
      '    os.path.join(state_dir_arg, "homes/ws/.cache/claudedeck-open-url.jsonl"),',
      '    f"/var/lib/claudedeck/{pid}/homes/ws/.cache/claudedeck-open-url.jsonl",',
      '    f"/var/lib/claudedeck/profiles/{pid}/homes/ws/.cache/claudedeck-open-url.jsonl",',
      ']',
      'cur_ino = None',
      'idle_ticks = 0',
      'while True:',
      '    target_path = None',
      '    st = None',
      '    did_read = False',
      '    for cand in candidates:',
      '        if not cand or os.path.islink(cand): continue',
      '        try:',
      '            s = os.lstat(cand)',
      '        except OSError:',
      '            continue',
      '        if not stat.S_ISREG(s.st_mode): continue',
      '        cdir = os.path.dirname(cand)',
      '        wdir = os.path.dirname(cdir)',
      '        if os.path.islink(cdir) or os.path.islink(wdir): continue',
      '        target_path = cand',
      '        st = s',
      '        break',
      '    if target_path and st is not None:',
      '        if cur_ino is not None and st.st_ino != cur_ino:',
      '            cur_off = 0',
      '        cur_ino = st.st_ino',
      '        if st.st_size < cur_off:',
      '            cur_off = 0',
      '        if st.st_size > cur_off:',
      '            try:',
      '                fd = os.open(target_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))',
      '                try:',
      '                    os.lseek(fd, cur_off, os.SEEK_SET)',
      '                    chunk = os.read(fd, 524288)',
      '                finally:',
      '                    os.close(fd)',
      '                nl = chunk.rfind(b"\\n")',
      '                if nl >= 0:',
      '                    did_read = True',
      '                    valid = chunk[:nl + 1]',
      '                    cur_off += len(valid)',
      '                    for raw_line in valid.decode("utf-8", errors="replace").split("\\n"):',
      '                        sline = raw_line.strip()',
      '                        if not sline: continue',
      '                        try:',
      '                            obj = json.loads(sline)',
      '                            if not isinstance(obj, dict): continue',
      '                            eid = obj.get("id")',
      '                            url = obj.get("url")',
      '                            src = obj.get("source")',
      '                            cat = obj.get("createdAt")',
      '                            if not (isinstance(eid, str) and eid.strip() and isinstance(url, str) and isinstance(cat, str) and cat.strip()): continue',
      '                            sp = urllib.parse.urlsplit(url.strip())',
      '                            if sp.scheme not in ("http", "https") or not sp.netloc: continue',
      '                            norm_src = src if src in ("claude-desktop", "claude-code", "xdg-open") else "xdg-open"',
      '                            print(json.dumps({"event": {"id": eid.strip()[:128], "url": url.strip(), "source": norm_src, "createdAt": cat.strip()[:64]}, "nextByteOffset": cur_off}), flush=True)',
      '                        except Exception:',
      '                            pass',
      '            except OSError:',
      '                pass',
      '    if did_read:',
      '        idle_ticks = 0',
      '    else:',
      '        idle_ticks += 1',
      '        if idle_ticks > 25:',
      '            idle_ticks = 0',
      '            if not os.path.isdir(os.path.dirname(q_path)):',
      '                sys.exit(0)',
      '    try:',
      '        readable, _, _ = select.select([sys.stdin], [], [], 0.04)',
      '        if readable and os.read(0, 64) == b"":',
      '            sys.exit(0)',
      '    except Exception:',
      '        sys.exit(0)',
    ].join('\n');

    const child = spawn(
      limactlBin,
      [
        'shell',
        '--workdir',
        '/',
        this.limaVmName,
        '--',
        'sudo',
        '-n',
        '/usr/bin/python3',
        '-u',
        '-c',
        pyWatchOpenUrlScript,
        safeProfileId,
        String(safeOffset),
        profileStateDir,
      ],
      {
        cwd: this.workRootDir,
        env: limaEnv,
        shell: false,
        stdio: ['pipe', 'pipe', 'ignore'],
        windowsHide: true,
      },
    );
    child.stdin?.on('error', () => {
      // Ignore EPIPE if watcher exits early
    });
    child.unref?.();

    let closed = false;
    let stdoutBuf = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      if (closed) return;
      stdoutBuf += chunk.toString('utf8');
      if (stdoutBuf.length > 524288 && !stdoutBuf.includes('\n')) {
        stdoutBuf = '';
        return;
      }
      while (true) {
        const nlIdx = stdoutBuf.indexOf('\n');
        if (nlIdx < 0) break;
        const line = stdoutBuf.slice(0, nlIdx).trim();
        stdoutBuf = stdoutBuf.slice(nlIdx + 1);
        if (!line) continue;
        try {
          const parsed = JSON.parse(line) as {
            event?: Record<string, unknown>;
            nextByteOffset?: unknown;
          };
          const rec = parsed.event;
          if (!rec || typeof rec !== 'object') continue;
          const validUrl = validateGuestOpenHttpUrl(rec.url);
          if (
            validUrl !== null &&
            typeof rec.id === 'string' &&
            rec.id.trim().length > 0 &&
            typeof rec.createdAt === 'string' &&
            rec.createdAt.trim().length > 0
          ) {
            const nextOff =
              typeof parsed.nextByteOffset === 'number' && Number.isFinite(parsed.nextByteOffset)
                ? Math.max(0, Math.floor(parsed.nextByteOffset))
                : 0;
            options.onEvent(
              {
                id: rec.id.trim().slice(0, 128),
                url: validUrl,
                source: normalizeGuestOpenUrlSource(rec.source),
                createdAt: rec.createdAt.trim().slice(0, 64),
              },
              nextOff,
            );
          }
        } catch {
          // Ignore malformed line
        }
      }
    });

    let exited = false;
    let killFallbackTimer: NodeJS.Timeout | null = null;
    const clearKillTimer = (): void => {
      if (killFallbackTimer !== null) {
        clearTimeout(killFallbackTimer);
        killFallbackTimer = null;
      }
    };

    child.on('error', () => {
      closed = true;
      exited = true;
      clearKillTimer();
    });
    child.on('exit', () => {
      exited = true;
      clearKillTimer();
    });
    child.on('close', () => {
      closed = true;
      exited = true;
      clearKillTimer();
      if (this.guestOpenUrlWatchers.get(safeProfileId) === dispose) {
        this.guestOpenUrlWatchers.delete(safeProfileId);
      }
    });

    const dispose = (): void => {
      if (closed) return;
      closed = true;
      if (this.guestOpenUrlWatchers.get(safeProfileId) === dispose) {
        this.guestOpenUrlWatchers.delete(safeProfileId);
      }
      try {
        child.stdin?.end();
      } catch {
        // Ignore broken stdin pipe
      }
      const wasAlreadyKilled = child.killed;
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore termination error
      }
      if (!wasAlreadyKilled && !exited && child.exitCode === null) {
        killFallbackTimer = setTimeout(() => {
          killFallbackTimer = null;
          if (!exited && child.exitCode === null) {
            try {
              child.kill('SIGKILL');
            } catch {
              // Ignore ESRCH race
            }
          }
        }, 500);
        killFallbackTimer.unref?.();
      }
    };

    this.guestOpenUrlWatchers.set(safeProfileId, dispose);
    return dispose;
  }

  private buildCleanHostHelperEnv(): Record<string, string> {
    const scratchHome = path.join(this.workRootDir, 'host-tool-scratch');
    return buildIsolatedHostToolEnv({
      scratchHomeDir: scratchHome,
      tz: 'UTC',
      posixLocale: 'en_US.UTF-8',
    });
  }

  private async execGuestOAuthDeliverHelper(params: {
    safeProfileId: string;
    runtimeMode: Profile['runtimeMode'];
    profileStateDir: string;
    active: ActiveManagedRuntime | undefined;
    subcommand: 'claude-uri' | 'http-loopback';
    targetUrl: string;
    timeoutMs: number;
  }): Promise<{ stdout: string; stderr: string; simulatedPreview: boolean }> {
    const { runtimeMode, profileStateDir, active, subcommand, targetUrl, timeoutMs } = params;

    if (runtimeMode === 'remote-vps') {
      throw new Error(
        `Fail-closed: Guest OAuth delivery (${subcommand}) requires a local VM or preview-sandbox profile and is not supported for remote-vps profiles.`,
      );
    }

    if (this.isLocalLimaRuntime({ runtimeMode })) {
      const limaCtx = await this.resolveRunningLimaExecutionContext({ assumeRunningIfActive: true });
      if (limaCtx) {
        if (limaCtx.vmStatus !== 'running') {
          throw new Error(
            `Fail-closed: Cannot execute guest OAuth delivery because Lima VM "${limaCtx.vmName}" is ${limaCtx.vmStatus}.`,
          );
        }
        const spec = buildGuestOAuthDeliverLimaCommand({
          vmName: limaCtx.vmName,
          profileStateDir,
          subcommand,
          targetUrl,
          limactlBinary: limaCtx.limactlBin,
        });
        const res = await this.execLimaSpec(spec, limaCtx.limaEnv, timeoutMs);
        return { stdout: res.stdout, stderr: res.stderr, simulatedPreview: false };
      }
    }

    const wrapperPath = `${profileStateDir.replace(/\\/g, '/').replace(/\/+$/, '')}/bin/claudedeck-oauth-deliver`;
    const cleanEnv = this.buildCleanHostHelperEnv();

    if (this.guestHelperExecRunner) {
      const isWin = process.platform === 'win32';
      const binary = isWin ? 'wsl.exe' : '/usr/bin/sudo';
      const args = isWin
        ? ['-d', 'ClaudeDeck-Debian13', '-u', 'root', '--', wrapperPath, subcommand, targetUrl]
        : ['-n', wrapperPath, subcommand, targetUrl];
      const res = await this.guestHelperExecRunner(binary, args, {
        env: cleanEnv,
        timeoutMs,
      });
      return { stdout: res.stdout, stderr: res.stderr, simulatedPreview: false };
    }

    if (runtimeMode === 'preview-sandbox') {
      if (!active || active.info.status !== 'running') {
        throw new Error(
          `Fail-closed: Cannot deliver OAuth callback because preview-sandbox profile "${params.safeProfileId}" is not running.`,
        );
      }
      return { stdout: '', stderr: '', simulatedPreview: true };
    }

    if (process.platform === 'linux') {
      await fs.promises.mkdir(path.join(this.workRootDir, 'host-tool-scratch', 'tmp'), {
        recursive: true,
        mode: 0o700,
      });
      const isRoot = typeof process.geteuid === 'function' && process.geteuid() === 0;
      const binary = isRoot ? wrapperPath : '/usr/bin/sudo';
      const args = isRoot ? [subcommand, targetUrl] : ['-n', wrapperPath, subcommand, targetUrl];
      const res = await execFileAsync(binary, args, {
        cwd: this.workRootDir,
        env: cleanEnv,
        timeout: timeoutMs,
        windowsHide: true,
      });
      return {
        stdout: String(res.stdout),
        stderr: String(res.stderr),
        simulatedPreview: false,
      };
    }

    if (process.platform === 'win32') {
      await fs.promises.mkdir(path.join(this.workRootDir, 'host-tool-scratch', 'tmp'), {
        recursive: true,
        mode: 0o700,
      });
      const res = await execFileAsync(
        'wsl.exe',
        ['-d', 'ClaudeDeck-Debian13', '-u', 'root', '--', wrapperPath, subcommand, targetUrl],
        {
          cwd: this.workRootDir,
          env: cleanEnv,
          timeout: timeoutMs,
          windowsHide: true,
        },
      );
      return {
        stdout: String(res.stdout),
        stderr: String(res.stderr),
        simulatedPreview: false,
      };
    }

    throw new Error(
      `Fail-closed: Cannot execute guest OAuth helper (${subcommand}) for profile "${params.safeProfileId}" because no active guest VM or namespace backend is available.`,
    );
  }

  public async deliverGuestClaudeProtocolUrl(
    profileId: ProfileIdOrObject,
    claudeUrl: string,
  ): Promise<DeliverGuestClaudeProtocolResult> {
    const validatedClaudeUrl = assertValidClaudeProtocolUrl(claudeUrl);
    const { safeProfileId, active, runtimeMode, profileStateDir } =
      this.resolveTargetProfileContext(profileId);

    const execRes = await this.execGuestOAuthDeliverHelper({
      safeProfileId,
      runtimeMode,
      profileStateDir,
      active,
      subcommand: 'claude-uri',
      targetUrl: validatedClaudeUrl,
      timeoutMs: 20_000,
    });

    if (execRes.simulatedPreview) {
      return {
        ok: true,
        detail: 'preview-sandbox: simulated claude:// protocol delivery.',
      };
    }

    const candidateJsonLines = execRes.stdout
      .trim()
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.startsWith('{') && line.endsWith('}'))
      .reverse();

    for (const candidateLine of candidateJsonLines) {
      try {
        const parsed = JSON.parse(candidateLine) as { ok?: unknown; detail?: unknown };
        if (typeof parsed.ok !== 'boolean') {
          continue;
        }
        const ok = parsed.ok;
        const detail =
          typeof parsed.detail === 'string' && parsed.detail.trim().length > 0
            ? parsed.detail.trim()
            : ok
              ? 'Delivered claude:// URI to guest Claude Desktop.'
              : 'Guest Claude Desktop failed to accept claude:// URI.';
        return { ok, detail };
      } catch {
        // Try earlier candidate JSON line if present
      }
    }

    return {
      ok: false,
      detail: 'Guest claude:// OAuth helper returned malformed non-JSON output.',
    };
  }

  public async relayGuestLoopbackOAuthCallback(
    profileId: ProfileIdOrObject,
    input: GuestLoopbackOAuthRelayInput,
  ): Promise<GuestLoopbackOAuthRelayResult> {
    const parsedCallback = parseAndRewriteLoopbackOAuthCallbackUrl(input?.url ?? '');
    const { relayUrl, rewrittenUrl } = parsedCallback;
    const safeTargetLabel = `${parsedCallback.callbackOrigin}${parsedCallback.pathname}`;
    const { safeProfileId, active, runtimeMode, profileStateDir } =
      this.resolveTargetProfileContext(profileId);

    const execRes = await this.execGuestOAuthDeliverHelper({
      safeProfileId,
      runtimeMode,
      profileStateDir,
      active,
      subcommand: 'http-loopback',
      targetUrl: relayUrl,
      timeoutMs: 25_000,
    });

    if (execRes.simulatedPreview) {
      return {
        ok: true,
        statusCode: 200,
        contentType: 'text/plain; charset=utf-8',
        bodyPreview: 'preview-sandbox: simulated loopback OAuth callback.',
        redirectLocation: null,
        rewrittenUrl,
        deliveredClaudeProtocol: false,
        detail: `preview-sandbox: simulated loopback OAuth callback to ${safeTargetLabel}.`,
      };
    }

    const lastJsonLine = execRes.stdout
      .trim()
      .split(/\r?\n/)
      .map((line) => line.trim())
      .reverse()
      .find((line) => line.startsWith('{') && line.endsWith('}'));

    if (!lastJsonLine) {
      throw new Error(
        `Fail-closed: Guest OAuth loopback helper returned malformed non-JSON output for ${safeTargetLabel}.`,
      );
    }

    const parsed = JSON.parse(lastJsonLine) as {
      ok?: unknown;
      statusCode?: unknown;
      contentType?: unknown;
      bodyPreview?: unknown;
      redirectLocation?: unknown;
      error?: unknown;
    };

    const statusCode =
      typeof parsed.statusCode === 'number' && Number.isFinite(parsed.statusCode)
        ? Math.floor(parsed.statusCode)
        : null;
    const contentType =
      typeof parsed.contentType === 'string' && parsed.contentType.trim().length > 0
        ? parsed.contentType.trim().slice(0, 256)
        : null;
    const bodyPreview =
      typeof parsed.bodyPreview === 'string' ? parsed.bodyPreview.slice(0, 4096) : '';
    const redirectLocation =
      typeof parsed.redirectLocation === 'string' && parsed.redirectLocation.trim().length > 0
        ? parsed.redirectLocation.trim()
        : null;
    const httpOk = Boolean(parsed.ok);
    const chainedClaudeProtocolUrl =
      redirectLocation && /^claude:\/\//i.test(redirectLocation) ? redirectLocation : null;

    let deliveredClaudeProtocol = false;
    let detail =
      typeof parsed.error === 'string' && parsed.error.trim().length > 0
        ? parsed.error.trim()
        : httpOk
          ? `Relayed loopback OAuth callback to ${safeTargetLabel} (HTTP ${statusCode ?? 200}).`
          : `Loopback OAuth callback to ${safeTargetLabel} returned HTTP ${statusCode ?? 'error'}.`;

    if (chainedClaudeProtocolUrl !== null) {
      try {
        const protocolResult = await this.deliverGuestClaudeProtocolUrl(
          profileId,
          chainedClaudeProtocolUrl,
        );
        deliveredClaudeProtocol = protocolResult.ok;
        detail = `${detail} Chained claude:// redirect (${protocolResult.detail}).`;
      } catch (err) {
        deliveredClaudeProtocol = false;
        const errMsg = err instanceof Error ? err.message : String(err);
        detail = `${detail} Chained claude:// redirect failed (${errMsg}).`;
      }
    }

    const ok = chainedClaudeProtocolUrl !== null ? httpOk && deliveredClaudeProtocol : httpOk;

    return {
      ok,
      statusCode,
      contentType,
      bodyPreview,
      redirectLocation,
      rewrittenUrl,
      deliveredClaudeProtocol,
      detail,
    };
  }

  private snapshotGuestPtySession(
    safeProfileId: string,
    fallbackWorkspaceUser: string | null = null,
  ): GuestTerminalSessionSnapshot {
    const existing = this.guestPtySessions.get(safeProfileId);
    if (existing && existing.running) {
      return {
        profileId: safeProfileId,
        sessionId: existing.sessionId,
        running: true,
        cols: existing.cols,
        rows: existing.rows,
        workspaceUser: existing.workspaceUser,
        bufferedOutput: existing.bufferedOutput,
      };
    }
    const active = this.runtimes.get(safeProfileId);
    const wsUser = fallbackWorkspaceUser ?? active?.info.appliedEnv.USER ?? null;
    return {
      profileId: safeProfileId,
      sessionId: null,
      running: false,
      cols: existing?.cols ?? DEFAULT_GUEST_PTY_COLS,
      rows: existing?.rows ?? DEFAULT_GUEST_PTY_ROWS,
      workspaceUser: typeof wsUser === 'string' ? wsUser : null,
      bufferedOutput: '',
    };
  }

  private teardownGuestPtyForProfile(profileId: string): void {
    const session = this.guestPtySessions.get(profileId);
    if (!session) {
      return;
    }
    this.guestPtySessions.delete(profileId);
    session.running = false;
    try {
      session.handle.close();
    } catch {
      // Ignore best-effort PTY close errors during teardown
    }
    if (!session.exitNotified) {
      session.exitNotified = true;
      try {
        session.onExit?.(null);
      } catch {
        // Never propagate subscriber callback errors during runtime teardown
      }
    }
  }

  private createPreviewSandboxPtyHandle(ctx: GuestPtySpawnContext): GuestPtyProcessHandle {
    let closed = false;
    let lineBuffer = '';
    const userLabel = ctx.workspaceUser ?? 'cd_ws_preview';
    const prompt = `\x1b[36m${userLabel}@claudedeck-preview\x1b[0m:\x1b[34m/workspace\x1b[0m$ `;

    const emit = (text: string): void => {
      if (!closed) {
        ctx.onStdout(Buffer.from(text, 'utf8'));
      }
    };

    queueMicrotask(() => {
      emit(
        `\x1b[2m[ClaudeDeck preview-sandbox isolated terminal — zero host shell access]\x1b[0m\r\n${prompt}`,
      );
    });

    return {
      writeInput: (data: Buffer): void => {
        if (closed) return;
        const text = data.toString('utf8');
        for (const ch of text) {
          if (closed) break;
          if (ch === '\x03') {
            lineBuffer = '';
            emit(`^C\r\n${prompt}`);
          } else if (ch === '\r' || ch === '\n') {
            const cmd = lineBuffer.trim();
            lineBuffer = '';
            emit('\r\n');
            if (cmd === 'exit' || cmd === 'logout') {
              closed = true;
              emit('logout\r\n');
              ctx.onExit(0);
              return;
            }
            if (cmd === 'clear') {
              emit(`\x1b[2J\x1b[H${prompt}`);
              continue;
            }
            if (cmd === 'pwd') {
              emit('/workspace\r\n');
            } else if (cmd === 'whoami') {
              emit(`${userLabel}\r\n`);
            } else if (cmd === 'claude --version' || cmd === 'claude -v') {
              emit('Claude Code (preview-sandbox simulation)\r\n');
            } else if (cmd.length > 0) {
              emit(`[preview-sandbox] simulated command: ${cmd}\r\n`);
            }
            emit(prompt);
          } else if (ch === '\x7f' || ch === '\b') {
            if (lineBuffer.length > 0) {
              lineBuffer = lineBuffer.slice(0, -1);
              emit('\b \b');
            }
          } else if (ch >= ' ' || ch === '\t') {
            lineBuffer += ch;
            emit(ch);
          }
        }
      },
      resize: (): void => {
        // No-op in preview-sandbox simulation
      },
      close: (): void => {
        if (closed) return;
        closed = true;
        ctx.onExit(null);
      },
    };
  }

  private spawnChildProcessPtyHandle(
    binary: string,
    args: readonly string[],
    spawnOptions: { cwd: string; env: Record<string, string> },
    ctx: GuestPtySpawnContext,
  ): GuestPtyProcessHandle {
    const child = spawn(binary, [...args], {
      cwd: spawnOptions.cwd,
      env: spawnOptions.env,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    let closed = false;
    let exited = false;
    let sawStdout = false;
    let stderrTail = '';
    let killFallbackTimer: NodeJS.Timeout | null = null;

    const finalizeExit = (code: number | null): void => {
      if (exited) return;
      exited = true;
      closed = true;
      if (killFallbackTimer !== null) {
        clearTimeout(killFallbackTimer);
        killFallbackTimer = null;
      }
      if (!sawStdout && code !== 0 && code !== null && stderrTail.trim().length > 0) {
        const concise = extractConciseLimaStderr(stderrTail);
        if (concise) {
          ctx.onStdout(Buffer.from(`\r\n[claudedeck-pty] ${concise}\r\n`, 'utf8'));
        }
      }
      ctx.onExit(code);
    };

    child.stdout.on('data', (chunk: Buffer) => {
      sawStdout = true;
      ctx.onStdout(chunk);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      stderrTail = `${stderrTail}${chunk.toString('utf8')}`.slice(-2048);
    });

    child.once('error', () => {
      finalizeExit(1);
    });

    child.once('close', (code) => {
      finalizeExit(typeof code === 'number' ? code : null);
    });

    return {
      writeInput: (data: Buffer): void => {
        if (closed || !child.stdin.writable || data.byteLength === 0) {
          return;
        }
        for (
          let offset = 0;
          offset < data.byteLength;
          offset += GUEST_PTY_WRITE_FRAME_CHUNK_BYTES
        ) {
          const slice = data.subarray(
            offset,
            Math.min(data.byteLength, offset + GUEST_PTY_WRITE_FRAME_CHUNK_BYTES),
          );
          const frame = `${JSON.stringify({ t: 'd', b: slice.toString('base64') })}\n`;
          child.stdin.write(frame);
        }
      },
      resize: (cols: number, rows: number): void => {
        if (closed || !child.stdin.writable) {
          return;
        }
        const frame = `${JSON.stringify({ t: 'r', c: cols, r: rows })}\n`;
        child.stdin.write(frame);
      },
      close: (): void => {
        if (closed) return;
        closed = true;
        try {
          if (child.stdin.writable) {
            child.stdin.write('{"t":"x"}\n');
            child.stdin.end();
          }
        } catch {
          // Ignore broken pipe on shutdown
        }
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore kill errors if already exited
        }
        if (!exited) {
          killFallbackTimer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {
              // Ignore
            }
          }, 1_500);
          killFallbackTimer.unref?.();
        }
      },
    };
  }

  private async spawnDefaultGuestPtyProcess(
    ctx: GuestPtySpawnContext,
    active: ActiveManagedRuntime | undefined,
  ): Promise<GuestPtyProcessHandle> {
    if (ctx.runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: Embedded local guest PTY bridge is only supported for local-vm, local-container, or preview-sandbox runtimes.',
      );
    }

    if (ctx.runtimeMode === 'preview-sandbox') {
      return this.createPreviewSandboxPtyHandle(ctx);
    }

    const limactlBin = this.resolveLimactlBinary();
    const vmName = active?.limaVmName ?? (this.autoExecLima ? this.limaVmName : null);
    if (limactlBin && vmName && this.autoExecLima) {
      const { rootDir, limaHome } = await this.resolveLimaDirectories();
      const tz = active?.info.appliedEnv.TZ || 'UTC';
      const locale = active?.info.appliedEnv.LANG || 'en_US.UTF-8';
      const limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, tz, locale);
      const spec = buildGuestPtyRelayLimaCommand({
        vmName,
        profileStateDir: ctx.profileStateDir,
        cols: ctx.cols,
        rows: ctx.rows,
        limactlBinary: limactlBin,
      });
      return this.spawnChildProcessPtyHandle(
        spec.binary,
        spec.args,
        { cwd: rootDir, env: limaEnv },
        ctx,
      );
    }

    const wrapperPath = `${ctx.profileStateDir.replace(/\\/g, '/').replace(/\/+$/, '')}/bin/claudedeck-pty-shell`;

    if (process.platform === 'linux' && fs.existsSync(wrapperPath)) {
      await fs.promises.mkdir(path.join(this.workRootDir, 'host-tool-scratch', 'tmp'), {
        recursive: true,
        mode: 0o700,
      });
      const cleanEnv = this.buildCleanHostHelperEnv();
      const isRoot = typeof process.geteuid === 'function' && process.geteuid() === 0;
      const binary = isRoot ? '/usr/bin/python3' : '/usr/bin/sudo';
      const args = isRoot
        ? [
            '-u',
            '-c',
            GUEST_PTY_RELAY_PYTHON_SCRIPT,
            String(ctx.cols),
            String(ctx.rows),
            wrapperPath,
          ]
        : [
            '-n',
            '/usr/bin/python3',
            '-u',
            '-c',
            GUEST_PTY_RELAY_PYTHON_SCRIPT,
            String(ctx.cols),
            String(ctx.rows),
            wrapperPath,
          ];
      return this.spawnChildProcessPtyHandle(
        binary,
        args,
        { cwd: this.workRootDir, env: cleanEnv },
        ctx,
      );
    }

    if (process.platform === 'win32' && detectHostRuntimeCapabilities().hasWsl) {
      await fs.promises.mkdir(path.join(this.workRootDir, 'host-tool-scratch', 'tmp'), {
        recursive: true,
        mode: 0o700,
      });
      const cleanEnv = this.buildCleanHostHelperEnv();
      return this.spawnChildProcessPtyHandle(
        'wsl.exe',
        [
          '-d',
          'ClaudeDeck-Debian13',
          '-u',
          'root',
          '--',
          '/usr/bin/python3',
          '-u',
          '-c',
          GUEST_PTY_RELAY_PYTHON_SCRIPT,
          String(ctx.cols),
          String(ctx.rows),
          wrapperPath,
        ],
        { cwd: this.workRootDir, env: cleanEnv },
        ctx,
      );
    }

    // Bundle-only dry-run mode (autoExecLima === false without hypervisor): use isolated in-memory preview shell
    if (!this.autoExecLima && active?.info.status === 'running') {
      return this.createPreviewSandboxPtyHandle(ctx);
    }

    throw new Error(
      `Fail-closed: Cannot open guest terminal PTY for profile "${ctx.profileId}" because no active guest VM or namespace backend is available.`,
    );
  }

  public async openGuestTerminalPty(
    profileId: ProfileIdOrObject,
    options?: OpenGuestTerminalPtyOptions,
  ): Promise<GuestTerminalSessionSnapshot> {
    const { safeProfileId, active, runtimeMode, profileStateDir, workspaceUser } =
      this.resolveTargetProfileContext(profileId);
    if (runtimeMode === 'remote-vps') {
      throw new Error(
        'Fail-closed: Embedded local guest PTY bridge is only supported for local-vm, local-container, or preview-sandbox runtimes.',
      );
    }
    const cols = clampGuestPtyCols(options?.cols);
    const rows = clampGuestPtyRows(options?.rows);

    const existing = this.guestPtySessions.get(safeProfileId);
    if (existing && existing.running) {
      if (options?.onData !== undefined) {
        existing.onData = options.onData;
      }
      if (options?.onExit !== undefined) {
        existing.onExit = options.onExit;
      }
      if (
        (options?.cols !== undefined && cols !== existing.cols) ||
        (options?.rows !== undefined && rows !== existing.rows)
      ) {
        existing.cols = cols;
        existing.rows = rows;
        existing.handle.resize(cols, rows);
      }
      return this.snapshotGuestPtySession(safeProfileId, workspaceUser);
    }

    if (active && active.info.status !== 'running') {
      throw new Error(
        `Fail-closed: Cannot open guest terminal PTY because profile "${safeProfileId}" runtime status is "${active.info.status}".`,
      );
    }
    if (!active && !this.ptySpawner) {
      throw new Error(
        `Fail-closed: Cannot open guest terminal PTY because profile "${safeProfileId}" runtime is not running.`,
      );
    }

    const sessionId = `pty-${crypto.randomUUID()}`;
    const decoder = new StringDecoder('utf8');
    let sessionRef: ActiveGuestPtySession | null = null;
    let prematureExitCode: number | null | undefined;
    const preChunks: string[] = [];

    const ingestDecodedText = (decoded: string): void => {
      if (!decoded) return;
      if (sessionRef) {
        sessionRef.bufferedOutput = trimUtf8StringTail(
          sessionRef.bufferedOutput + decoded,
          MAX_GUEST_PTY_BUFFER_BYTES,
        );
        try {
          sessionRef.onData?.(decoded);
        } catch {
          // Protect PTY stream loop against subscriber callback errors
        }
      } else {
        preChunks.push(decoded);
      }
    };

    const handleStdout = (chunk: Buffer | string): void => {
      const decoded = typeof chunk === 'string' ? chunk : decoder.write(chunk);
      ingestDecodedText(decoded);
    };

    const handleExit = (exitCode: number | null): void => {
      const trailing = decoder.end();
      if (trailing) {
        ingestDecodedText(trailing);
      }
      if (!sessionRef) {
        prematureExitCode = exitCode;
        return;
      }
      if (this.guestPtySessions.get(safeProfileId) === sessionRef) {
        this.guestPtySessions.delete(safeProfileId);
      }
      sessionRef.running = false;
      if (!sessionRef.exitNotified) {
        sessionRef.exitNotified = true;
        try {
          sessionRef.onExit?.(exitCode);
        } catch {
          // Ignore subscriber errors
        }
      }
    };

    const spawnCtx: GuestPtySpawnContext = {
      profileId: safeProfileId,
      sessionId,
      cols,
      rows,
      workspaceUser,
      profileStateDir,
      runtimeMode,
      onStdout: handleStdout,
      onExit: handleExit,
    };

    const spawner = this.ptySpawner;
    const handle = spawner
      ? await spawner(spawnCtx)
      : await this.spawnDefaultGuestPtyProcess(spawnCtx, active);

    const bufferedInitial = trimUtf8StringTail(preChunks.join(''), MAX_GUEST_PTY_BUFFER_BYTES);
    const createdSession: ActiveGuestPtySession = {
      profileId: safeProfileId,
      sessionId,
      running: prematureExitCode === undefined,
      cols,
      rows,
      workspaceUser,
      bufferedOutput: bufferedInitial,
      decoder,
      handle,
      onData: options?.onData,
      onExit: options?.onExit,
      exitNotified: false,
    };
    sessionRef = createdSession;

    if (bufferedInitial.length > 0) {
      try {
        createdSession.onData?.(bufferedInitial);
      } catch {
        // Ignore subscriber errors
      }
    }

    if (prematureExitCode !== undefined) {
      createdSession.exitNotified = true;
      try {
        createdSession.onExit?.(prematureExitCode);
      } catch {
        // Ignore subscriber errors
      }
      return {
        profileId: safeProfileId,
        sessionId: null,
        running: false,
        cols,
        rows,
        workspaceUser,
        bufferedOutput: bufferedInitial,
      };
    }

    this.guestPtySessions.set(safeProfileId, createdSession);
    return this.snapshotGuestPtySession(safeProfileId, workspaceUser);
  }

  public writeGuestTerminalPty(
    profileId: ProfileIdOrObject,
    data: string,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot {
    const { safeProfileId } = this.resolveTargetProfileContext(profileId);
    if (typeof data !== 'string') {
      throw new Error('Guest terminal PTY input data must be a string.');
    }
    const session = this.guestPtySessions.get(safeProfileId);
    if (!session || !session.running) {
      throw new Error(`No running guest terminal PTY session for profile "${safeProfileId}".`);
    }
    if (sessionId !== undefined && sessionId !== session.sessionId) {
      throw new Error(
        `Guest terminal PTY sessionId mismatch for profile "${safeProfileId}" (expected "${session.sessionId}").`,
      );
    }
    const encoded = Buffer.from(data, 'utf8');
    if (encoded.byteLength > MAX_GUEST_PTY_SINGLE_WRITE_BYTES) {
      throw new Error(
        `Guest terminal PTY write exceeds maximum single-write size (${MAX_GUEST_PTY_SINGLE_WRITE_BYTES} bytes).`,
      );
    }
    if (encoded.byteLength > 0) {
      session.handle.writeInput(encoded);
    }
    return this.snapshotGuestPtySession(safeProfileId);
  }

  public resizeGuestTerminalPty(
    profileId: ProfileIdOrObject,
    cols: number,
    rows: number,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot {
    const { safeProfileId, workspaceUser } = this.resolveTargetProfileContext(profileId);
    const safeCols = clampGuestPtyCols(cols);
    const safeRows = clampGuestPtyRows(rows);
    const session = this.guestPtySessions.get(safeProfileId);
    if (!session || !session.running) {
      return {
        profileId: safeProfileId,
        sessionId: null,
        running: false,
        cols: safeCols,
        rows: safeRows,
        workspaceUser,
        bufferedOutput: '',
      };
    }
    if (sessionId !== undefined && sessionId !== session.sessionId) {
      throw new Error(
        `Guest terminal PTY sessionId mismatch for profile "${safeProfileId}" (expected "${session.sessionId}").`,
      );
    }
    session.cols = safeCols;
    session.rows = safeRows;
    session.handle.resize(safeCols, safeRows);
    return this.snapshotGuestPtySession(safeProfileId);
  }

  public closeGuestTerminalPty(
    profileId: ProfileIdOrObject,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot {
    const { safeProfileId, workspaceUser } = this.resolveTargetProfileContext(profileId);
    const session = this.guestPtySessions.get(safeProfileId);
    if (!session) {
      return this.snapshotGuestPtySession(safeProfileId, workspaceUser);
    }
    if (sessionId !== undefined && session.running && sessionId !== session.sessionId) {
      return this.snapshotGuestPtySession(safeProfileId, workspaceUser);
    }
    const lastCols = session.cols;
    const lastRows = session.rows;
    this.teardownGuestPtyForProfile(safeProfileId);
    return {
      profileId: safeProfileId,
      sessionId: null,
      running: false,
      cols: lastCols,
      rows: lastRows,
      workspaceUser,
      bufferedOutput: '',
    };
  }

  public getGuestTerminalPtyStatus(
    profileId: ProfileIdOrObject,
  ): GuestTerminalSessionSnapshot {
    const { safeProfileId, workspaceUser } = this.resolveTargetProfileContext(profileId);
    return this.snapshotGuestPtySession(safeProfileId, workspaceUser);
  }
}

export { ProfileRuntimeManager as RuntimeManager };
