import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import {
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildIsolatedHostToolEnv,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  validateAuthorizedMount,
  type AuthorizedMount,
  type EgressCheckResult,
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
  materializeProfileBundle,
  type BuildChromiumArgsFn,
  type MaterializedProfileBundle,
} from './bundle-generator.js';
import {
  buildReadVncAuthSecretCommand,
  buildStageBundleToLimaCommand,
  buildStartProfileNamespaceCommand,
  buildStopProfileNamespaceCommand,
  type HostCommandSpec,
} from './platform-drivers.js';
import { PreflightGateError, runProfilePreflightGate } from './preflight.js';

const execFileAsync = promisify(execFile);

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

export interface ProfileRuntimeManagerOptions {
  workRootDir: string;
  verifyEgress: (profile: Profile) => Promise<EgressCheckResult>;
  buildChromiumArgs?: BuildChromiumArgsFn;
  secretLookup?: SecretLookupFn;
  resolveSecret?: SecretLookupFn;
  autoExecLima?: boolean;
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
  /** Optional byte ceiling for hot-staging a brand-new host mount via `limactl copy -r` when a sibling VM profile is running (default: 500 MiB). */
  maxHotStageMountBytes?: number;
  /** Explicitly enable/disable Lima guest state cleanup in `removeProfileArtifacts`. */
  enableLimaGuestCleanup?: boolean;
}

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
  validatedMounts: AuthorizedMount[];
}

interface LimaMountSpec {
  location: string;
  mountPoint: string;
  writable: boolean;
}

const DEFAULT_LIMA_VM_NAME = 'claudedeck-base';
const LIMA_HOST_PROXY_UPSTREAM = '192.168.5.2';
const DEFAULT_MAX_HOT_STAGE_MOUNT_BYTES = 500 * 1024 * 1024;
const SAFE_UUID_LIKE_PROFILE_ID_REGEX = /^[0-9a-fA-F-]{8,64}$/;

const DEBIAN_13_PINNED_ARM64_IMAGE = {
  location:
    'https://cloud.debian.org/images/cloud/trixie/20261103-2651/debian-13-genericcloud-arm64-20261103-2651.qcow2',
  arch: 'aarch64',
  digest:
    'sha512:5d3ecec46fd29605db4084388a1e2eb82fd19a80202898f962840ea73793261de721e505e3877c829ae86c37fdd2f6c205b0b3b1337a89d0d4b98d9081adc0c2',
  variant: 'genericcloud',
} as const;

const DEBIAN_13_PINNED_AMD64_IMAGE = {
  location:
    'https://cloud.debian.org/images/cloud/trixie/20261103-2651/debian-13-genericcloud-amd64-20261103-2651.qcow2',
  arch: 'x86_64',
  digest:
    'sha512:d25999de0770d4cde1be72c299ba3ad94eac7ea8fd4d18f8cc86c69df69337e2e8a91d64465a9bfd8f2a78c566fcbcb0842eacc91c09efdef72d719d9f13b535',
  variant: 'genericcloud',
} as const;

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
}

export function detectLimactlBinary(options: DetectLimactlBinaryOptions = {}): string | null {
  const targetPlatform = options.platform ?? process.platform;
  const searchPaths =
    options.searchPaths ??
    (targetPlatform === 'win32' ? WINDOWS_LIMACTL_SEARCH_PATHS : UNIX_LIMACTL_SEARCH_PATHS);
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
  private readonly maxHotStageMountBytes: number;
  private readonly enableLimaGuestCleanup?: boolean;

  private readonly runtimes = new Map<string, ActiveManagedRuntime>();
  private readonly inFlightLimaStarts = new Map<
    string,
    { vmName: string; mounts: readonly AuthorizedMount[] }
  >();
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();
  private readonly profileMutexes = new Map<string, Promise<void>>();
  private limaLifecycleMutex: Promise<void> = Promise.resolve();

  constructor(options: ProfileRuntimeManagerOptions) {
    if (!options.workRootDir || options.workRootDir.trim() === '') {
      throw new Error('ProfileRuntimeManager requires a non-empty workRootDir.');
    }
    this.workRootDir = path.resolve(options.workRootDir);
    this.verifyEgress = options.verifyEgress;
    this.buildChromiumArgs = options.buildChromiumArgs;
    this.secretLookup = options.secretLookup ?? options.resolveSecret;
    this.autoExecLima = options.autoExecLima ?? false;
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
    this.maxHotStageMountBytes = Math.max(
      1024,
      options.maxHotStageMountBytes ?? DEFAULT_MAX_HOT_STAGE_MOUNT_BYTES,
    );
    this.enableLimaGuestCleanup = options.enableLimaGuestCleanup;
  }

  private resolveLimactlBinary(): string | null {
    if (this.limactlBinaryOverride !== undefined) {
      return this.limactlBinaryOverride;
    }
    return detectLimactlBinary();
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
      rootDir = path.join(os.tmpdir(), 'claudedeck-lima-home');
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
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async resolveLimaDirectories(): Promise<{
    rootDir: string;
    limaHome: string;
    tmpDir: string;
  }> {
    const { rootDir, limaHome, tmpDir } = this.peekLimaDirectories();
    await fs.promises.mkdir(limaHome, { recursive: true, mode: 0o700 });
    await fs.promises.mkdir(tmpDir, { recursive: true, mode: 0o700 });
    await fs.promises.chmod(rootDir, 0o700);
    await fs.promises.chmod(limaHome, 0o700);
    await fs.promises.chmod(tmpDir, 0o700);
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
    const baseEnv = buildIsolatedHostToolEnv({
      scratchHomeDir: rootDir,
      tz,
      posixLocale: safeLocale,
    });
    const limaEnv: Record<string, string> = {
      ...baseEnv,
      LIMA_HOME: limaHome,
    };
    assertZeroHostEnvLeak(limaEnv, {
      hostHomeDir: this.hostHomeDir,
      hostUsername: this.hostUsername,
    });
    return limaEnv;
  }

  private async execLimaRaw(
    binary: string,
    args: readonly string[],
    env: Record<string, string>,
    timeoutMs: number,
  ): Promise<{ stdout: string; stderr: string }> {
    if (this.limaCommandRunner) {
      return await this.limaCommandRunner(binary, args, { env, timeoutMs });
    }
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
  ): Promise<{
    mountsToHotStage: AuthorizedMount[];
    sharedBindSources: Map<string, string>;
  }> {
    const mountsToHotStage: AuthorizedMount[] = [];
    const sharedBindSources = new Map<string, string>();

    await this.runExclusiveLimaLifecycle(async () => {
      const desiredMounts = this.collectActiveLimaMounts(
        profileId,
        profileValidatedMounts,
        allConfiguredMounts,
      );
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 20_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      const existingStatus = statuses.get(vmName);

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

        if (fs.existsSync(instanceYamlPath)) {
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
      if (this.guestScriptsDir) {
        const netnsScriptHost = path.join(this.guestScriptsDir, 'profile-netns-init.sh');
        const installScriptHost = path.join(this.guestScriptsDir, 'install-claude-guest.sh');
        if (fs.existsSync(netnsScriptHost) && fs.existsSync(installScriptHost)) {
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
        }
      }

      // Verify guest runtime binaries are provisioned; auto-provision once if missing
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
          'if command -v Xvnc >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && command -v socat >/dev/null 2>&1 && command -v vncpasswd >/dev/null 2>&1 && (command -v claude-desktop >/dev/null 2>&1 || [[ -f /etc/claude-vm/guest-provisioned ]]); then echo READY; else echo MISSING; fi',
        ],
        limaEnv,
        20_000,
      );

      if (String(probeRes.stdout).trim() !== 'READY') {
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
          ],
          limaEnv,
          600_000,
        );
      }

      this.inFlightLimaStarts.set(profileId, {
        vmName,
        mounts: profileValidatedMounts,
      });
    });

    return { mountsToHotStage, sharedBindSources };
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
    const limactlBin = this.resolveLimactlBinary();
    const useLimaHypervisor =
      (profile.runtimeMode === 'local-container' || profile.runtimeMode === 'local-vm') &&
      Boolean(limactlBin && this.autoExecLima);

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
      } else if (
        profile.runtimeMode === 'local-container' ||
        profile.runtimeMode === 'local-vm'
      ) {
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

          const { mountsToHotStage, sharedBindSources } = await this.ensureLimaBaseVmReady(
            limactlBin,
            limaEnv,
            rootDir,
            limaHome,
            this.limaVmName,
            profile.id,
            preflight.validatedMounts,
            startOptions?.allConfiguredMounts,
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
          await this.execLimaSpec(startSpec, limaEnv, 45_000);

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
          claudeCodeLaunchCmd = `LIMA_HOME=${limaHome} ${limactlBin} shell --workdir / ${this.limaVmName} -- sudo -n ${bundle.profileStateDir}/bin/claudedeck-code-shell`;
        }

        if (this.vncTargetPortOverride) {
          const overriddenPort = this.vncTargetPortOverride(canonicalProfile, bundle);
          if (overriddenPort !== null) {
            vncTargetPort = overriddenPort;
            vncEndpoint = `vnc://127.0.0.1:${overriddenPort}`;
          }
        }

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
        validatedMounts: preflight.validatedMounts,
      });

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

  public async stop(profileId: string): Promise<RuntimeInstanceInfo> {
    return this.runExclusiveForProfile(profileId, () => this.stopUnlocked(profileId));
  }

  private async stopUnlocked(profileId: string): Promise<RuntimeInstanceInfo> {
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

    if (existing?.limaVmName) {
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
          stopError ??= err;
          limaStopFailed = true;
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
      validatedMounts: [],
    });

    return cloneRuntimeInfo(stoppedInfo);
  }

  public async stopAll(): Promise<void> {
    const profileIds = Array.from(
      new Set([...this.runtimes.keys(), ...this.profileMutexes.keys()]),
    );
    const errors: unknown[] = [];

    for (const profileId of profileIds) {
      try {
        await this.stop(profileId);
      } catch (err) {
        errors.push(err);
      }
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
    if (!profileId || !/^[a-zA-Z0-9_-]{1,128}$/.test(profileId)) {
      throw new Error(`Invalid profileId "${profileId}" for Lima guest state purge.`);
    }
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir)) {
      return;
    }
    const limactlBin = this.resolveLimactlBinary();
    if (!limactlBin) {
      return;
    }

    let limaEnv: Record<string, string>;
    try {
      limaEnv = this.buildCleanLimaEnv(rootDir, limaHome, 'UTC', 'en_US.UTF-8');
    } catch {
      return;
    }

    try {
      const listRes = await this.execLimaRaw(limactlBin, ['list', '--json'], limaEnv, 15_000);
      const statuses = parseLimaListStatuses(String(listRes.stdout));
      if (statuses.get(this.limaVmName) !== 'Running') {
        return;
      }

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
          ].join('\n'),
          '--',
          profileId,
          netnsName,
          vethHost,
        ],
        limaEnv,
        30_000,
      );
    } catch {
      // Best-effort guest purge so host artifact removal still completes cleanly if Lima is busy/unreachable
    }
  }

  /**
   * Opt-in cold-start sweep for tearing down orphaned `/run/claudedeck/<profileId>` namespaces
   * left behind inside a running `claudedeck-base` VM after an unclean host crash, while preserving
   * any profile IDs currently running or passed in `preserveProfileIds`.
   */
  public async cleanupColdStartOrphans(
    preserveProfileIds: readonly string[] = [],
  ): Promise<string[]> {
    const { rootDir, limaHome } = this.peekLimaDirectories();
    const vmInstanceDir = path.join(limaHome, this.limaVmName);
    if (!fs.existsSync(vmInstanceDir)) {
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
    return cleaned;
  }

  public async removeProfileArtifacts(profileId: string): Promise<void> {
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

      if (this.shouldPurgeLimaGuestState()) {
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
}
