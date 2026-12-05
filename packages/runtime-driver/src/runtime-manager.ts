import { execFile } from 'node:child_process';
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

function waitForLocalTcpPort(host: string, port: number, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = (): void => {
      const sock = net.createConnection({ host, port });
      let settled = false;
      const done = (ok: boolean, reason?: string): void => {
        if (settled) return;
        settled = true;
        sock.removeAllListeners();
        sock.destroy();
        if (ok) {
          resolve();
          return;
        }
        if (Date.now() >= deadline) {
          reject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for VNC endpoint ${host}:${port} (${reason ?? 'unreachable'}).`,
            ),
          );
          return;
        }
        setTimeout(attempt, 250);
      };

      sock.setTimeout(1_000, () => done(false, 'connect timeout'));
      sock.once('connect', () => done(true));
      sock.once('error', (err) => done(false, err.message));
    };
    attempt();
  });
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

const LIMACTL_SEARCH_PATHS = [
  '/opt/homebrew/bin/limactl',
  '/usr/local/bin/limactl',
  '/usr/bin/limactl',
];

export function detectLimactlBinary(): string | null {
  for (const candidate of LIMACTL_SEARCH_PATHS) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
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

  private readonly runtimes = new Map<string, ActiveManagedRuntime>();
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
    let rootDir: string;
    if (this.limaHomeDirOverride && this.limaHomeDirOverride.trim().length > 0) {
      rootDir = path.resolve(this.limaHomeDirOverride);
    } else if (process.platform === 'darwin') {
      const uid = typeof process.getuid === 'function' ? String(process.getuid()) : 'user';
      rootDir = `/Users/Shared/.claude-vm-lima-${uid}`;
    } else {
      rootDir = path.join(os.tmpdir(), 'claudedeck-lima-home');
    }
    const limaHome = path.join(rootDir, 'lima');
    const tmpDir = path.join(rootDir, 'tmp');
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

  private async execLimaSpec(
    spec: HostCommandSpec,
    env: Record<string, string>,
    timeoutMs: number,
  ): Promise<{ stdout: string; stderr: string }> {
    const res = await execFileAsync(spec.binary, spec.args, {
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

  private collectActiveLimaMounts(
    startingProfileId: string,
    startingValidatedMounts: readonly AuthorizedMount[],
  ): LimaMountSpec[] {
    const byMountPoint = new Map<string, LimaMountSpec>();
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
      }
    }
    for (const m of startingValidatedMounts) {
      const mountPoint = `/var/lib/claudedeck/mounts/${startingProfileId}/${m.guestAlias}`;
      byMountPoint.set(mountPoint, {
        location: m.hostPath,
        mountPoint,
        writable: !m.readOnly,
      });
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
    desiredMounts: readonly LimaMountSpec[],
  ): Promise<void> {
    await this.runExclusiveLimaLifecycle(async () => {
      const listRes = await execFileAsync(limactlBin, ['list', '--json'], {
        env: limaEnv,
        shell: false,
        timeout: 20_000,
        windowsHide: true,
        maxBuffer: 4 * 1024 * 1024,
      });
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

        await execFileAsync(
          limactlBin,
          ['start', '--tty=false', `--name=${vmName}`, templatePath],
          {
            env: limaEnv,
            shell: false,
            timeout: 600_000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
      } else {
        const instanceYamlPath = path.join(limaHome, vmName, 'lima.yaml');
        let mountsChanged = false;
        if (fs.existsSync(instanceYamlPath)) {
          const rawYaml = await fs.promises.readFile(instanceYamlPath, 'utf8');
          const parsed = (parseYaml(rawYaml) ?? {}) as Record<string, unknown>;
          const currentMountsRaw = Array.isArray(parsed.mounts) ? parsed.mounts : [];
          const currentMounts: LimaMountSpec[] = currentMountsRaw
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

          if (normalizeLimaMountsKey(currentMounts) !== normalizeLimaMountsKey(desiredMounts)) {
            parsed.mounts = [...desiredMounts];
            const updatedYaml = stringifyYaml(parsed);
            const tmpYamlPath = `${instanceYamlPath}.${process.pid}.tmp`;
            await fs.promises.writeFile(tmpYamlPath, updatedYaml, { mode: 0o600 });
            await fs.promises.chmod(tmpYamlPath, 0o600);
            await fs.promises.rename(tmpYamlPath, instanceYamlPath);
            mountsChanged = true;
          }
        }

        if (mountsChanged && existingStatus === 'Running') {
          await execFileAsync(limactlBin, ['stop', vmName], {
            env: limaEnv,
            shell: false,
            timeout: 90_000,
            windowsHide: true,
            maxBuffer: 8 * 1024 * 1024,
          });
        }

        if (mountsChanged || existingStatus !== 'Running') {
          await execFileAsync(limactlBin, ['start', '--tty=false', vmName], {
            env: limaEnv,
            shell: false,
            timeout: 240_000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          });
        }
      }

      // Sync latest host guest scripts into /opt/claudedeck/guest inside the Lima VM
      if (this.guestScriptsDir) {
        const netnsScriptHost = path.join(this.guestScriptsDir, 'profile-netns-init.sh');
        const installScriptHost = path.join(this.guestScriptsDir, 'install-claude-guest.sh');
        if (fs.existsSync(netnsScriptHost) && fs.existsSync(installScriptHost)) {
          await execFileAsync(
            limactlBin,
            ['copy', netnsScriptHost, `${vmName}:/tmp/claudedeck-profile-netns-init.sh`],
            { env: limaEnv, shell: false, timeout: 30_000, windowsHide: true },
          );
          await execFileAsync(
            limactlBin,
            ['copy', installScriptHost, `${vmName}:/tmp/claudedeck-install-claude-guest.sh`],
            { env: limaEnv, shell: false, timeout: 30_000, windowsHide: true },
          );
          await execFileAsync(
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
                'install -d -m 0755 -o root -g root /opt/claudedeck/guest /var/lib/claudedeck',
                'install -d -m 0700 -o root -g root /var/lib/claudedeck/mounts',
                'install -m 0755 -o root -g root /tmp/claudedeck-profile-netns-init.sh /opt/claudedeck/guest/profile-netns-init.sh',
                'install -m 0755 -o root -g root /tmp/claudedeck-install-claude-guest.sh /opt/claudedeck/guest/install-claude-guest.sh',
                'rm -f /tmp/claudedeck-profile-netns-init.sh /tmp/claudedeck-install-claude-guest.sh',
              ].join('\n'),
            ],
            { env: limaEnv, shell: false, timeout: 30_000, windowsHide: true },
          );
        }
      }

      // Verify guest runtime binaries are provisioned; auto-provision once if missing
      const probeRes = await execFileAsync(
        limactlBin,
        [
          'shell',
          '--workdir',
          '/',
          vmName,
          '--',
          'bash',
          '-c',
          'if command -v Xvnc >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 && command -v socat >/dev/null 2>&1 && command -v vncpasswd >/dev/null 2>&1 && command -v claude-desktop >/dev/null 2>&1; then echo READY; else echo MISSING; fi',
        ],
        { env: limaEnv, shell: false, timeout: 20_000, windowsHide: true },
      );

      if (String(probeRes.stdout).trim() !== 'READY') {
        await execFileAsync(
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
          {
            env: limaEnv,
            shell: false,
            timeout: 600_000,
            windowsHide: true,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
      }
    });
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
    secretLookup?: SecretLookupFn,
  ): Promise<RuntimeInstanceInfo> {
    return this.runExclusiveForProfile(profile.id, () =>
      this.startUnlocked(profile, secretLookup),
    );
  }

  private async startUnlocked(
    profile: Profile,
    secretLookup?: SecretLookupFn,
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

    // 2. Materialize isolation artifacts (nftables.conf, lima-base.yaml, guest-env.json, chromium-flags.json, launch-manifest.json)
    const limactlBin = detectLimactlBinary();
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
        let vncTargetPort: number | null = null;
        if (limactlBin && this.autoExecLima) {
          const { rootDir, limaHome } = await this.resolveLimaDirectories();
          const limaEnv = this.buildCleanLimaEnv(
            rootDir,
            limaHome,
            preflight.alignedGeo.tz,
            preflight.alignedGeo.posixLocale,
          );

          const desiredMounts = this.collectActiveLimaMounts(
            profile.id,
            preflight.validatedMounts,
          );
          await this.ensureLimaBaseVmReady(
            limactlBin,
            limaEnv,
            rootDir,
            limaHome,
            this.limaVmName,
            desiredMounts,
          );

          // Clean up any leftover namespace/socat from a prior crashed session before re-staging
          const preStopSpec = buildStopProfileNamespaceCommand(
            this.limaVmName,
            profile.id,
            limactlBin,
          );
          await this.execLimaSpec(preStopSpec, limaEnv, 30_000);

          const stageSpecs = buildStageBundleToLimaCommand(
            this.limaVmName,
            bundle.bundleDir,
            profile.id,
            limactlBin,
          );
          for (const spec of stageSpecs) {
            await this.execLimaSpec(spec, limaEnv, 45_000);
          }

          const startSpec = buildStartProfileNamespaceCommand(
            this.limaVmName,
            bundle.profileStateDir,
            limactlBin,
          );
          await this.execLimaSpec(startSpec, limaEnv, 45_000);
          activeLimaVmName = this.limaVmName;

          await waitForLocalTcpPort('127.0.0.1', bundle.vncPort, 15_000);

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
    }
  }

  public async stop(profileId: string): Promise<RuntimeInstanceInfo> {
    return this.runExclusiveForProfile(profileId, () => this.stopUnlocked(profileId));
  }

  private async stopUnlocked(profileId: string): Promise<RuntimeInstanceInfo> {
    const existing = this.runtimes.get(profileId);
    let stopError: unknown = null;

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
      const limactlBin = detectLimactlBinary();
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
        }
      }
      existing.limaVmName = null;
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

    if (stopError !== null) {
      throw stopError;
    }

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
    const limactlBin = detectLimactlBinary();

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
