import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildIsolatedHostToolEnv,
  isValidIanaTimezone,
  validateAuthorizedMount,
  type AuthorizedMount,
  type EgressCheckResult,
  type Profile,
  type ProfileDiagnosticsReport,
  type RuntimeInstanceInfo,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import { JailedProjectBridge, TunnelClient } from '@claudedeck/tunnel';
import {
  materializeProfileBundle,
  type BuildChromiumArgsFn,
  type MaterializedProfileBundle,
} from './bundle-generator.js';
import { PreflightGateError, runProfilePreflightGate } from './preflight.js';

const execFileAsync = promisify(execFile);

export type SecretLookupFn = (
  secretId: string,
) => Promise<string | null | undefined> | string | null | undefined;

export interface ProfileRuntimeManagerOptions {
  workRootDir: string;
  verifyEgress: (profile: Profile) => Promise<EgressCheckResult>;
  buildChromiumArgs?: BuildChromiumArgsFn;
  secretLookup?: SecretLookupFn;
  resolveSecret?: SecretLookupFn;
  autoExecLima?: boolean;
  proxyGatewayIp?: string;
  hostHomeDir?: string;
  hostUsername?: string;
}

interface ActiveManagedRuntime {
  info: RuntimeInstanceInfo;
  bundle: MaterializedProfileBundle | null;
  bridge: JailedProjectBridge | null;
  tunnelClient: TunnelClient | null;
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
  private readonly proxyGatewayIp?: string;
  private readonly hostHomeDir: string;
  private readonly hostUsername?: string;

  private readonly runtimes = new Map<string, ActiveManagedRuntime>();
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();

  constructor(options: ProfileRuntimeManagerOptions) {
    if (!options.workRootDir || options.workRootDir.trim() === '') {
      throw new Error('ProfileRuntimeManager requires a non-empty workRootDir.');
    }
    this.workRootDir = path.resolve(options.workRootDir);
    this.verifyEgress = options.verifyEgress;
    this.buildChromiumArgs = options.buildChromiumArgs;
    this.secretLookup = options.secretLookup ?? options.resolveSecret;
    this.autoExecLima = options.autoExecLima ?? false;
    this.proxyGatewayIp = options.proxyGatewayIp;
    this.hostHomeDir = options.hostHomeDir ?? os.homedir();
    this.hostUsername = options.hostUsername ?? getSafeHostUsername();
  }

  public async start(
    profile: Profile,
    secretLookup?: SecretLookupFn,
  ): Promise<RuntimeInstanceInfo> {
    // Cleanly tear down any prior active session for this profile before starting fresh
    if (this.runtimes.has(profile.id)) {
      await this.stop(profile.id);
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
    const bundle = await materializeProfileBundle(
      this.workRootDir,
      canonicalProfile,
      preflight.alignedGeo,
      preflight.guestEnv,
      {
        proxyGatewayIp: this.proxyGatewayIp,
        hostHomeDir: this.hostHomeDir,
        buildChromiumArgs: this.buildChromiumArgs,
      },
    );

    const bridgeScratchDir = path.join(bundle.bundleDir, 'bridge-scratch-home');
    const bridge = new JailedProjectBridge({
      authorizedMounts: preflight.validatedMounts,
      scratchToolDir: bridgeScratchDir,
      allowExec: false,
      alignedTz: preflight.alignedGeo.tz,
      alignedLocale: preflight.alignedGeo.posixLocale,
    });

    let tunnelClient: TunnelClient | null = null;
    let tunnelConnected = false;
    let vncEndpoint: string | null = null;
    let defaultSurface: WorkbenchSurface = 'claude-desktop';

    if (profile.runtimeMode === 'remote-vps') {
      const remoteCfg = profile.remoteVps!;
      const client = new TunnelClient({
        endpointUrl: remoteCfg.endpointUrl,
        pinnedCertSha256: remoteCfg.pinnedCertSha256,
        token: resolvedRemoteToken!,
        sessionId: profile.id,
        bridge,
      });

      await client.connect();
      await client.ping();
      tunnelClient = client;
      tunnelConnected = true;
      defaultSurface = 'claude-code';
    } else if (
      profile.runtimeMode === 'local-container' ||
      profile.runtimeMode === 'local-vm'
    ) {
      const limactlBin = detectLimactlBinary();
      if (limactlBin && this.autoExecLima) {
        const limaScratch = path.join(bundle.bundleDir, 'lima-scratch-home');
        await fs.promises.mkdir(path.join(limaScratch, 'tmp'), {
          recursive: true,
          mode: 0o700,
        });
        const limaEnv = buildIsolatedHostToolEnv({
          scratchHomeDir: limaScratch,
          tz: preflight.alignedGeo.tz,
          posixLocale: preflight.alignedGeo.posixLocale,
        });
        assertZeroHostEnvLeak(limaEnv, {
          hostHomeDir: this.hostHomeDir,
          hostUsername: this.hostUsername,
        });

        await execFileAsync(limactlBin, ['validate', bundle.limaYamlPath], {
          cwd: bundle.bundleDir,
          env: limaEnv,
          shell: false,
          timeout: 15_000,
          windowsHide: true,
        });
        vncEndpoint = `vnc://127.0.0.1:${bundle.vncPort}`;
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
    });

    return cloneRuntimeInfo(info);
  }

  public async stop(profileId: string): Promise<RuntimeInstanceInfo> {
    const existing = this.runtimes.get(profileId);
    if (existing?.tunnelClient) {
      try {
        await existing.tunnelClient.close();
      } finally {
        existing.tunnelClient = null;
      }
    }

    const stoppedInfo: RuntimeInstanceInfo = existing
      ? {
          ...existing.info,
          status: 'stopped',
          activeSurfaces: [],
          vncEndpoint: null,
          codeSessionId: null,
          tunnelConnected: false,
          startedAt: null,
        }
      : {
          profileId,
          status: 'stopped',
          runtimeMode: 'local-container',
          activeSurfaces: [],
          vncEndpoint: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };

    this.runtimes.set(profileId, {
      info: stoppedInfo,
      bundle: existing?.bundle ?? null,
      bridge: null,
      tunnelClient: null,
    });

    return cloneRuntimeInfo(stoppedInfo);
  }

  public async openSurface(
    profileId: string,
    surface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo> {
    const parsedSurface = WorkbenchSurfaceSchema.parse(surface);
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

    return cloneRuntimeInfo(active.info);
  }

  public getStatus(profileId: string): RuntimeInstanceInfo | null {
    const active = this.runtimes.get(profileId);
    if (!active) return null;
    return cloneRuntimeInfo(active.info);
  }

  public getProjectBridge(profileId: string): JailedProjectBridge | null {
    const active = this.runtimes.get(profileId);
    if (!active || active.info.status !== 'running') return null;
    return active.bridge;
  }

  public getLastEgress(profileId: string): EgressCheckResult | null {
    return this.lastEgressByProfile.get(profileId) ?? null;
  }

  public removeProfileArtifacts(profileId: string): void {
    if (!profileId || !/^[a-zA-Z0-9_-]{1,128}$/.test(profileId)) {
      throw new Error(`Invalid profileId "${profileId}" for runtime artifact cleanup.`);
    }
    const runtimesRoot = path.resolve(this.workRootDir, 'runtimes');
    const targetDir = path.resolve(runtimesRoot, profileId);
    if (path.dirname(targetDir) !== runtimesRoot) {
      throw new Error(`Refusing out-of-bounds artifact removal for "${profileId}".`);
    }

    fs.rmSync(targetDir, { recursive: true, force: true });

    const existing = this.runtimes.get(profileId);
    if (existing && existing.info.status !== 'running') {
      this.runtimes.delete(profileId);
    }
    if (!existing || existing.info.status !== 'running') {
      this.lastEgressByProfile.delete(profileId);
    }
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
    const runtimeInfo = managed ? cloneRuntimeInfo(managed.info) : null;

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

    // Check 2: Proxy Exit TZ & English Locale Alignment
    const resolvedTz =
      runtimeInfo?.appliedEnv.TZ ??
      effectiveEgress?.timezone ??
      profile.geo.resolvedTimezone ??
      '';
    const resolvedLocale =
      runtimeInfo?.appliedEnv.LANG ??
      effectiveEgress?.alignedLocale ??
      profile.geo.resolvedLocale;
    const tzValid = Boolean(resolvedTz && isValidIanaTimezone(resolvedTz));
    const localeValid = /^en_[A-Z]{2}\.UTF-8$/.test(resolvedLocale);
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
    if (runtimeInfo && Object.keys(runtimeInfo.appliedEnv).length > 0) {
      try {
        assertZeroHostEnvLeak(runtimeInfo.appliedEnv, {
          hostHomeDir: this.hostHomeDir,
          hostUsername: this.hostUsername,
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
      runtimeReadyPassed = Boolean(profile.remoteVps) && (runtimeInfo ? runtimeInfo.tunnelConnected : true);
      runtimeReadyDetail = runtimeInfo?.tunnelConnected
        ? `Connected to remote VPS ${profile.remoteVps?.endpointUrl ?? ''} with SHA-256 certificate pin verified.`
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
          label: 'Proxy Exit Timezone & en_US.UTF-8 Lock',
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
