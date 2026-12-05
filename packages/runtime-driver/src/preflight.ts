import os from 'node:os';
import {
  EnvIsolationError,
  GeoAlignmentError,
  MountSecurityError,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  resolveAlignedGeoLocale,
  validateAuthorizedMount,
  type AlignedGeoLocale,
  type AuthorizedMount,
  type EgressCheckResult,
  type Profile,
} from '@claudedeck/shared';
import { deriveProfileNetworkAllocation } from './bundle-generator.js';

export type PreflightFailureCode =
  | 'MISSING_PROXY_TARGET'
  | 'EGRESS_FAILED'
  | 'COUNTRY_MISMATCH'
  | 'GEO_ALIGNMENT_FAILED'
  | 'MOUNT_VALIDATION_FAILED'
  | 'ENV_LEAK_DETECTED'
  | 'REMOTE_VPS_CONFIG_MISSING'
  | 'REMOTE_VPS_SECRET_MISSING';

export class PreflightGateError extends Error {
  public readonly code: PreflightFailureCode;

  constructor(code: PreflightFailureCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'PreflightGateError';
    this.code = code;
  }
}

export interface PreflightGateDeps {
  verifyEgress: (profile: Profile) => Promise<EgressCheckResult>;
  proxyGatewayIp?: string;
  hostHomeDir?: string;
  hostUsername?: string;
}

export interface PreflightGateResult {
  egress: EgressCheckResult;
  alignedGeo: AlignedGeoLocale;
  validatedMounts: AuthorizedMount[];
  guestEnv: Record<string, string>;
}

function getSafeHostUsername(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

/**
 * Mandatory fail-closed security gate executed BEFORE any VM, container, browser,
 * Claude Desktop, Claude Code CLI, or remote tunnel session starts:
 * 1. Verifies `profile.proxy.targetId` is assigned (refuses direct internet launch).
 * 2. Executes live `verifyEgress(profile)` — aborts if `!egress.ok` or country mismatches.
 * 3. Locks `TZ` to verified exit node IANA timezone and `LANG`/`LC_ALL` to `en_US.UTF-8`
 *    (or country-matched English UTF-8 locale, or `zh_CN.UTF-8` strictly via explicit user opt-in).
 * 4. Re-validates every mount in `profile.authorizedMounts` via `validateAuthorizedMount`
 *    to defeat post-creation symlink swaps, `$HOME` mounts, or dot-directory leaks.
 * 5. Constructs clean-room guest env via `buildIsolatedGuestEnv` and runs `assertZeroHostEnvLeak`.
 */
export async function runProfilePreflightGate(
  profile: Profile,
  deps: PreflightGateDeps,
): Promise<PreflightGateResult> {
  if (!profile.proxy.targetId || profile.proxy.targetId.trim() === '') {
    throw new PreflightGateError(
      'MISSING_PROXY_TARGET',
      `Fail-closed: Profile "${profile.name}" has no assigned proxy node or chain (proxy.targetId is null). Direct network access is forbidden.`,
    );
  }

  let egress: EgressCheckResult;
  try {
    egress = await deps.verifyEgress(profile);
  } catch (err) {
    throw new PreflightGateError(
      'EGRESS_FAILED',
      `Fail-closed: Proxy egress verification threw an error (${err instanceof Error ? err.message : String(err)}). Aborting launch with zero direct fallback.`,
      { cause: err },
    );
  }

  if (!egress.ok || !egress.exitIp || egress.exitIp.trim() === '') {
    throw new PreflightGateError(
      'EGRESS_FAILED',
      `Fail-closed: Proxy egress verification failed (${egress.error ?? 'no exit IP returned'}). Aborting launch with zero direct fallback.`,
    );
  }

  if (profile.proxy.expectedCountryCode) {
    const actualCountry = egress.countryCode?.trim().toUpperCase() ?? '';
    const expectedCountry = profile.proxy.expectedCountryCode.trim().toUpperCase();
    if (actualCountry !== expectedCountry) {
      throw new PreflightGateError(
        'COUNTRY_MISMATCH',
        `Fail-closed: Proxy exit country "${actualCountry || 'unknown'}" does not match expected country "${expectedCountry}".`,
      );
    }
  }

  let alignedGeo: AlignedGeoLocale;
  try {
    alignedGeo = resolveAlignedGeoLocale(
      {
        timezone: egress.timezone,
        countryCode: egress.countryCode,
      },
      profile.geo.localeMode,
    );
  } catch (err) {
    if (err instanceof GeoAlignmentError) {
      throw new PreflightGateError('GEO_ALIGNMENT_FAILED', err.message, { cause: err });
    }
    throw new PreflightGateError(
      'GEO_ALIGNMENT_FAILED',
      `Failed to align proxy timezone/locale: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  const hostHomeDir = deps.hostHomeDir ?? os.homedir();
  const validatedMounts: AuthorizedMount[] = [];
  for (const mount of profile.authorizedMounts) {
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
    } catch (err) {
      if (err instanceof MountSecurityError) {
        throw new PreflightGateError('MOUNT_VALIDATION_FAILED', err.message, { cause: err });
      }
      throw new PreflightGateError(
        'MOUNT_VALIDATION_FAILED',
        `Mount validation failed for "${mount.guestAlias}": ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  const { proxyGatewayIp } = deriveProfileNetworkAllocation(
    profile.proxy.dedicatedMixedPort,
    deps.proxyGatewayIp,
  );
  let guestEnv: Record<string, string>;
  try {
    guestEnv = buildIsolatedGuestEnv({
      tz: alignedGeo.tz,
      posixLocale: alignedGeo.posixLocale,
      localeMode: profile.geo.localeMode,
      workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
      workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
      proxyHost: proxyGatewayIp,
      proxyPort: profile.proxy.dedicatedMixedPort,
      proxyScheme: 'socks5h',
    });

    assertZeroHostEnvLeak(guestEnv, {
      hostHomeDir,
      hostUsername: deps.hostUsername ?? getSafeHostUsername(),
      localeMode: profile.geo.localeMode,
    });
  } catch (err) {
    if (err instanceof EnvIsolationError) {
      throw new PreflightGateError('ENV_LEAK_DETECTED', err.message, { cause: err });
    }
    throw new PreflightGateError(
      'ENV_LEAK_DETECTED',
      `Environment isolation check failed: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  return {
    egress,
    alignedGeo,
    validatedMounts,
    guestEnv,
  };
}
