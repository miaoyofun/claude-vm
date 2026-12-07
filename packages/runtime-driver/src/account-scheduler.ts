import {
  AccountDispatchDecisionSchema,
  DispatchAccountInputSchema,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  type AccountDispatchDecision,
  type DispatchAccountInput,
  type Profile,
} from '@claudedeck/shared';

interface RankedAccountCandidateInternal {
  profileId: string;
  profileName: string;
  score: number;
  fiveHourUsagePercent: number;
  sevenDayUsagePercent: number;
  priority: number;
  activeSessionCount: number;
  exitIp: string | null;
  timezone: string | null;
}

function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function resolveEpochMs(now?: Date | number, fallbackMs?: number): number {
  if (typeof now === 'number' && Number.isFinite(now)) {
    return now;
  }
  if (now instanceof Date && Number.isFinite(now.getTime())) {
    return now.getTime();
  }
  if (typeof fallbackMs === 'number' && Number.isFinite(fallbackMs)) {
    return fallbackMs;
  }
  return Date.now();
}

export type SelectNextClaudeAccountInput = Partial<DispatchAccountInput> & {
  nowMs?: number;
};

/**
 * Returns the effective 5-hour rolling quota usage percentage for `profile` at `now`,
 * automatically resetting to `0` once `claudeAccount.quotaResetAt` has elapsed (`<= now`).
 */
export function getEffectiveFiveHourUsagePercent(
  profile: Profile,
  now?: Date | number,
): number {
  const nowMs = resolveEpochMs(now);
  const { quotaResetAt, fiveHourUsagePercent } = profile.claudeAccount;
  if (quotaResetAt !== null && quotaResetAt !== undefined) {
    const resetMs = Date.parse(quotaResetAt);
    if (Number.isFinite(resetMs) && resetMs <= nowMs) {
      return 0;
    }
  }
  return fiveHourUsagePercent;
}

/**
 * Computes the balanced composite load score for an eligible Claude account profile.
 * Lower score = preferred candidate.
 */
export function computeBalancedAccountLoadScore(
  profile: Profile,
  now?: Date | number,
): number {
  const nowMs = resolveEpochMs(now);
  const effectiveFiveHour = getEffectiveFiveHourUsagePercent(profile, nowMs);
  const {
    sevenDayUsagePercent,
    activeSessionCount,
    priority,
  } = profile.claudeAccount;

  const rawScore =
    effectiveFiveHour * 1.0 +
    sevenDayUsagePercent * 0.4 +
    activeSessionCount * 12 +
    (priority - 100) * 0.05;

  return Math.round(rawScore * 10_000) / 10_000;
}

function getSkipReason(
  profile: Profile,
  input: DispatchAccountInput,
  excludedIds: ReadonlySet<string>,
  nowMs: number,
): string | null {
  // 1. Caller exclusion list
  if (excludedIds.has(profile.id)) {
    return 'Excluded via excludeProfileIds';
  }

  // 2. Hard fail-closed proxy binding invariant
  if (!profile.proxy.targetId || profile.proxy.targetId.trim() === '') {
    return 'No proxy bound (fail-closed)';
  }

  // 3. Verified egress, IANA timezone, English locale lock, and expected exit country invariant
  const resolvedExitIp = profile.geo.resolvedExitIp?.trim() ?? '';
  const resolvedTimezone = profile.geo.resolvedTimezone?.trim() ?? '';
  const expectedCountry = profile.proxy.expectedCountryCode?.trim().toUpperCase() ?? '';
  const resolvedCountry = profile.geo.resolvedCountryCode?.trim().toUpperCase() ?? '';

  if (input.requireVerifiedEgress) {
    if (!resolvedExitIp || !resolvedTimezone || !isValidIanaTimezone(resolvedTimezone)) {
      return 'Proxy egress / IANA timezone not verified';
    }
  } else if (resolvedTimezone && !isValidIanaTimezone(resolvedTimezone)) {
    return 'Invalid IANA timezone';
  }

  // Locale lock is enforced unconditionally regardless of requireVerifiedEgress
  if (!isAllowedPosixLocaleForMode(profile.geo.resolvedLocale, profile.geo.localeMode)) {
    return profile.geo.localeMode === 'zh_CN'
      ? 'Locale is not locked to zh_CN.UTF-8'
      : 'Locale is not locked to en_XX.UTF-8';
  }

  if (expectedCountry) {
    if (input.requireVerifiedEgress) {
      if (resolvedCountry !== expectedCountry) {
        return 'Exit country mismatch';
      }
    } else if (resolvedCountry && resolvedCountry !== expectedCountry) {
      return 'Exit country mismatch';
    }
  }

  // 4. Auto-dispatch opt-in
  if (!profile.claudeAccount.autoDispatch) {
    return 'Auto-dispatch disabled on profile';
  }

  // 5. At least one Claude surface authorized
  if (!(profile.claudeAccount.desktopAuthorized || profile.claudeAccount.codeAuthorized)) {
    return 'Neither Claude Desktop nor Claude Code is authorized';
  }

  // 6. Active rate-limit cooldown gate
  const rawRateLimitedUntil = profile.claudeAccount.rateLimitedUntil;
  if (typeof rawRateLimitedUntil === 'string' && rawRateLimitedUntil.trim() !== '') {
    const trimmedUntil = rawRateLimitedUntil.trim();
    const rateLimitMs = Date.parse(trimmedUntil);
    if (Number.isFinite(rateLimitMs) && rateLimitMs > nowMs) {
      return `Rate-limited until ${trimmedUntil}`;
    }
  }

  // 7. Rolling 5h and weekly 7d quota guardrails
  const effectiveFiveHour = getEffectiveFiveHourUsagePercent(profile, nowMs);
  if (effectiveFiveHour >= input.maxFiveHourPercent) {
    return '5h rolling quota reached limit';
  }
  if (profile.claudeAccount.sevenDayUsagePercent >= input.maxSevenDayPercent) {
    return '7d weekly quota reached limit';
  }

  // 8. Healthy profile status
  if (profile.status === 'error') {
    return 'Profile is currently in error state';
  }
  if (profile.status === 'stopping') {
    return 'Profile is currently stopping';
  }

  return null;
}

/**
 * Selects the next eligible Claude account profile while strictly enforcing
 * fail-closed proxy, geo/timezone/locale, authorization, quota, and health invariants.
 */
export function selectNextClaudeAccount(
  profiles: readonly Profile[],
  input?: SelectNextClaudeAccountInput,
  now?: Date | number,
): AccountDispatchDecision {
  const { nowMs: inputNowMs, ...dispatchRaw } = input ?? {};
  const nowMs = resolveEpochMs(now, inputNowMs);
  const parsedInput = DispatchAccountInputSchema.parse(dispatchRaw);
  const excludedIds = new Set(parsedInput.excludeProfileIds);

  const candidates: RankedAccountCandidateInternal[] = [];
  const skippedProfiles: Array<{
    profileId: string;
    profileName: string;
    reason: string;
  }> = [];

  for (const profile of profiles) {
    const skipReason = getSkipReason(profile, parsedInput, excludedIds, nowMs);
    if (skipReason !== null) {
      skippedProfiles.push({
        profileId: profile.id,
        profileName: profile.name,
        reason: skipReason,
      });
      continue;
    }

    const effectiveFiveHour = getEffectiveFiveHourUsagePercent(profile, nowMs);
    candidates.push({
      profileId: profile.id,
      profileName: profile.name,
      score: computeBalancedAccountLoadScore(profile, nowMs),
      fiveHourUsagePercent: effectiveFiveHour,
      sevenDayUsagePercent: profile.claudeAccount.sevenDayUsagePercent,
      priority: profile.claudeAccount.priority,
      activeSessionCount: profile.claudeAccount.activeSessionCount,
      exitIp: profile.geo.resolvedExitIp ?? null,
      timezone: profile.geo.resolvedTimezone ?? null,
    });
  }

  if (parsedInput.strategy === 'balanced') {
    candidates.sort((a, b) => {
      if (a.score !== b.score) {
        return a.score - b.score;
      }
      return compareAscii(a.profileId, b.profileId);
    });
  } else {
    candidates.sort((a, b) => {
      if (a.priority !== b.priority) {
        return a.priority - b.priority;
      }
      if (a.fiveHourUsagePercent !== b.fiveHourUsagePercent) {
        return a.fiveHourUsagePercent - b.fiveHourUsagePercent;
      }
      if (a.activeSessionCount !== b.activeSessionCount) {
        return a.activeSessionCount - b.activeSessionCount;
      }
      return compareAscii(a.profileId, b.profileId);
    });
  }

  const winner = candidates[0] ?? null;

  let reason: string;
  if (winner) {
    if (parsedInput.strategy === 'balanced') {
      reason = `Selected "${winner.profileName}" via balanced load scoring (score=${winner.score}, 5h=${winner.fiveHourUsagePercent}%, 7d=${winner.sevenDayUsagePercent}%, sessions=${winner.activeSessionCount}, priority=${winner.priority}).`;
    } else {
      reason = `Selected "${winner.profileName}" via priority-order dispatch (priority=${winner.priority}, 5h=${winner.fiveHourUsagePercent}%, sessions=${winner.activeSessionCount}).`;
    }
  } else if (profiles.length === 0) {
    reason = 'No Claude profiles available for dispatch.';
  } else {
    reason = `No eligible Claude accounts available (${skippedProfiles.length} of ${profiles.length} profiles skipped by hard-invariant or quota gates).`;
  }

  const rankedCandidates = candidates.map(
    ({ activeSessionCount: _activeSessionCount, ...candidate }) => candidate,
  );

  return AccountDispatchDecisionSchema.parse({
    selectedProfileId: winner?.profileId ?? null,
    selectedProfileName: winner?.profileName ?? null,
    strategy: parsedInput.strategy,
    reason,
    rankedCandidates,
    skippedProfiles,
    decidedAt: new Date(nowMs).toISOString(),
  });
}
