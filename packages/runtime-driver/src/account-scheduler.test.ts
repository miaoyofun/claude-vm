import crypto from 'node:crypto';
import {
  AccountDispatchDecisionSchema,
  ProfileSchema,
  type ClaudeAccountMeta,
  type GeoAlignmentState,
  type Profile,
  type ProxyBinding,
} from '@claudedeck/shared';
import { describe, expect, it } from 'vitest';
import {
  computeBalancedAccountLoadScore,
  getEffectiveFiveHourUsagePercent,
  selectNextClaudeAccount,
} from './index.js';

interface TestProfileOverrides {
  id?: string;
  name?: string;
  status?: Profile['status'];
  proxy?: Partial<ProxyBinding>;
  geo?: Partial<GeoAlignmentState>;
  claudeAccount?: Partial<ClaudeAccountMeta>;
}

function createDispatchTestProfile(overrides: TestProfileOverrides = {}): Profile {
  const now = '2026-12-04T19:00:00.000Z';
  const base = ProfileSchema.parse({
    id: overrides.id ?? crypto.randomUUID(),
    name: overrides.name ?? 'Eligible US Account',
    group: 'Production',
    tags: ['claude'],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'local-container',
    fingerprint: {
      hostname: 'WS-B650M-7A2F',
      machineId: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
      hardwareUuid: crypto.randomUUID(),
      macAddress: '02:4a:8b:1c:2d:3e',
      gatewayMacAddress: '02:4a:8b:1c:2d:3f',
      smbios: {
        vendor: 'ASUS',
        productModel: 'ROG STRIX B650E-F',
        systemSerial: 'SN9A8B7C6D5E',
        boardSerial: 'MB1A2B3C4D5E',
        chassisSerial: 'CH5E4D3C2B1A',
      },
      guestUsers: {
        workspaceUser: 'dev_alex',
        workspaceHome: '/home/dev_alex',
        browserUser: 'web_alex',
        browserHome: '/home/web_alex',
      },
      audioDevice: {
        vendor: 'Focusrite',
        model: 'Scarlett 2i2 USB',
        sinkName: 'usb_scarlett_2i2',
        description: 'Focusrite Scarlett 2i2 USB Audio',
      },
      display: {
        screenWidth: 1920,
        screenHeight: 1080,
        windowWidth: 1440,
        windowHeight: 900,
        pixelRatio: 2,
      },
      browserPolicy: {
        webgl: 'native',
        canvas: 'block-readback',
        graphicsBackend: 'angle-opengl',
        extensionName: 'Viewport Sync Helper',
        extensionId: 'abcdefghijklmnopabcdefghijklmnop',
      },
      createdAt: now,
      rotatedAt: now,
    },
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: '198.51.100.42',
      resolvedCountryCode: 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS13335',
      resolvedTimezone: 'America/Los_Angeles',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt: now,
    },
    proxy: {
      mode: 'node',
      targetId: 'node-us-sjc-01',
      expectedCountryCode: 'US',
      dedicatedMixedPort: 24100,
      dedicatedDnsPort: 25100,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {
      email: 'alex@example.com',
      plan: 'Max',
      desktopAuthorized: true,
      codeAuthorized: true,
      autoDispatch: true,
      priority: 100,
      fiveHourUsagePercent: 15,
      sevenDayUsagePercent: 20,
      quotaResetAt: null,
      activeSessionCount: 0,
    },
    status: overrides.status ?? 'stopped',
    lastError: null,
    createdAt: now,
    updatedAt: now,
  });

  // Apply nested overrides AFTER schema parsing so tests can exercise malformed/corrupted
  // invariant states (e.g. non-English locale or invalid IANA timezone).
  return {
    ...base,
    status: overrides.status ?? base.status,
    proxy: {
      ...base.proxy,
      ...overrides.proxy,
    },
    geo: {
      ...base.geo,
      ...overrides.geo,
    },
    claudeAccount: {
      ...base.claudeAccount,
      ...overrides.claudeAccount,
    },
  };
}

describe('selectNextClaudeAccount', () => {
  const fixedNow = new Date('2026-12-04T20:00:00.000Z');

  it('enforces every hard-invariant gate and records exact skip reasons', () => {
    const excluded = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000001',
      name: 'Excluded Account',
    });
    const unboundProxy = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000002',
      name: 'No Proxy Account',
      proxy: { targetId: null },
    });
    const missingExitIp = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000003',
      name: 'Unverified Exit IP Account',
      geo: { resolvedExitIp: null },
    });
    const invalidTimezone = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000004',
      name: 'Invalid TZ Account',
      geo: { resolvedTimezone: '+08:00' },
    });
    const nonEnglishLocale = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000005',
      name: 'Non-English Locale Account',
      geo: { resolvedLocale: 'zh_CN.UTF-8' },
    });
    const countryMismatch = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000006',
      name: 'Country Mismatch Account',
      proxy: { expectedCountryCode: 'US' },
      geo: { resolvedCountryCode: 'DE', resolvedTimezone: 'Europe/Berlin' },
    });
    const autoDispatchOff = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000007',
      name: 'Manual Only Account',
      claudeAccount: { autoDispatch: false },
    });
    const unauthorized = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000008',
      name: 'Unauthorized Account',
      claudeAccount: { desktopAuthorized: false, codeAuthorized: false },
    });
    const exhausted5h = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000009',
      name: '5h Quota Exhausted Account',
      claudeAccount: { fiveHourUsagePercent: 90, sevenDayUsagePercent: 30 },
    });
    const exhausted7d = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000010',
      name: '7d Quota Exhausted Account',
      claudeAccount: { fiveHourUsagePercent: 20, sevenDayUsagePercent: 95 },
    });
    const errorStatus = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000011',
      name: 'Error State Account',
      status: 'error',
    });
    const eligibleCodeOnly = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000012',
      name: 'Eligible Code-Only Account',
      claudeAccount: { desktopAuthorized: false, codeAuthorized: true },
    });

    const profiles = [
      excluded,
      unboundProxy,
      missingExitIp,
      invalidTimezone,
      nonEnglishLocale,
      countryMismatch,
      autoDispatchOff,
      unauthorized,
      exhausted5h,
      exhausted7d,
      errorStatus,
      eligibleCodeOnly,
    ];

    const decision = selectNextClaudeAccount(
      profiles,
      { excludeProfileIds: [excluded.id] },
      fixedNow,
    );

    expect(AccountDispatchDecisionSchema.parse(decision)).toEqual(decision);
    expect(decision.selectedProfileId).toBe(eligibleCodeOnly.id);
    expect(decision.selectedProfileName).toBe(eligibleCodeOnly.name);
    expect(decision.strategy).toBe('balanced');
    expect(decision.decidedAt).toBe(fixedNow.toISOString());
    expect(decision.rankedCandidates).toHaveLength(1);
    expect(decision.skippedProfiles).toHaveLength(11);

    const skippedById = new Map(decision.skippedProfiles.map((s) => [s.profileId, s.reason]));
    expect(skippedById.get(excluded.id)).toMatch(/exclude/i);
    expect(skippedById.get(unboundProxy.id)).toBe('No proxy bound (fail-closed)');
    expect(skippedById.get(missingExitIp.id)).toBe('Proxy egress / IANA timezone not verified');
    expect(skippedById.get(invalidTimezone.id)).toBe('Proxy egress / IANA timezone not verified');
    expect(skippedById.get(nonEnglishLocale.id)).toBe('Locale is not locked to en_XX.UTF-8');
    expect(skippedById.get(countryMismatch.id)).toBe('Exit country mismatch');
    expect(skippedById.get(autoDispatchOff.id)).toBe('Auto-dispatch disabled on profile');
    expect(skippedById.get(unauthorized.id)).toBe(
      'Neither Claude Desktop nor Claude Code is authorized',
    );
    expect(skippedById.get(exhausted5h.id)).toBe('5h rolling quota reached limit');
    expect(skippedById.get(exhausted7d.id)).toBe('7d weekly quota reached limit');
    expect(skippedById.get(errorStatus.id)).toBe('Profile is currently in error state');
  });

  it('still blocks unbound proxy fail-closed when requireVerifiedEgress is false, while permitting unverified egress', () => {
    const unbound = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000021',
      name: 'Unbound',
      proxy: { targetId: '   ' },
      geo: { resolvedExitIp: null, resolvedTimezone: null },
    });
    const boundUnverified = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000022',
      name: 'Bound Unverified',
      proxy: { targetId: 'node-sg-01', expectedCountryCode: 'SG' },
      geo: { resolvedExitIp: null, resolvedCountryCode: null, resolvedTimezone: null },
    });

    const decision = selectNextClaudeAccount(
      [unbound, boundUnverified],
      { requireVerifiedEgress: false },
      fixedNow,
    );

    expect(decision.selectedProfileId).toBe(boundUnverified.id);
    expect(decision.rankedCandidates[0]?.exitIp).toBeNull();
    expect(decision.rankedCandidates[0]?.timezone).toBeNull();
    expect(decision.skippedProfiles).toEqual([
      {
        profileId: unbound.id,
        profileName: unbound.name,
        reason: 'No proxy bound (fail-closed)',
      },
    ]);
  });

  it('ranks candidates accurately in balanced strategy using composite load score and deterministic profile.id tie-breaking', () => {
    // Score formula: 5h * 1.0 + 7d * 0.4 + activeSessions * 12 + (priority - 100) * 0.05
    // highPriorityBusy: 40 + 20*0.4 + 2*12 + (10 - 100)*0.05 = 40 + 8 + 24 - 4.5 = 67.5
    const highPriorityBusy = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000033',
      name: 'High Priority Busy',
      claudeAccount: {
        priority: 10,
        fiveHourUsagePercent: 40,
        sevenDayUsagePercent: 20,
        activeSessionCount: 2,
      },
    });
    // tieLaterId: 20 + 25*0.4 + 0*12 + (100 - 100)*0.05 = 30
    const tieLaterId = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000032',
      name: 'Tie Later UUID',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 20,
        sevenDayUsagePercent: 25,
        activeSessionCount: 0,
      },
    });
    // tieEarlierId: 10 + 50*0.4 + 0*12 + (100 - 100)*0.05 = 30 (exact score tie with tieLaterId)
    const tieEarlierId = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000031',
      name: 'Tie Earlier UUID',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 10,
        sevenDayUsagePercent: 50,
        activeSessionCount: 0,
      },
    });
    // lightlyLoaded: 5 + 10*0.4 + 1*12 + (120 - 100)*0.05 = 5 + 4 + 12 + 1 = 22
    const lightlyLoaded = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000034',
      name: 'Lightly Loaded',
      claudeAccount: {
        priority: 120,
        fiveHourUsagePercent: 5,
        sevenDayUsagePercent: 10,
        activeSessionCount: 1,
      },
    });

    expect(computeBalancedAccountLoadScore(highPriorityBusy)).toBe(67.5);
    expect(computeBalancedAccountLoadScore(tieLaterId)).toBe(30);
    expect(computeBalancedAccountLoadScore(tieEarlierId)).toBe(30);
    expect(computeBalancedAccountLoadScore(lightlyLoaded)).toBe(22);

    const inputOrder = [highPriorityBusy, tieLaterId, tieEarlierId, lightlyLoaded];
    const snapshotIds = inputOrder.map((p) => p.id);

    const decision = selectNextClaudeAccount(
      inputOrder,
      { strategy: 'balanced' },
      fixedNow,
    );

    // Must not mutate caller input array
    expect(inputOrder.map((p) => p.id)).toEqual(snapshotIds);

    expect(decision.selectedProfileId).toBe(lightlyLoaded.id);
    expect(decision.selectedProfileName).toBe(lightlyLoaded.name);
    expect(decision.rankedCandidates.map((c) => c.profileId)).toEqual([
      lightlyLoaded.id,
      tieEarlierId.id,
      tieLaterId.id,
      highPriorityBusy.id,
    ]);
    expect(decision.rankedCandidates.map((c) => c.score)).toEqual([22, 30, 30, 67.5]);
  });

  it('ranks candidates accurately in priority-order strategy with 5h, activeSessionCount, and profile.id tie-breakers', () => {
    const p1HighUsage = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000045',
      name: 'Priority 10 High 5h',
      claudeAccount: {
        priority: 10,
        fiveHourUsagePercent: 80,
        sevenDayUsagePercent: 85,
        activeSessionCount: 3,
      },
    });
    const p2Lower5h = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000044',
      name: 'Priority 20 Lower 5h',
      claudeAccount: {
        priority: 20,
        fiveHourUsagePercent: 10,
        sevenDayUsagePercent: 60,
        activeSessionCount: 5,
      },
    });
    const p2Same5hMoreSessions = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000041',
      name: 'Priority 20 Same 5h Busy',
      claudeAccount: {
        priority: 20,
        fiveHourUsagePercent: 25,
        activeSessionCount: 2,
      },
    });
    const p2FullTieLaterId = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000043',
      name: 'Priority 20 Tie B',
      claudeAccount: {
        priority: 20,
        fiveHourUsagePercent: 25,
        activeSessionCount: 1,
      },
    });
    const p2FullTieEarlierId = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000042',
      name: 'Priority 20 Tie A',
      claudeAccount: {
        priority: 20,
        fiveHourUsagePercent: 25,
        activeSessionCount: 1,
      },
    });

    const decision = selectNextClaudeAccount(
      [
        p2Same5hMoreSessions,
        p2FullTieLaterId,
        p2Lower5h,
        p2FullTieEarlierId,
        p1HighUsage,
      ],
      { strategy: 'priority-order' },
      fixedNow,
    );

    expect(decision.selectedProfileId).toBe(p1HighUsage.id);
    expect(decision.selectedProfileName).toBe(p1HighUsage.name);
    expect(decision.strategy).toBe('priority-order');
    expect(decision.rankedCandidates.map((c) => c.profileId)).toEqual([
      p1HighUsage.id,
      p2Lower5h.id,
      p2FullTieEarlierId.id,
      p2FullTieLaterId.id,
      p2Same5hMoreSessions.id,
    ]);
  });

  it('respects custom quota thresholds and returns null selection cleanly when no profile is eligible', () => {
    const moderate = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000051',
      name: 'Moderate Usage',
      claudeAccount: {
        fiveHourUsagePercent: 55,
        sevenDayUsagePercent: 40,
      },
    });

    const emptyDecision = selectNextClaudeAccount([], {}, fixedNow);
    expect(emptyDecision.selectedProfileId).toBeNull();
    expect(emptyDecision.selectedProfileName).toBeNull();
    expect(emptyDecision.rankedCandidates).toEqual([]);
    expect(emptyDecision.skippedProfiles).toEqual([]);
    expect(emptyDecision.reason).toContain('No Claude profiles');

    const cappedDecision = selectNextClaudeAccount(
      [moderate],
      { maxFiveHourPercent: 50, maxSevenDayPercent: 80 },
      fixedNow,
    );
    expect(cappedDecision.selectedProfileId).toBeNull();
    expect(cappedDecision.selectedProfileName).toBeNull();
    expect(cappedDecision.rankedCandidates).toEqual([]);
    expect(cappedDecision.skippedProfiles).toEqual([
      {
        profileId: moderate.id,
        profileName: moderate.name,
        reason: '5h rolling quota reached limit',
      },
    ]);
  });

  it('accepts country-matched English locales like en_GB.UTF-8 and rejects missing resolvedCountryCode when expectedCountryCode is set', () => {
    const ukAccount = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000061',
      name: 'UK English Account',
      proxy: { expectedCountryCode: 'GB' },
      geo: {
        resolvedExitIp: '203.0.113.10',
        resolvedCountryCode: 'GB',
        resolvedTimezone: 'Europe/London',
        resolvedLocale: 'en_GB.UTF-8',
        resolvedBrowserLang: 'en-GB',
      },
    });
    const missingCountryAccount = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000062',
      name: 'Missing Country Code Account',
      proxy: { expectedCountryCode: 'US' },
      geo: {
        resolvedExitIp: '203.0.113.11',
        resolvedCountryCode: null,
        resolvedTimezone: 'America/New_York',
      },
    });
    const anyCountryAccount = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000063',
      name: 'Any Country JP Account',
      proxy: { expectedCountryCode: null },
      geo: {
        resolvedExitIp: '203.0.113.12',
        resolvedCountryCode: 'JP',
        resolvedTimezone: 'Asia/Tokyo',
        resolvedLocale: 'en_US.UTF-8',
      },
      claudeAccount: { fiveHourUsagePercent: 30 },
    });

    const decision = selectNextClaudeAccount(
      [missingCountryAccount, anyCountryAccount, ukAccount],
      {},
      fixedNow,
    );

    expect(decision.selectedProfileId).toBe(ukAccount.id);
    expect(decision.rankedCandidates.map((c) => c.profileId)).toEqual([
      ukAccount.id,
      anyCountryAccount.id,
    ]);
    expect(decision.skippedProfiles).toEqual([
      {
        profileId: missingCountryAccount.id,
        profileName: missingCountryAccount.name,
        reason: 'Exit country mismatch',
      },
    ]);
  });

  it('enforces en_XX.UTF-8 locale unconditionally, rejects invalid TZ / contradicting country even when requireVerifiedEgress is false, and skips stopping profiles', () => {
    const nonEnglishUnverified = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000071',
      name: 'Non-English Unverified',
      geo: {
        resolvedExitIp: null,
        resolvedCountryCode: null,
        resolvedTimezone: null,
        resolvedLocale: 'zh_CN.UTF-8',
      },
    });
    const badTzUnverified = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000072',
      name: 'Invalid TZ Unverified',
      geo: {
        resolvedExitIp: null,
        resolvedCountryCode: null,
        resolvedTimezone: '+09:00',
        resolvedLocale: 'en_US.UTF-8',
      },
    });
    const wrongCountryUnverified = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000073',
      name: 'Wrong Country Unverified',
      proxy: { expectedCountryCode: 'US' },
      geo: {
        resolvedExitIp: null,
        resolvedCountryCode: 'DE',
        resolvedTimezone: null,
        resolvedLocale: 'en_US.UTF-8',
      },
    });
    const stoppingProfile = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000074',
      name: 'Stopping Profile',
      status: 'stopping',
    });
    const validUnverified = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000075',
      name: 'Valid Unverified',
      proxy: { expectedCountryCode: 'US' },
      geo: {
        resolvedExitIp: null,
        resolvedCountryCode: null,
        resolvedTimezone: null,
        resolvedLocale: 'en_US.UTF-8',
      },
    });

    const decision = selectNextClaudeAccount(
      [
        nonEnglishUnverified,
        badTzUnverified,
        wrongCountryUnverified,
        stoppingProfile,
        validUnverified,
      ],
      { requireVerifiedEgress: false },
      fixedNow,
    );

    expect(decision.selectedProfileId).toBe(validUnverified.id);
    expect(decision.rankedCandidates).toHaveLength(1);
    const skippedById = new Map(decision.skippedProfiles.map((s) => [s.profileId, s.reason]));
    expect(skippedById.get(nonEnglishUnverified.id)).toBe('Locale is not locked to en_XX.UTF-8');
    expect(skippedById.get(badTzUnverified.id)).toMatch(/IANA timezone/i);
    expect(skippedById.get(wrongCountryUnverified.id)).toBe('Exit country mismatch');
    expect(skippedById.get(stoppingProfile.id)).toBe('Profile is currently stopping');
  });

  it('allows explicit opt-in zh_CN profiles while rejecting leaked zh_CN on en_US and mismatched en_US on zh_CN', () => {
    const optInZhProfile = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000081',
      name: 'Opt-In zh_CN Account',
      geo: {
        localeMode: 'zh_CN',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'zh-CN',
        resolvedTimezone: 'America/Los_Angeles',
      },
      claudeAccount: { fiveHourUsagePercent: 10, sevenDayUsagePercent: 10 },
    });
    const leakedZhOnEnglish = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000082',
      name: 'Leaked zh_CN on en_US',
      geo: {
        localeMode: 'en_US',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'en-US',
      },
      claudeAccount: { fiveHourUsagePercent: 1, sevenDayUsagePercent: 1 },
    });
    const mismatchedEnOnZh = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000083',
      name: 'Mismatched en_US on zh_CN',
      geo: {
        localeMode: 'zh_CN',
        resolvedLocale: 'en_US.UTF-8',
        resolvedBrowserLang: 'zh-CN',
      },
      claudeAccount: { fiveHourUsagePercent: 1, sevenDayUsagePercent: 1 },
    });

    const decision = selectNextClaudeAccount(
      [leakedZhOnEnglish, mismatchedEnOnZh, optInZhProfile],
      {},
      fixedNow,
    );

    expect(decision.selectedProfileId).toBe(optInZhProfile.id);
    expect(decision.rankedCandidates.map((c) => c.profileId)).toEqual([optInZhProfile.id]);
    const skippedById = new Map(decision.skippedProfiles.map((s) => [s.profileId, s.reason]));
    expect(skippedById.get(leakedZhOnEnglish.id)).toBe('Locale is not locked to en_XX.UTF-8');
    expect(skippedById.get(mismatchedEnOnZh.id)).toBe('Locale is not locked to zh_CN.UTF-8');
  });

  it('resets effective 5h usage to 0% once quotaResetAt has elapsed (<= now) while preserving future quotaResetAt and 7d limits', () => {
    const expired5hExhausted = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000091',
      name: 'Expired 5h Reset Account',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 98, // Would be skipped (>=90) if not reset!
        sevenDayUsagePercent: 25,
        quotaResetAt: '2026-12-04T19:59:59.000Z', // 1s before fixedNow
        activeSessionCount: 0,
      },
    });
    const exactBoundaryReset = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000092',
      name: 'Exact Boundary Reset Account',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 95,
        sevenDayUsagePercent: 50,
        quotaResetAt: fixedNow.toISOString(), // == fixedNow
        activeSessionCount: 0,
      },
    });
    const futureResetExhausted = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000093',
      name: 'Future Reset Still Exhausted',
      claudeAccount: {
        priority: 10,
        fiveHourUsagePercent: 92,
        sevenDayUsagePercent: 10,
        quotaResetAt: '2026-12-04T20:00:01.000Z', // 1s after fixedNow
        activeSessionCount: 0,
      },
    });
    const expired5hBut7dExhausted = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000094',
      name: 'Expired 5h But 7d Exhausted',
      claudeAccount: {
        priority: 10,
        fiveHourUsagePercent: 99,
        sevenDayUsagePercent: 96, // >= 95% 7d limit
        quotaResetAt: '2026-12-04T18:00:00.000Z',
        activeSessionCount: 0,
      },
    });
    const activeWindowModerate = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000095',
      name: 'Active Window Moderate',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 30,
        sevenDayUsagePercent: 25,
        quotaResetAt: '2026-12-04T22:00:00.000Z', // future
        activeSessionCount: 0,
      },
    });

    expect(getEffectiveFiveHourUsagePercent(expired5hExhausted, fixedNow)).toBe(0);
    expect(getEffectiveFiveHourUsagePercent(exactBoundaryReset, fixedNow)).toBe(0);
    expect(getEffectiveFiveHourUsagePercent(futureResetExhausted, fixedNow)).toBe(92);
    expect(getEffectiveFiveHourUsagePercent(activeWindowModerate, fixedNow)).toBe(30);

    // Score for expired5hExhausted: 0 * 1.0 + 25 * 0.4 + 0 + 0 = 10
    // Score for exactBoundaryReset: 0 * 1.0 + 50 * 0.4 + 0 + 0 = 20
    // Score for activeWindowModerate: 30 * 1.0 + 25 * 0.4 + 0 + 0 = 40
    expect(computeBalancedAccountLoadScore(expired5hExhausted, fixedNow)).toBe(10);
    expect(computeBalancedAccountLoadScore(exactBoundaryReset, fixedNow)).toBe(20);
    expect(computeBalancedAccountLoadScore(activeWindowModerate, fixedNow)).toBe(40);

    const balanced = selectNextClaudeAccount(
      [
        futureResetExhausted,
        expired5hBut7dExhausted,
        activeWindowModerate,
        exactBoundaryReset,
        expired5hExhausted,
      ],
      { strategy: 'balanced' },
      fixedNow,
    );

    expect(balanced.selectedProfileId).toBe(expired5hExhausted.id);
    expect(balanced.rankedCandidates.map((c) => ({
      id: c.profileId,
      fiveHour: c.fiveHourUsagePercent,
      score: c.score,
    }))).toEqual([
      { id: expired5hExhausted.id, fiveHour: 0, score: 10 },
      { id: exactBoundaryReset.id, fiveHour: 0, score: 20 },
      { id: activeWindowModerate.id, fiveHour: 30, score: 40 },
    ]);

    const skippedById = new Map(balanced.skippedProfiles.map((s) => [s.profileId, s.reason]));
    expect(skippedById.get(futureResetExhausted.id)).toBe('5h rolling quota reached limit');
    expect(skippedById.get(expired5hBut7dExhausted.id)).toBe('7d weekly quota reached limit');

    // Priority-order tie-breaker also uses effective 0% fiveHourUsagePercent
    const priorityDecision = selectNextClaudeAccount(
      [activeWindowModerate, expired5hExhausted],
      { strategy: 'priority-order' },
      fixedNow,
    );
    expect(priorityDecision.selectedProfileId).toBe(expired5hExhausted.id);
    expect(priorityDecision.rankedCandidates[0]?.fiveHourUsagePercent).toBe(0);
  });

  it('skips future rateLimitedUntil accounts with exact cooldown reason and recovers automatically once cooldown/reset window elapses (supporting nowMs)', () => {
    const nowMs = fixedNow.getTime();
    const futureCooldownIso = '2026-12-04T20:15:00.000Z';
    const expiredCooldownIso = '2026-12-04T19:59:59.000Z';
    const boundaryCooldownIso = fixedNow.toISOString();

    const rateLimitedFuture = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000101',
      name: 'Future Cooldown Account',
      claudeAccount: {
        priority: 1,
        fiveHourUsagePercent: 99,
        sevenDayUsagePercent: 20,
        rateLimitedUntil: futureCooldownIso,
        quotaResetAt: futureCooldownIso,
      },
    });

    const recoveredCooldownAndReset = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000102',
      name: 'Recovered Cooldown + 5h Reset Account',
      claudeAccount: {
        priority: 50,
        fiveHourUsagePercent: 97, // >= maxFiveHourPercent, but quotaResetAt already elapsed!
        sevenDayUsagePercent: 15,
        rateLimitedUntil: expiredCooldownIso,
        quotaResetAt: expiredCooldownIso,
      },
    });

    const exactBoundaryCooldown = createDispatchTestProfile({
      id: '00000000-0000-4000-8000-000000000103',
      name: 'Exact Boundary Cooldown Account',
      claudeAccount: {
        priority: 100,
        fiveHourUsagePercent: 20,
        sevenDayUsagePercent: 20,
        rateLimitedUntil: boundaryCooldownIso, // == nowMs -> cooldown elapsed
      },
    });

    // Test passing nowMs inside options object
    const decisionViaOption = selectNextClaudeAccount(
      [rateLimitedFuture, exactBoundaryCooldown, recoveredCooldownAndReset],
      { strategy: 'balanced', nowMs },
    );

    expect(decisionViaOption.selectedProfileId).toBe(recoveredCooldownAndReset.id);
    expect(decisionViaOption.decidedAt).toBe(fixedNow.toISOString());
    expect(decisionViaOption.skippedProfiles).toEqual([
      {
        profileId: rateLimitedFuture.id,
        profileName: rateLimitedFuture.name,
        reason: `Rate-limited until ${futureCooldownIso}`,
      },
    ]);
    expect(decisionViaOption.rankedCandidates.map((c) => c.profileId)).toEqual([
      recoveredCooldownAndReset.id,
      exactBoundaryCooldown.id,
    ]);
    expect(decisionViaOption.rankedCandidates[0]?.fiveHourUsagePercent).toBe(0);

    // Also test passing nowMs as 3rd parameter
    const decisionViaThirdArg = selectNextClaudeAccount(
      [rateLimitedFuture, recoveredCooldownAndReset],
      { strategy: 'priority-order' },
      nowMs,
    );
    expect(decisionViaThirdArg.selectedProfileId).toBe(recoveredCooldownAndReset.id);
    expect(decisionViaThirdArg.skippedProfiles[0]?.reason).toBe(
      `Rate-limited until ${futureCooldownIso}`,
    );
  });
});
