import net from 'node:net';
import { describe, expect, it, vi } from 'vitest';
import {
  EgressWatchdogAlertSchema,
  EgressWatchdogStateSchema,
  type EgressCheckResult,
} from '@claudedeck/shared';
import {
  DEFAULT_TRANSIENT_RETRY_DELAY_MS,
  EgressDriftWatchdog,
  probeLocalLoopbackTcpPort,
  type ActiveWatchdogTarget,
  type ProbeProfileEgressOptions,
} from './egress-watchdog.js';

function makeEgressResult(overrides: Partial<EgressCheckResult> = {}): EgressCheckResult {
  return {
    ok: true,
    exitIp: '198.51.100.10',
    countryCode: 'US',
    countryName: 'United States',
    city: 'Seattle',
    asn: 'AS16509',
    timezone: 'America/Los_Angeles',
    alignedLocale: 'en-US',
    alignedBrowserLang: 'en-US,en;q=0.9',
    latencyMs: 42,
    checkedAt: '2026-06-01T12:00:00.000Z',
    error: null,
    ...overrides,
  };
}

const ALPHA_ID = '11111111-1111-4111-8111-111111111111';

function makeTarget(overrides: Partial<ActiveWatchdogTarget> = {}): ActiveWatchdogTarget {
  return {
    profileId: ALPHA_ID,
    profileName: 'Alpha US',
    egressLockMode: 'strict-ip',
    baselineExitIp: '198.51.100.10',
    baselineAsn: 'AS16509',
    baselineCountryCode: 'US',
    baselineTimezone: 'America/Los_Angeles',
    ...overrides,
  };
}

describe('EgressDriftWatchdog & Fleet IP Collision Circuit-Breaker', () => {
  it('enforces strict socket-sever-before-teardown ordering even across async socket termination', async () => {
    const timeline: string[] = [];
    let activeTargets: ActiveWatchdogTarget[] = [makeTarget()];

    let resolveSocketSever!: () => void;
    const socketSeverGate = new Promise<void>((resolve) => {
      resolveSocketSever = resolve;
    });

    const watchdog = new EgressDriftWatchdog({
      listActiveTargets: () => activeTargets,
      probeProfileEgress: async () =>
        makeEgressResult({
          exitIp: '203.0.113.99', // Drifted IP under strict-ip
        }),
      severActiveSockets: async (profileId) => {
        timeline.push(`sever:start:${profileId}`);
        await socketSeverGate;
        timeline.push(`sever:resolved:${profileId}`);
      },
      onDriftSevered: async (alert) => {
        timeline.push(`teardown:start:${alert.profileId}:${alert.reason}`);
        activeTargets = activeTargets.filter((t) => t.profileId !== alert.profileId);
        timeline.push(`teardown:done:${alert.profileId}`);
      },
    });

    const sweepPromise = watchdog.probeNow();
    await vi.waitFor(() => {
      expect(timeline).toEqual([`sever:start:${ALPHA_ID}`]);
    });

    // Must NOT invoke onDriftSevered while severActiveSockets is still pending!
    expect(timeline).not.toContain(`teardown:start:${ALPHA_ID}:ip-changed`);

    resolveSocketSever();
    const state = await sweepPromise;

    expect(timeline).toEqual([
      `sever:start:${ALPHA_ID}`,
      `sever:resolved:${ALPHA_ID}`,
      `teardown:start:${ALPHA_ID}:ip-changed`,
      `teardown:done:${ALPHA_ID}`,
    ]);
    expect(EgressWatchdogStateSchema.parse(state)).toBeTruthy();
    expect(state.totalSweeps).toBe(1);
    expect(state.totalSeveredCount).toBe(1);
    expect(state.alerts).toHaveLength(1);
    expect(EgressWatchdogAlertSchema.parse(state.alerts[0])).toBeTruthy();
    expect(state.alerts[0]!.reason).toBe('ip-changed');
    expect(state.alerts[0]!.previousExitIp).toBe('198.51.100.10');
    expect(state.alerts[0]!.currentExitIp).toBe('203.0.113.99');
  });

  it('enforces all 3 egressLockMode policies (strict-ip, strict-asn-tz, country-tz) and probe-failed rules accurately', async () => {
    const severedReasons = new Map<string, string>();
    const targets: ActiveWatchdogTarget[] = [
      makeTarget({
        profileId: 'p_strict_ip',
        profileName: 'Strict IP',
        egressLockMode: 'strict-ip',
        baselineExitIp: '198.51.100.1',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
      makeTarget({
        profileId: 'p_strict_asn',
        profileName: 'Strict ASN+TZ',
        egressLockMode: 'strict-asn-tz',
        baselineExitIp: '198.51.100.2',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
      makeTarget({
        profileId: 'p_country_tz',
        profileName: 'Country+TZ',
        egressLockMode: 'country-tz',
        baselineExitIp: '198.51.100.3',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
    ];

    const probeResults = new Map<string, EgressCheckResult>();

    const watchdog = new EgressDriftWatchdog({
      listActiveTargets: () => targets,
      probeProfileEgress: async (id) => probeResults.get(id)!,
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        severedReasons.set(alert.profileId, alert.reason);
      },
    });

    // Sweep 1: IP rotates for all 3, ASN also rotates for p_country_tz, country+TZ remain US / America/New_York
    // -> ONLY p_strict_ip trips ('ip-changed'); p_strict_asn (same ASN+TZ) and p_country_tz (same country+TZ) pass!
    probeResults.set(
      'p_strict_ip',
      makeEgressResult({
        exitIp: '198.51.100.11',
        asn: 'AS7922',
        countryCode: 'US',
        timezone: 'America/New_York',
      }),
    );
    probeResults.set(
      'p_strict_asn',
      makeEgressResult({
        exitIp: '198.51.100.22', // rotated IP within same ASN
        asn: 'AS7922',
        countryCode: 'US',
        timezone: 'America/New_York',
      }),
    );
    probeResults.set(
      'p_country_tz',
      makeEgressResult({
        exitIp: '198.51.100.33', // rotated IP AND rotated ASN within same country+TZ
        asn: 'AS20115',
        countryCode: 'US',
        timezone: 'America/New_York',
      }),
    );

    await watchdog.probeNow();
    expect(Object.fromEntries(severedReasons)).toEqual({
      p_strict_ip: 'ip-changed',
    });

    // Sweep 2: p_strict_asn rotates ASN -> trips 'asn-changed'; p_country_tz shifts timezone -> trips 'country-or-tz-changed';
    // p_strict_ip probe fails -> trips 'probe-failed'
    severedReasons.clear();
    probeResults.set(
      'p_strict_ip',
      makeEgressResult({ ok: false, exitIp: null, timezone: null, error: 'SOCKS5 timeout' }),
    );
    probeResults.set(
      'p_strict_asn',
      makeEgressResult({
        exitIp: '198.51.100.24',
        asn: 'AS15169',
        countryCode: 'US',
        timezone: 'America/New_York',
      }),
    );
    probeResults.set(
      'p_country_tz',
      makeEgressResult({
        exitIp: '198.51.100.35',
        asn: 'AS20115',
        countryCode: 'US',
        timezone: 'America/Chicago',
      }),
    );

    await watchdog.probeNow();
    expect(Object.fromEntries(severedReasons)).toEqual({
      p_strict_ip: 'probe-failed',
      p_strict_asn: 'asn-changed',
      p_country_tz: 'country-or-tz-changed',
    });
  });

  it('detects fleet-wide active exitIp collisions on newer/second profiles (and both when ambiguous) without killing established profiles', async () => {
    const events: Array<{ profileId: string; reason: string; collidingWith: string | null }> = [];
    let activeTargets: ActiveWatchdogTarget[] = [
      makeTarget({
        profileId: 'prof_established',
        profileName: 'Established Tokyo',
        egressLockMode: 'country-tz',
        baselineExitIp: '203.0.113.50',
        baselineCountryCode: 'JP',
        baselineTimezone: 'Asia/Tokyo',
      }),
    ];

    const probeMap = new Map<string, EgressCheckResult>([
      [
        'prof_established',
        makeEgressResult({
          exitIp: '203.0.113.50',
          countryCode: 'JP',
          timezone: 'Asia/Tokyo',
        }),
      ],
    ]);

    const watchdog = new EgressDriftWatchdog({
      listActiveTargets: () => activeTargets,
      probeProfileEgress: async (id) => probeMap.get(id)!,
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        events.push({
          profileId: alert.profileId,
          reason: alert.reason,
          collidingWith: alert.collidingProfileId,
        });
        activeTargets = activeTargets.filter((t) => t.profileId !== alert.profileId);
      },
    });

    // Sweep 1 establishes prof_established cleanly
    await watchdog.probeNow();
    expect(events).toHaveLength(0);

    // Sweep 2: prof_newcomer starts (even placed BEFORE prof_established in listActiveTargets!) on the SAME exitIp
    activeTargets = [
      makeTarget({
        profileId: 'prof_newcomer',
        profileName: 'Newcomer Tokyo',
        egressLockMode: 'country-tz',
        baselineExitIp: '203.0.113.50',
        baselineCountryCode: 'JP',
        baselineTimezone: 'Asia/Tokyo',
      }),
      ...activeTargets,
    ];
    probeMap.set(
      'prof_newcomer',
      makeEgressResult({
        exitIp: '203.0.113.50',
        countryCode: 'JP',
        timezone: 'Asia/Tokyo',
      }),
    );

    await watchdog.probeNow();
    // Newer profile is severed; established profile stays alive!
    expect(events).toEqual([
      {
        profileId: 'prof_newcomer',
        reason: 'fleet-ip-collision',
        collidingWith: 'prof_established',
      },
    ]);
    expect(activeTargets.map((t) => t.profileId)).toEqual(['prof_established']);

    // Ambiguous simultaneous activation (identical activatedAtMs) severs BOTH profiles fail-closed
    events.length = 0;
    activeTargets = [
      makeTarget({
        profileId: 'prof_tie_1',
        profileName: 'Tie 1',
        egressLockMode: 'country-tz',
        baselineCountryCode: 'DE',
        baselineTimezone: 'Europe/Berlin',
        activatedAtMs: 1_700_000_000_000,
      }),
      makeTarget({
        profileId: 'prof_tie_2',
        profileName: 'Tie 2',
        egressLockMode: 'country-tz',
        baselineCountryCode: 'DE',
        baselineTimezone: 'Europe/Berlin',
        activatedAtMs: 1_700_000_000_000,
      }),
    ];
    probeMap.set(
      'prof_tie_1',
      makeEgressResult({ exitIp: '192.0.2.77', countryCode: 'DE', timezone: 'Europe/Berlin' }),
    );
    probeMap.set(
      'prof_tie_2',
      makeEgressResult({ exitIp: '192.0.2.77', countryCode: 'DE', timezone: 'Europe/Berlin' }),
    );

    await watchdog.probeNow();
    expect(events.map((e) => e.profileId).sort()).toEqual(['prof_tie_1', 'prof_tie_2']);
    expect(events.every((e) => e.reason === 'fleet-ip-collision')).toBe(true);
  });

  it('bounds probe concurrency, skips targets stopped mid-probe, supports clearAlerts/handleAction, and runs background timer sweeps', async () => {
    vi.useFakeTimers();
    try {
      let inFlight = 0;
      let peakInFlight = 0;
      let activeTargets: ActiveWatchdogTarget[] = [
        makeTarget({ profileId: 'p1', baselineExitIp: '198.51.100.1' }),
        makeTarget({ profileId: 'p2', baselineExitIp: '198.51.100.2' }),
        makeTarget({ profileId: 'p3', baselineExitIp: '198.51.100.3' }),
        makeTarget({ profileId: 'p4', baselineExitIp: '198.51.100.4' }),
        makeTarget({ profileId: 'p5_stopped_mid_flight', baselineExitIp: '198.51.100.5' }),
      ];

      const severedIds: string[] = [];
      const watchdog = new EgressDriftWatchdog({
        baseIntervalMs: 1000,
        jitterMs: 200,
        maxConcurrency: 2,
        maxAlerts: 2,
        random: () => 0.5, // 0 jitter offset
        listActiveTargets: () => activeTargets,
        probeProfileEgress: async (id) => {
          inFlight += 1;
          peakInFlight = Math.max(peakInFlight, inFlight);
          await Promise.resolve();
          if (id === 'p5_stopped_mid_flight') {
            // Simulate user stopping p5 while probe is in flight
            activeTargets = activeTargets.filter((t) => t.profileId !== id);
            inFlight -= 1;
            return makeEgressResult({ ok: false, exitIp: null, timezone: null });
          }
          inFlight -= 1;
          // Drift p1, p2, p3 to verify maxAlerts=2 cap
          if (id === 'p1' || id === 'p2' || id === 'p3') {
            return makeEgressResult({ exitIp: `203.0.113.${id.slice(1)}` });
          }
          return makeEgressResult({ exitIp: '198.51.100.4' });
        },
        severActiveSockets: async (id) => {
          severedIds.push(id);
        },
        onDriftSevered: async () => {},
      });

      const stateAfterProbe = await watchdog.handleAction('probe-now');
      expect(peakInFlight).toBeLessThanOrEqual(2);
      expect(severedIds).not.toContain('p5_stopped_mid_flight');
      expect(severedIds.sort()).toEqual(['p1', 'p2', 'p3']);
      expect(stateAfterProbe.totalSeveredCount).toBe(3);
      expect(stateAfterProbe.alerts).toHaveLength(2); // capped at maxAlerts=2

      const cleared = await watchdog.handleAction('clear-alerts');
      expect(cleared.alerts).toHaveLength(0);
      expect(cleared.totalSeveredCount).toBe(3);

      // Background timer loop
      watchdog.start();
      expect((await watchdog.handleAction('status')).running).toBe(true);
      await vi.advanceTimersByTimeAsync(1000);
      expect(watchdog.getState().totalSweeps).toBe(2);
      watchdog.stop();
      expect(watchdog.getState().running).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('fails closed when locked baseline or live fields are null (e.g. currentAsn: null under strict-asn-tz)', async () => {
    const severedReasons = new Map<string, string>();
    const targets: ActiveWatchdogTarget[] = [
      makeTarget({
        profileId: 'p_null_live_asn',
        profileName: 'Null Live ASN',
        egressLockMode: 'strict-asn-tz',
        baselineExitIp: '198.51.100.40',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
      makeTarget({
        profileId: 'p_null_base_asn',
        profileName: 'Null Baseline ASN',
        egressLockMode: 'strict-asn-tz',
        baselineExitIp: '198.51.100.41',
        baselineAsn: null,
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
      makeTarget({
        profileId: 'p_null_base_tz',
        profileName: 'Null Baseline TZ',
        egressLockMode: 'country-tz',
        baselineExitIp: '198.51.100.42',
        baselineAsn: null,
        baselineCountryCode: 'US',
        baselineTimezone: null,
      }),
      makeTarget({
        profileId: 'p_null_base_ip',
        profileName: 'Null Baseline IP',
        egressLockMode: 'strict-ip',
        baselineExitIp: null,
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
      }),
    ];

    const probeResults = new Map<string, EgressCheckResult>([
      [
        'p_null_live_asn',
        makeEgressResult({
          exitIp: '198.51.100.90',
          asn: null,
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        'p_null_base_asn',
        makeEgressResult({
          exitIp: '198.51.100.91',
          asn: 'AS7922',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        'p_null_base_tz',
        makeEgressResult({
          exitIp: '198.51.100.92',
          asn: null,
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        'p_null_base_ip',
        makeEgressResult({
          exitIp: '198.51.100.93',
          asn: 'AS7922',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
    ]);

    const watchdog = new EgressDriftWatchdog({
      listActiveTargets: () => targets,
      probeProfileEgress: async (id) => probeResults.get(id)!,
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        severedReasons.set(alert.profileId, alert.reason);
      },
    });

    await watchdog.probeNow();
    expect(Object.fromEntries(severedReasons)).toEqual({
      p_null_live_asn: 'asn-changed',
      p_null_base_asn: 'asn-changed',
      p_null_base_tz: 'country-or-tz-changed',
      p_null_base_ip: 'ip-changed',
    });
  });

  it('recovers cleanly on strike-2 rotated GeoIP retry when local loopback tunnel is alive (P0-6)', async () => {
    // Bind a real local loopback TCP listener to exercise the real 500ms loopback TCP liveness check
    const listener = net.createServer();
    await new Promise<void>((resolve) => listener.listen(0, '127.0.0.1', () => resolve()));
    const address = listener.address();
    const alivePort = typeof address === 'object' && address ? address.port : 0;
    expect(alivePort).toBeGreaterThan(0);

    try {
      expect(await probeLocalLoopbackTcpPort(alivePort, 500)).toBe(true);

      const probeCalls: Array<{ profileId: string; options?: ProbeProfileEgressOptions }> = [];
      const sleptDurations: number[] = [];
      let strikesObservedDuringRetryWait = 0;
      const severed: string[] = [];

      const watchdog = new EgressDriftWatchdog({
        listActiveTargets: () => [makeTarget({ mixedPort: alivePort })],
        sleep: async (ms) => {
          sleptDurations.push(ms);
          strikesObservedDuringRetryWait = watchdog.getTransientProbeStrikes(ALPHA_ID);
        },
        probeProfileEgress: async (profileId, options) => {
          probeCalls.push({ profileId, options });
          if ((options?.attempt ?? 1) === 1) {
            return makeEgressResult({
              ok: false,
              exitIp: null,
              timezone: null,
              error: 'GeoIP HTTP 429 Too Many Requests from ipwho.is',
            });
          }
          // Strike 2 succeeds cleanly via rotated provider
          return makeEgressResult();
        },
        severActiveSockets: async (profileId) => {
          severed.push(profileId);
        },
        onDriftSevered: async () => {},
      });

      const state = await watchdog.probeNow();
      expect(probeCalls).toEqual([
        { profileId: ALPHA_ID, options: { attempt: 1, providerOffset: 0 } },
        { profileId: ALPHA_ID, options: { attempt: 2, providerOffset: 1 } },
      ]);
      expect(sleptDurations).toEqual([DEFAULT_TRANSIENT_RETRY_DELAY_MS]);
      expect(strikesObservedDuringRetryWait).toBe(1);
      expect(watchdog.getTransientProbeStrikes(ALPHA_ID)).toBe(0);
      expect(severed).toEqual([]);
      expect(state.totalSeveredCount).toBe(0);
      expect(state.alerts).toHaveLength(0);
    } finally {
      await new Promise<void>((resolve) => listener.close(() => resolve()));
    }
  });

  it('severs cleanly when persistent probe-failed fails both strike 1 and strike 2', async () => {
    const probeCalls: ProbeProfileEgressOptions[] = [];
    const sleptMs: number[] = [];
    const alerts: string[] = [];
    let activeTargets = [makeTarget({ mixedPort: 17890 })];

    const watchdog = new EgressDriftWatchdog({
      retryDelayMs: 25,
      checkLocalTunnelAlive: async () => true,
      sleep: async (ms) => {
        sleptMs.push(ms);
      },
      listActiveTargets: () => activeTargets,
      probeProfileEgress: async (_id, options) => {
        probeCalls.push(options ?? {});
        return makeEgressResult({
          ok: false,
          exitIp: null,
          timezone: null,
          error: `Upstream GeoIP timeout (attempt ${options?.attempt ?? 1})`,
        });
      },
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        alerts.push(alert.reason);
        activeTargets = activeTargets.filter((t) => t.profileId !== alert.profileId);
      },
    });

    const state = await watchdog.probeNow();
    expect(probeCalls).toEqual([
      { attempt: 1, providerOffset: 0 },
      { attempt: 2, providerOffset: 1 },
    ]);
    expect(sleptMs).toEqual([25]);
    expect(alerts).toEqual(['probe-failed']);
    expect(state.totalSeveredCount).toBe(1);
    expect(state.alerts[0]!.reason).toBe('probe-failed');
    expect(state.alerts[0]!.detail).toMatch(/strike-2/i);
    expect(watchdog.getTransientProbeStrikes(ALPHA_ID)).toBe(0);

    // Strike 2 returning drifted IP must also sever immediately with 'ip-changed'
    const driftAlerts: string[] = [];
    let driftTargets = [makeTarget({ mixedPort: 17892 })];
    const driftOnRetryWatchdog = new EgressDriftWatchdog({
      retryDelayMs: 0,
      checkLocalTunnelAlive: async () => true,
      listActiveTargets: () => driftTargets,
      probeProfileEgress: async (_id, options) => {
        if ((options?.attempt ?? 1) === 1) {
          return makeEgressResult({
            ok: false,
            exitIp: null,
            timezone: null,
            error: 'GeoIP HTTP 429',
          });
        }
        return makeEgressResult({ exitIp: '203.0.113.250' });
      },
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        driftAlerts.push(alert.reason);
        driftTargets = driftTargets.filter((t) => t.profileId !== alert.profileId);
      },
    });
    const driftState = await driftOnRetryWatchdog.probeNow();
    expect(driftAlerts).toEqual(['ip-changed']);
    expect(driftState.alerts[0]!.currentExitIp).toBe('203.0.113.250');
  });

  it('severs immediately on strike 1 without waiting when local tunnel port is dead or returns ECONNREFUSED', async () => {
    // Allocate then close a local port so 127.0.0.1:${deadPort} deterministically refuses connections
    const tempServer = net.createServer();
    await new Promise<void>((resolve) => tempServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = tempServer.address();
    const deadPort = typeof addr === 'object' && addr ? addr.port : 0;
    await new Promise<void>((resolve) => tempServer.close(() => resolve()));
    expect(deadPort).toBeGreaterThan(0);
    expect(await probeLocalLoopbackTcpPort(deadPort, 500)).toBe(false);

    // 1. Dead loopback TCP port on real 127.0.0.1:${deadPort} -> zero sleep, single probe, immediate sever
    const deadPortProbeCalls: ProbeProfileEgressOptions[] = [];
    const deadPortSleeps: number[] = [];
    const deadPortSevered: string[] = [];
    const deadPortWatchdog = new EgressDriftWatchdog({
      retryDelayMs: 4000,
      sleep: async (ms) => {
        deadPortSleeps.push(ms);
      },
      listActiveTargets: () => [makeTarget({ mixedPort: deadPort })],
      probeProfileEgress: async (_id, options) => {
        deadPortProbeCalls.push(options ?? {});
        return makeEgressResult({
          ok: false,
          exitIp: null,
          timezone: null,
          error: 'GeoIP probe failed',
        });
      },
      severActiveSockets: async (id) => {
        deadPortSevered.push(id);
      },
      onDriftSevered: async () => {},
    });

    const deadState = await deadPortWatchdog.probeNow();
    expect(deadPortProbeCalls).toEqual([{ attempt: 1, providerOffset: 0 }]);
    expect(deadPortSleeps).toEqual([]);
    expect(deadPortSevered).toEqual([ALPHA_ID]);
    expect(deadState.alerts[0]!.reason).toBe('probe-failed');

    // 2. ECONNREFUSED probe error -> zero sleep, single probe, immediate sever even if checkLocalTunnelAlive isn't called
    const refusedSleeps: number[] = [];
    const refusedCalls: ProbeProfileEgressOptions[] = [];
    let tunnelCheckCalled = false;
    const refusedWatchdog = new EgressDriftWatchdog({
      retryDelayMs: 4000,
      checkLocalTunnelAlive: async () => {
        tunnelCheckCalled = true;
        return true;
      },
      sleep: async (ms) => {
        refusedSleeps.push(ms);
      },
      listActiveTargets: () => [makeTarget({ mixedPort: 17891 })],
      probeProfileEgress: async (_id, options) => {
        refusedCalls.push(options ?? {});
        return makeEgressResult({
          ok: false,
          exitIp: null,
          timezone: null,
          error: 'connect ECONNREFUSED 127.0.0.1:17891',
        });
      },
      severActiveSockets: async () => {},
      onDriftSevered: async () => {},
    });

    const refusedState = await refusedWatchdog.probeNow();
    expect(refusedCalls).toEqual([{ attempt: 1, providerOffset: 0 }]);
    expect(refusedSleeps).toEqual([]);
    expect(tunnelCheckCalled).toBe(false);
    expect(refusedState.totalSeveredCount).toBe(1);
    expect(refusedState.alerts[0]!.reason).toBe('probe-failed');
  });

  it('preserves zero-tolerance single-strike immediate severing for ip-changed, asn-changed, country-or-tz-changed, and fleet-ip-collision', async () => {
    const probeCounts = new Map<string, number>();
    const sleptMs: number[] = [];
    let tunnelCheckCalls = 0;
    const severedReasons = new Map<string, string>();

    const targets: ActiveWatchdogTarget[] = [
      makeTarget({
        profileId: '22222222-2222-4222-8222-222222222201',
        profileName: 'IP Drift',
        egressLockMode: 'strict-ip',
        baselineExitIp: '198.51.100.1',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
        mixedPort: 18001,
      }),
      makeTarget({
        profileId: '22222222-2222-4222-8222-222222222202',
        profileName: 'ASN Drift',
        egressLockMode: 'strict-asn-tz',
        baselineExitIp: '198.51.100.2',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
        mixedPort: 18002,
      }),
      makeTarget({
        profileId: '22222222-2222-4222-8222-222222222203',
        profileName: 'TZ Drift',
        egressLockMode: 'country-tz',
        baselineExitIp: '198.51.100.3',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
        mixedPort: 18003,
      }),
      makeTarget({
        profileId: '22222222-2222-4222-8222-222222222204',
        profileName: 'Collision Primary',
        egressLockMode: 'strict-ip',
        baselineExitIp: '198.51.100.4',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
        activatedAtMs: 1_000,
        mixedPort: 18004,
      }),
      makeTarget({
        profileId: '22222222-2222-4222-8222-222222222205',
        profileName: 'Collision Secondary',
        egressLockMode: 'strict-ip',
        baselineExitIp: '198.51.100.4',
        baselineAsn: 'AS7922',
        baselineCountryCode: 'US',
        baselineTimezone: 'America/New_York',
        activatedAtMs: 2_000,
        mixedPort: 18005,
      }),
    ];

    const responses = new Map<string, EgressCheckResult>([
      [
        '22222222-2222-4222-8222-222222222201',
        makeEgressResult({
          exitIp: '203.0.113.1',
          asn: 'AS7922',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        '22222222-2222-4222-8222-222222222202',
        makeEgressResult({
          exitIp: '198.51.100.2',
          asn: 'AS15169',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        '22222222-2222-4222-8222-222222222203',
        makeEgressResult({
          exitIp: '198.51.100.3',
          asn: 'AS7922',
          countryCode: 'GB',
          timezone: 'Europe/London',
        }),
      ],
      [
        '22222222-2222-4222-8222-222222222204',
        makeEgressResult({
          exitIp: '198.51.100.4',
          asn: 'AS7922',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
      [
        '22222222-2222-4222-8222-222222222205',
        makeEgressResult({
          exitIp: '198.51.100.4',
          asn: 'AS7922',
          countryCode: 'US',
          timezone: 'America/New_York',
        }),
      ],
    ]);

    const watchdog = new EgressDriftWatchdog({
      retryDelayMs: 4000,
      checkLocalTunnelAlive: async () => {
        tunnelCheckCalls += 1;
        return true;
      },
      sleep: async (ms) => {
        sleptMs.push(ms);
      },
      listActiveTargets: () => targets,
      probeProfileEgress: async (id) => {
        probeCounts.set(id, (probeCounts.get(id) ?? 0) + 1);
        return responses.get(id)!;
      },
      severActiveSockets: async () => {},
      onDriftSevered: async (alert) => {
        severedReasons.set(alert.profileId, alert.reason);
      },
    });

    await watchdog.probeNow();
    expect(sleptMs).toEqual([]);
    expect(tunnelCheckCalls).toBe(0);
    for (const target of targets) {
      expect(probeCounts.get(target.profileId)).toBe(1);
    }
    expect(Object.fromEntries(severedReasons)).toEqual({
      '22222222-2222-4222-8222-222222222201': 'ip-changed',
      '22222222-2222-4222-8222-222222222202': 'asn-changed',
      '22222222-2222-4222-8222-222222222203': 'country-or-tz-changed',
      '22222222-2222-4222-8222-222222222205': 'fleet-ip-collision',
    });
  });
});
