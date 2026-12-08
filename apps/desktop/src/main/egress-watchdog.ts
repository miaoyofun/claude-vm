import crypto from 'node:crypto';
import net from 'node:net';
import type {
  EgressCheckResult,
  EgressLockMode,
  EgressWatchdogAlert,
  EgressWatchdogState,
} from '@claudedeck/shared';

export interface ActiveWatchdogTarget {
  profileId: string;
  profileName: string;
  egressLockMode: EgressLockMode;
  baselineExitIp: string | null;
  baselineAsn: string | null;
  baselineCountryCode: string | null;
  baselineTimezone: string | null;
  activatedAtMs?: number;
  /** Dedicated local Mihomo mixed proxy loopback port (127.0.0.1:${mixedPort}) used for fast liveness checks. */
  mixedPort?: number | null;
  /** Optional loopback host override (defaults to '127.0.0.1'). */
  proxyHost?: string | null;
}

export interface ProbeProfileEgressOptions {
  /** 1-based probe attempt within a sweep (1 = initial probe, 2 = transient strike-2 retry). */
  attempt?: number;
  /** Deterministic GeoIP provider rotation offset (0 on initial probe, >=1 on retry). */
  providerOffset?: number;
}

export interface EgressDriftWatchdogOptions {
  baseIntervalMs?: number;
  jitterMs?: number;
  maxAlerts?: number;
  maxConcurrency?: number;
  /** Delay before strike-2 retry on transient GeoIP probe failure when local tunnel is alive (default: 4000ms). */
  retryDelayMs?: number;
  /** Timeout for fast local loopback TCP connect check on 127.0.0.1:${mixedPort} (default: 500ms). */
  localTunnelCheckTimeoutMs?: number;
  now?: () => number;
  random?: () => number;
  /** Injectable sleep helper for deterministic tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Injectable local loopback tunnel check (defaults to 500ms TCP connect to 127.0.0.1:${mixedPort}). */
  checkLocalTunnelAlive?: (target: ActiveWatchdogTarget) => Promise<boolean>;
  listActiveTargets: () => ActiveWatchdogTarget[];
  probeProfileEgress: (
    profileId: string,
    options?: ProbeProfileEgressOptions,
  ) => Promise<EgressCheckResult>;
  severActiveSockets: (profileId: string) => Promise<void>;
  onDriftSevered: (alert: EgressWatchdogAlert) => Promise<void>;
  onAlertRecorded?: (alert: EgressWatchdogAlert) => void;
}

interface EvaluatedTargetProbe {
  target: ActiveWatchdogTarget;
  listIndex: number;
  firstSeenSeq: number;
  egress: EgressCheckResult;
}

type WatchdogTripReason = EgressWatchdogAlert['reason'];

interface PendingTrip {
  target: ActiveWatchdogTarget;
  egress: EgressCheckResult | null;
  reason: WatchdogTripReason;
  collidingProfileId: string | null;
  detail: string;
}

const DEFAULT_BASE_INTERVAL_MS = 45_000;
const DEFAULT_JITTER_MS = 12_000;
const DEFAULT_MAX_ALERTS = 50;
const DEFAULT_MAX_CONCURRENCY = 3;
export const DEFAULT_TRANSIENT_RETRY_DELAY_MS = 4_000;
export const DEFAULT_LOCAL_TUNNEL_CHECK_TIMEOUT_MS = 500;

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

/**
 * Fast loopback TCP connect check against the local Mihomo mixed port (`127.0.0.1:${port}`).
 * Fails closed (`false`) if the port is invalid, the host is non-loopback, connection is refused,
 * or the timeout expires.
 */
export function probeLocalLoopbackTcpPort(
  port: number,
  timeoutMs = DEFAULT_LOCAL_TUNNEL_CHECK_TIMEOUT_MS,
  host = '127.0.0.1',
): Promise<boolean> {
  const normalizedHost = host.trim().replace(/^\[|\]$/g, '').toLowerCase() || '127.0.0.1';
  if (
    !ALLOWED_LOOPBACK_HOSTS.has(normalizedHost) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    return Promise.resolve(false);
  }

  return new Promise<boolean>((resolve) => {
    let settled = false;
    const socket = net.createConnection({ host: normalizedHost, port });
    const finish = (alive: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners();
      socket.destroy();
      resolve(alive);
    };
    const timer = setTimeout(() => finish(false), Math.max(10, Math.floor(timeoutMs)));
    timer.unref?.();
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

function isLocalProxyConnectionRefusedError(errorText: string | null | undefined): boolean {
  if (typeof errorText !== 'string' || errorText.trim().length === 0) {
    return false;
  }
  return /\bECONNREFUSED\b/i.test(errorText);
}

function normalizeNonEmpty(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeCountryCode(value: string | null | undefined): string | null {
  const normalized = normalizeNonEmpty(value);
  return normalized ? normalized.toUpperCase() : null;
}

function evaluateSingleTargetDrift(
  target: ActiveWatchdogTarget,
  egress: EgressCheckResult,
): { reason: WatchdogTripReason; detail: string } | null {
  const currentIp = normalizeNonEmpty(egress.exitIp);
  const currentTz = normalizeNonEmpty(egress.timezone);

  // 1. Probe failed or missing mandatory exitIp / timezone
  if (!egress.ok || !currentIp || !currentTz) {
    const errSuffix = normalizeNonEmpty(egress.error) ?? 'missing verified exit IP or timezone';
    return {
      reason: 'probe-failed',
      detail: `Continuous egress probe failed for "${target.profileName}": ${errSuffix}.`,
    };
  }

  // 2. Country or IANA timezone drifted (enforced across all lock modes)
  const baselineCountry = normalizeCountryCode(target.baselineCountryCode);
  const currentCountry = normalizeCountryCode(egress.countryCode);
  if (baselineCountry && currentCountry !== baselineCountry) {
    return {
      reason: 'country-or-tz-changed',
      detail: `Egress country drifted for "${target.profileName}": expected ${baselineCountry}, got ${currentCountry ?? 'unknown'} (IP ${currentIp}).`,
    };
  }

  const baselineTz = normalizeNonEmpty(target.baselineTimezone);
  if (!baselineTz || !currentTz || currentTz !== baselineTz) {
    return {
      reason: 'country-or-tz-changed',
      detail: `Egress timezone drifted for "${target.profileName}": expected ${baselineTz ?? 'missing-baseline'}, got ${currentTz ?? 'unknown'} (IP ${currentIp}).`,
    };
  }

  // 3. ASN changed or missing (fail-closed under 'strict-asn-tz' and 'strict-ip')
  const baselineAsn = normalizeNonEmpty(target.baselineAsn);
  const currentAsn = normalizeNonEmpty(egress.asn);
  if (
    (target.egressLockMode === 'strict-asn-tz' || target.egressLockMode === 'strict-ip') &&
    (!baselineAsn || !currentAsn || currentAsn !== baselineAsn)
  ) {
    return {
      reason: 'asn-changed',
      detail: `Egress ASN drifted under ${target.egressLockMode} policy for "${target.profileName}": expected ${baselineAsn ?? 'missing-baseline'}, got ${currentAsn ?? 'unknown'} (IP ${currentIp}).`,
    };
  }

  // 4. Exit IP changed or missing (fail-closed under 'strict-ip')
  const baselineIp = normalizeNonEmpty(target.baselineExitIp);
  if (
    target.egressLockMode === 'strict-ip' &&
    (!baselineIp || !currentIp || currentIp !== baselineIp)
  ) {
    return {
      reason: 'ip-changed',
      detail: `Egress exit IP drifted under strict-ip lock for "${target.profileName}": expected ${baselineIp ?? 'missing-baseline'}, got ${currentIp}.`,
    };
  }

  return null;
}

export class EgressDriftWatchdog {
  private readonly baseIntervalMs: number;
  private readonly jitterMs: number;
  private readonly maxAlerts: number;
  private readonly maxConcurrency: number;
  private readonly retryDelayMs: number;
  private readonly localTunnelCheckTimeoutMs: number;
  private readonly nowFn: () => number;
  private readonly randomFn: () => number;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly checkLocalTunnelAliveFn: (target: ActiveWatchdogTarget) => Promise<boolean>;
  private readonly options: EgressDriftWatchdogOptions;

  private running = false;
  private sweepTimer: ReturnType<typeof setTimeout> | null = null;
  private activeSweepPromise: Promise<void> | null = null;
  private lastSweepAt: string | null = null;
  private totalSweeps = 0;
  private totalSeveredCount = 0;
  private alerts: EgressWatchdogAlert[] = [];
  private firstSeenSeqByProfile = new Map<string, number>();
  private transientProbeStrikes = new Map<string, number>();
  private nextSeenSeq = 1;

  constructor(options: EgressDriftWatchdogOptions) {
    this.options = options;
    this.baseIntervalMs = Math.max(25, options.baseIntervalMs ?? DEFAULT_BASE_INTERVAL_MS);
    this.jitterMs = Math.max(0, options.jitterMs ?? DEFAULT_JITTER_MS);
    this.maxAlerts = Math.max(1, options.maxAlerts ?? DEFAULT_MAX_ALERTS);
    this.maxConcurrency = Math.max(1, Math.floor(options.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY));
    this.retryDelayMs = Math.max(
      0,
      Math.floor(options.retryDelayMs ?? DEFAULT_TRANSIENT_RETRY_DELAY_MS),
    );
    this.localTunnelCheckTimeoutMs = Math.max(
      10,
      Math.floor(options.localTunnelCheckTimeoutMs ?? DEFAULT_LOCAL_TUNNEL_CHECK_TIMEOUT_MS),
    );
    this.nowFn = options.now ?? (() => Date.now());
    this.randomFn = options.random ?? (() => Math.random());
    this.sleepFn = options.sleep ?? defaultSleep;
    this.checkLocalTunnelAliveFn =
      options.checkLocalTunnelAlive ??
      ((target: ActiveWatchdogTarget) => {
        if (typeof target.mixedPort !== 'number' || !Number.isInteger(target.mixedPort)) {
          return Promise.resolve(false);
        }
        return probeLocalLoopbackTcpPort(
          target.mixedPort,
          this.localTunnelCheckTimeoutMs,
          target.proxyHost ?? '127.0.0.1',
        );
      });
  }

  public getTransientProbeStrikes(profileId: string): number {
    return this.transientProbeStrikes.get(profileId) ?? 0;
  }

  public start(): void {
    if (this.running) return;
    this.running = true;
    this.scheduleNextSweep();
  }

  public stop(): void {
    this.running = false;
    if (this.sweepTimer !== null) {
      clearTimeout(this.sweepTimer);
      this.sweepTimer = null;
    }
  }

  public getState(): EgressWatchdogState {
    const activeIds = this.safeListActiveTargets().map((t) => t.profileId);
    return {
      running: this.running,
      monitoredProfileIds: activeIds,
      lastSweepAt: this.lastSweepAt,
      totalSweeps: this.totalSweeps,
      totalSeveredCount: this.totalSeveredCount,
      alerts: [...this.alerts],
    };
  }

  public clearAlerts(): EgressWatchdogState {
    this.alerts = [];
    return this.getState();
  }

  public async probeNow(): Promise<EgressWatchdogState> {
    if (this.activeSweepPromise !== null) {
      await this.activeSweepPromise;
    }
    await this.runSweepOnce();
    return this.getState();
  }

  public async handleAction(
    action: 'status' | 'probe-now' | 'clear-alerts',
  ): Promise<EgressWatchdogState> {
    if (action === 'probe-now') {
      return this.probeNow();
    }
    if (action === 'clear-alerts') {
      return this.clearAlerts();
    }
    return this.getState();
  }

  private computeNextDelayMs(): number {
    if (this.jitterMs === 0) {
      return this.baseIntervalMs;
    }
    // Symmetric jitter in [-jitterMs, +jitterMs], clamped >= 25ms
    const offset = Math.round((this.randomFn() * 2 - 1) * this.jitterMs);
    return Math.max(25, this.baseIntervalMs + offset);
  }

  private scheduleNextSweep(): void {
    if (!this.running || this.sweepTimer !== null) {
      return;
    }
    const delayMs = this.computeNextDelayMs();
    const timer = setTimeout(() => {
      this.sweepTimer = null;
      if (!this.running) return;
      void this.runSweepOnce().finally(() => {
        if (this.running) {
          this.scheduleNextSweep();
        }
      });
    }, delayMs);
    timer.unref?.();
    this.sweepTimer = timer;
  }

  private safeListActiveTargets(): ActiveWatchdogTarget[] {
    try {
      return this.options.listActiveTargets();
    } catch {
      return [];
    }
  }

  private isTargetStillActive(profileId: string): boolean {
    return this.safeListActiveTargets().some((t) => t.profileId === profileId);
  }

  private syncSeenOrder(targets: readonly ActiveWatchdogTarget[]): Map<string, number> {
    const currentIds = new Set(targets.map((t) => t.profileId));
    for (const knownId of this.firstSeenSeqByProfile.keys()) {
      if (!currentIds.has(knownId)) {
        this.firstSeenSeqByProfile.delete(knownId);
      }
    }
    for (const strikeId of this.transientProbeStrikes.keys()) {
      if (!currentIds.has(strikeId)) {
        this.transientProbeStrikes.delete(strikeId);
      }
    }
    for (const target of targets) {
      if (!this.firstSeenSeqByProfile.has(target.profileId)) {
        this.firstSeenSeqByProfile.set(target.profileId, this.nextSeenSeq++);
      }
    }
    return new Map(this.firstSeenSeqByProfile);
  }

  private async probeTargetSafely(
    profileId: string,
    probeOptions: ProbeProfileEgressOptions,
  ): Promise<EgressCheckResult> {
    try {
      return await this.options.probeProfileEgress(profileId, probeOptions);
    } catch (err) {
      return {
        ok: false,
        exitIp: null,
        countryCode: null,
        countryName: null,
        city: null,
        asn: null,
        timezone: null,
        alignedLocale: null,
        alignedBrowserLang: null,
        latencyMs: null,
        checkedAt: new Date(this.nowFn()).toISOString(),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async safeCheckLocalTunnelAlive(target: ActiveWatchdogTarget): Promise<boolean> {
    try {
      return Boolean(await this.checkLocalTunnelAliveFn(target));
    } catch {
      return false;
    }
  }

  private runSweepOnce(): Promise<void> {
    if (this.activeSweepPromise !== null) {
      return this.activeSweepPromise;
    }
    const task = this.executeSweep().finally(() => {
      if (this.activeSweepPromise === task) {
        this.activeSweepPromise = null;
      }
    });
    this.activeSweepPromise = task;
    return task;
  }

  private async executeSweep(): Promise<void> {
    const targets = this.safeListActiveTargets();
    const seenSnapshot = this.syncSeenOrder(targets);
    this.totalSweeps += 1;
    this.lastSweepAt = new Date(this.nowFn()).toISOString();

    if (targets.length === 0) {
      return;
    }

    const healthySurvivors: EvaluatedTargetProbe[] = [];
    let cursor = 0;

    const workerCount = Math.min(this.maxConcurrency, targets.length);
    const workers = Array.from({ length: workerCount }, async () => {
      while (cursor < targets.length) {
        const listIndex = cursor++;
        const target = targets[listIndex]!;
        const egress = await this.probeTargetSafely(target.profileId, {
          attempt: 1,
          providerOffset: 0,
        });

        // Re-check target is still active before evaluating or tripping
        if (!this.isTargetStillActive(target.profileId)) {
          this.firstSeenSeqByProfile.delete(target.profileId);
          this.transientProbeStrikes.delete(target.profileId);
          continue;
        }

        const drift = evaluateSingleTargetDrift(target, egress);
        if (drift === null) {
          this.transientProbeStrikes.delete(target.profileId);
          healthySurvivors.push({
            target,
            listIndex,
            firstSeenSeq: seenSnapshot.get(target.profileId) ?? listIndex,
            egress,
          });
          continue;
        }

        // ZERO-TOLERANCE IMMEDIATE SEVERING (single strike, NO hysteresis!) for confirmed drift:
        // ip-changed, asn-changed, country-or-tz-changed.
        if (drift.reason !== 'probe-failed') {
          this.transientProbeStrikes.delete(target.profileId);
          await this.tripTarget({
            target,
            egress,
            reason: drift.reason,
            collidingProfileId: null,
            detail: drift.detail,
          });
          continue;
        }

        // ONLY for 'probe-failed': verify local Mihomo loopback tunnel is still accepting TCP connections.
        // Local proxy dead / ECONNREFUSED => ZERO-TOLERANCE IMMEDIATE SEVERING on strike 1!
        const localTunnelAlive = isLocalProxyConnectionRefusedError(egress.error)
          ? false
          : await this.safeCheckLocalTunnelAlive(target);

        if (!localTunnelAlive) {
          this.transientProbeStrikes.delete(target.profileId);
          await this.tripTarget({
            target,
            egress,
            reason: 'probe-failed',
            collidingProfileId: null,
            detail: drift.detail,
          });
          continue;
        }

        // Local tunnel is alive -> record strike 1, wait retryDelayMs, and perform a single strike-2
        // retry with rotated GeoIP provider offset to eliminate transient GeoIP 429/timeout false severs.
        this.transientProbeStrikes.set(target.profileId, 1);
        await this.sleepFn(this.retryDelayMs);

        if (!this.isTargetStillActive(target.profileId)) {
          this.firstSeenSeqByProfile.delete(target.profileId);
          this.transientProbeStrikes.delete(target.profileId);
          continue;
        }

        const retryEgress = await this.probeTargetSafely(target.profileId, {
          attempt: 2,
          providerOffset: 1,
        });

        if (!this.isTargetStillActive(target.profileId)) {
          this.firstSeenSeqByProfile.delete(target.profileId);
          this.transientProbeStrikes.delete(target.profileId);
          continue;
        }

        const retryDrift = evaluateSingleTargetDrift(target, retryEgress);
        if (retryDrift === null) {
          this.transientProbeStrikes.delete(target.profileId);
          healthySurvivors.push({
            target,
            listIndex,
            firstSeenSeq: seenSnapshot.get(target.profileId) ?? listIndex,
            egress: retryEgress,
          });
          continue;
        }

        this.transientProbeStrikes.set(target.profileId, 2);
        await this.tripTarget({
          target,
          egress: retryEgress,
          reason: retryDrift.reason,
          collidingProfileId: null,
          detail:
            retryDrift.reason === 'probe-failed'
              ? `${retryDrift.detail} (confirmed after strike-2 GeoIP retry)`
              : retryDrift.detail,
        });
      }
    });

    await Promise.all(workers);

    // 5. Fleet-wide active exitIp collision detection across surviving active profiles
    const byExitIp = new Map<string, EvaluatedTargetProbe[]>();
    for (const entry of healthySurvivors) {
      const ip = normalizeNonEmpty(entry.egress.exitIp);
      if (!ip) continue;
      if (!this.isTargetStillActive(entry.target.profileId)) {
        continue;
      }
      const bucket = byExitIp.get(ip);
      if (bucket) {
        bucket.push(entry);
      } else {
        byExitIp.set(ip, [entry]);
      }
    }

    const collisionTrips: PendingTrip[] = [];
    for (const [sharedIp, group] of byExitIp.entries()) {
      const stillActiveGroup = group.filter((item) =>
        this.isTargetStillActive(item.target.profileId),
      );
      if (stillActiveGroup.length < 2) {
        continue;
      }

      const allHaveExplicitActivation = stillActiveGroup.every(
        (item) => typeof item.target.activatedAtMs === 'number' && Number.isFinite(item.target.activatedAtMs),
      );

      if (allHaveExplicitActivation) {
        const sortedByTime = [...stillActiveGroup].sort(
          (a, b) => a.target.activatedAtMs! - b.target.activatedAtMs!,
        );
        const earliestMs = sortedByTime[0]!.target.activatedAtMs!;
        const tiedEarliest = sortedByTime.filter((x) => x.target.activatedAtMs === earliestMs);

        if (tiedEarliest.length >= 2) {
          // Ambiguous simultaneous activation -> fail-closed by tripping all colliding profiles
          for (let i = 0; i < sortedByTime.length; i += 1) {
            const victim = sortedByTime[i]!;
            const peer = sortedByTime[i === 0 ? 1 : 0]!;
            collisionTrips.push({
              target: victim.target,
              egress: victim.egress,
              reason: 'fleet-ip-collision',
              collidingProfileId: peer.target.profileId,
              detail: `Fleet exit IP collision detected on ${sharedIp}: "${victim.target.profileName}" shares active exit IP with "${peer.target.profileName}".`,
            });
          }
          continue;
        }

        const primary = sortedByTime[0]!;
        for (const newer of sortedByTime.slice(1)) {
          collisionTrips.push({
            target: newer.target,
            egress: newer.egress,
            reason: 'fleet-ip-collision',
            collidingProfileId: primary.target.profileId,
            detail: `Fleet exit IP collision detected on ${sharedIp}: newer profile "${newer.target.profileName}" collided with active profile "${primary.target.profileName}".`,
          });
        }
        continue;
      }

      // Deterministic ordering by cross-sweep establishment sequence, then listActiveTargets() order
      const ordered = [...stillActiveGroup].sort((a, b) => {
        if (a.firstSeenSeq !== b.firstSeenSeq) {
          return a.firstSeenSeq - b.firstSeenSeq;
        }
        return a.listIndex - b.listIndex;
      });
      const established = ordered[0]!;
      for (const secondary of ordered.slice(1)) {
        collisionTrips.push({
          target: secondary.target,
          egress: secondary.egress,
          reason: 'fleet-ip-collision',
          collidingProfileId: established.target.profileId,
          detail: `Fleet exit IP collision detected on ${sharedIp}: "${secondary.target.profileName}" collided with active profile "${established.target.profileName}".`,
        });
      }
    }

    for (const trip of collisionTrips) {
      await this.tripTarget(trip);
    }
  }

  private async tripTarget(trip: PendingTrip): Promise<void> {
    const { target, egress, reason, collidingProfileId, detail } = trip;
    if (!this.isTargetStillActive(target.profileId)) {
      this.firstSeenSeqByProfile.delete(target.profileId);
      this.transientProbeStrikes.delete(target.profileId);
      return;
    }

    // HARD ORDERING INVARIANT: sever open sockets (HTTP/2, SSE, WebSocket) BEFORE teardown callback!
    try {
      await this.options.severActiveSockets(target.profileId);
    } catch {
      // Proceed to full teardown even if socket sever threw
    }

    const alert: EgressWatchdogAlert = {
      id: crypto.randomUUID(),
      profileId: target.profileId,
      profileName: target.profileName,
      reason,
      previousExitIp: normalizeNonEmpty(target.baselineExitIp),
      currentExitIp: normalizeNonEmpty(egress?.exitIp),
      previousAsn: normalizeNonEmpty(target.baselineAsn),
      currentAsn: normalizeNonEmpty(egress?.asn),
      collidingProfileId,
      severedAt: new Date(this.nowFn()).toISOString(),
      detail,
    };

    this.alerts = [alert, ...this.alerts].slice(0, this.maxAlerts);
    this.totalSeveredCount += 1;
    this.firstSeenSeqByProfile.delete(target.profileId);
    this.transientProbeStrikes.delete(target.profileId);

    try {
      this.options.onAlertRecorded?.(alert);
    } catch {
      // Isolate optional observer error
    }

    try {
      await this.options.onDriftSevered(alert);
    } catch {
      // Isolate teardown error so remaining colliding/drifting targets in the sweep still sever cleanly
    }
  }
}
