import crypto from 'node:crypto';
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
}

export interface EgressDriftWatchdogOptions {
  baseIntervalMs?: number;
  jitterMs?: number;
  maxAlerts?: number;
  maxConcurrency?: number;
  now?: () => number;
  random?: () => number;
  listActiveTargets: () => ActiveWatchdogTarget[];
  probeProfileEgress: (profileId: string) => Promise<EgressCheckResult>;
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
  private readonly nowFn: () => number;
  private readonly randomFn: () => number;
  private readonly options: EgressDriftWatchdogOptions;

  private running = false;
  private sweepTimer: ReturnType<typeof setTimeout> | null = null;
  private activeSweepPromise: Promise<void> | null = null;
  private lastSweepAt: string | null = null;
  private totalSweeps = 0;
  private totalSeveredCount = 0;
  private alerts: EgressWatchdogAlert[] = [];
  private firstSeenSeqByProfile = new Map<string, number>();
  private nextSeenSeq = 1;

  constructor(options: EgressDriftWatchdogOptions) {
    this.options = options;
    this.baseIntervalMs = Math.max(25, options.baseIntervalMs ?? DEFAULT_BASE_INTERVAL_MS);
    this.jitterMs = Math.max(0, options.jitterMs ?? DEFAULT_JITTER_MS);
    this.maxAlerts = Math.max(1, options.maxAlerts ?? DEFAULT_MAX_ALERTS);
    this.maxConcurrency = Math.max(1, Math.floor(options.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY));
    this.nowFn = options.now ?? (() => Date.now());
    this.randomFn = options.random ?? (() => Math.random());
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
    for (const target of targets) {
      if (!this.firstSeenSeqByProfile.has(target.profileId)) {
        this.firstSeenSeqByProfile.set(target.profileId, this.nextSeenSeq++);
      }
    }
    return new Map(this.firstSeenSeqByProfile);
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
    const immediateTrips: PendingTrip[] = [];
    let cursor = 0;

    const workerCount = Math.min(this.maxConcurrency, targets.length);
    const workers = Array.from({ length: workerCount }, async () => {
      while (cursor < targets.length) {
        const listIndex = cursor++;
        const target = targets[listIndex]!;
        let egress: EgressCheckResult;
        try {
          egress = await this.options.probeProfileEgress(target.profileId);
        } catch (err) {
          egress = {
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

        // Re-check target is still active before evaluating or tripping
        if (!this.isTargetStillActive(target.profileId)) {
          this.firstSeenSeqByProfile.delete(target.profileId);
          continue;
        }

        const drift = evaluateSingleTargetDrift(target, egress);
        if (drift !== null) {
          immediateTrips.push({
            target,
            egress,
            reason: drift.reason,
            collidingProfileId: null,
            detail: drift.detail,
          });
        } else {
          healthySurvivors.push({
            target,
            listIndex,
            firstSeenSeq: seenSnapshot.get(target.profileId) ?? listIndex,
            egress,
          });
        }
      }
    });

    await Promise.all(workers);

    // Trip per-profile drift violations immediately
    for (const trip of immediateTrips) {
      await this.tripTarget(trip);
    }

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
