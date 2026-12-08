import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  OS_PLATFORM_VERSIONS_BY_PERSONA,
  SAFE_DEVICE_MEMORY_BUCKETS,
  generateFingerprint,
  resolvePersonaArchitecture,
  resolvePersonaPlatformVersion,
  selectDeterministicHardwareGpuTuple,
} from '@claudedeck/fingerprint';
import { ProfileSchema, type AlignedGeoLocale, type OsPersona, type Profile } from '@claudedeck/shared';
import { buildPageWorldPolicyScript } from '../preload/isolated-window-preload.js';
import {
  IsolatedWindowManager,
  buildChromeUserAgentMetadata,
  buildIsolatedPageWorldScript,
  buildSelfTestHtml,
  deriveProfileHardwareProfile,
  enqueuePendingPartitionDeleteSync,
  extractChromeFullVersion,
  formatSecChUaFullVersionList,
  resolveProfilePartition,
  resolveProfilePartitionDirName,
  sanitizeIsolatedUserAgent,
  sweepPendingPartitionDeletesSync,
  type ElectronRuntimeLike,
  type IsolatedBrowserWindowLike,
  type IsolatedWindowSessionLike,
} from './isolated-window-manager.js';

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors on temp directories
    }
  }
});

function makeProfile(opts?: {
  id?: string;
  name?: string;
  osPersona?: OsPersona;
  partitionEpoch?: number;
  webgl?: 'native' | 'disabled';
  canvas?: 'native' | 'block-readback';
  mixedPort?: number;
  dnsPort?: number;
}): Profile {
  const nowIso = new Date().toISOString();
  const fp = generateFingerprint({
    webgl: opts?.webgl ?? 'native',
    canvas: opts?.canvas ?? 'native',
    ...(opts?.osPersona ? { osPersona: opts.osPersona } : {}),
  });
  return ProfileSchema.parse({
    id: opts?.id ?? crypto.randomUUID(),
    name: opts?.name ?? 'Wave2A-Profile',
    group: 'Default',
    tags: [],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'preview-sandbox',
    partitionEpoch: opts?.partitionEpoch ?? 0,
    fingerprint: fp,
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: '198.51.100.42',
      resolvedCountryCode: 'US',
      resolvedCity: 'San Francisco',
      resolvedAsn: 'AS15169',
      resolvedTimezone: 'America/Los_Angeles',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: 'node-1',
      expectedCountryCode: 'US',
      dedicatedMixedPort: opts?.mixedPort ?? 24200,
      dedicatedDnsPort: opts?.dnsPort ?? 34200,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {
      email: null,
      plan: null,
      desktopAuthorized: false,
      codeAuthorized: false,
      autoDispatch: false,
    },
    status: 'stopped',
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

const DEFAULT_GEO: AlignedGeoLocale = {
  tz: 'America/Los_Angeles',
  posixLocale: 'en_US.UTF-8',
  browserLang: 'en-US',
  acceptLanguage: 'en-US,en;q=0.9',
};

interface MockSessionState {
  partition: string;
  session: IsolatedWindowSessionLike;
  onBeforeRequestHandler:
    | ((
        details: { url: string; resourceType?: string },
        callback: (response: { cancel?: boolean }) => void,
      ) => void)
    | null;
  listeners: Map<string, Array<(...args: unknown[]) => void>>;
  onCallCountByEvent: Map<string, number>;
  clearStorageDataCalls: number;
  clearCacheCalls: number;
  flushStorageDataCalls: number;
  closeAllConnectionsCalls: number;
  lastSetUserAgent: { ua: string; acceptLanguages?: string } | null;
}

function createMockElectron(rawUserAgent =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude-VM/0.3.0 Chrome/156.0.7200.84 Electron/45.6.1 Safari/537.36',
) {
  const sessions = new Map<string, MockSessionState>();
  const createdWindows: Array<{
    win: IsolatedBrowserWindowLike;
    cdpCommands: Array<{ method: string; params?: Record<string, unknown>; sessionId?: string }>;
  }> = [];
  let nextWinId = 100;

  const runtime: ElectronRuntimeLike = {
    app: {
      isPackaged: false,
      getName: () => 'Claude-VM',
    },
    BrowserWindow: class MockBW implements IsolatedBrowserWindowLike {
      public readonly id = nextWinId++;
      private destroyed = false;
      private readonly winListeners = new Map<string, Array<(...args: unknown[]) => void>>();
      public readonly cdpCommands: Array<{
        method: string;
        params?: Record<string, unknown>;
        sessionId?: string;
      }> = [];
      public readonly webContents = {
        debugger: {
          attached: false,
          isAttached() {
            return this.attached;
          },
          attach() {
            this.attached = true;
          },
          detach() {
            this.attached = false;
          },
          sendCommand: async (
            method: string,
            commandParams?: Record<string, unknown>,
            sessionId?: string,
          ) => {
            this.cdpCommands.push({ method, params: commandParams, sessionId });
            return {};
          },
          on() {},
        },
        setWebRTCIPHandlingPolicy() {},
        setWindowOpenHandler() {},
        on() {},
        async loadURL() {},
      };

      constructor() {
        createdWindows.push({ win: this, cdpCommands: this.cdpCommands });
      }

      isDestroyed() {
        return this.destroyed;
      }
      async loadURL() {}
      setBounds() {}
      show() {}
      close() {
        this.destroyed = true;
        for (const fn of this.winListeners.get('closed') ?? []) {
          fn();
        }
      }
      destroy() {
        this.destroyed = true;
      }
      on(event: string, listener: (...args: unknown[]) => void) {
        const list = this.winListeners.get(event) ?? [];
        list.push(listener);
        this.winListeners.set(event, list);
      }
      once(event: string, listener: (...args: unknown[]) => void) {
        const wrapped = (...args: unknown[]) => {
          this.removeListener(event, wrapped);
          listener(...args);
        };
        this.on(event, wrapped);
      }
      removeListener(event: string, listener: (...args: unknown[]) => void) {
        const list = this.winListeners.get(event);
        if (!list) return;
        const idx = list.indexOf(listener);
        if (idx >= 0) list.splice(idx, 1);
      }
    },
    session: {
      fromPartition(partition: string): IsolatedWindowSessionLike {
        const existing = sessions.get(partition);
        if (existing) {
          return existing.session;
        }
        const state: MockSessionState = {
          partition,
          onBeforeRequestHandler: null,
          listeners: new Map(),
          onCallCountByEvent: new Map(),
          clearStorageDataCalls: 0,
          clearCacheCalls: 0,
          flushStorageDataCalls: 0,
          closeAllConnectionsCalls: 0,
          lastSetUserAgent: null,
          session: {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            getUserAgent: () => rawUserAgent,
            setUserAgent: (ua: string, acceptLanguages?: string) => {
              state.lastSetUserAgent = { ua, acceptLanguages };
            },
            on(event: string, listener: (...args: unknown[]) => void) {
              state.onCallCountByEvent.set(event, (state.onCallCountByEvent.get(event) ?? 0) + 1);
              const list = state.listeners.get(event) ?? [];
              list.push(listener);
              state.listeners.set(event, list);
            },
            removeListener(event: string, listener: (...args: unknown[]) => void) {
              const list = state.listeners.get(event);
              if (!list) return;
              const idx = list.indexOf(listener);
              if (idx >= 0) list.splice(idx, 1);
            },
            webRequest: {
              onBeforeRequest(listener) {
                state.onBeforeRequestHandler = listener;
              },
            },
            async clearStorageData() {
              state.clearStorageDataCalls += 1;
            },
            async clearCache() {
              state.clearCacheCalls += 1;
            },
            async clearAuthCache() {},
            async clearHostResolverCache() {},
            async closeAllConnections() {
              state.closeAllConnectionsCalls += 1;
            },
            async clearCodeCaches() {},
            flushStorageData() {
              state.flushStorageDataCalls += 1;
            },
          },
        };
        sessions.set(partition, state);
        return state.session;
      },
    },
    screen: {
      getPrimaryDisplay: () => ({ workArea: { x: 0, y: 0, width: 1920, height: 1080 } }),
    },
  };

  return { runtime, sessions, createdWindows };
}

describe('P0-5: Partition Epoch, Pending Delete Sweep, Owner-Scoped allowedDataUrls & Download Multiplexer', () => {
  it('resolves backward-compatible epoch-0 partitions and suffixed epoch>0 partitions', () => {
    expect(resolveProfilePartition('prof-1')).toBe('persist:claudedeck-p-prof-1');
    expect(resolveProfilePartition('prof-1', 0)).toBe('persist:claudedeck-p-prof-1');
    expect(resolveProfilePartition('prof-1', 1)).toBe('persist:claudedeck-p-prof-1-e1');
    expect(resolveProfilePartition('prof-1', 4)).toBe('persist:claudedeck-p-prof-1-e4');
    expect(resolveProfilePartition('prof-1', -2)).toBe('persist:claudedeck-p-prof-1');
    expect(resolveProfilePartition('prof-1', 1.5)).toBe('persist:claudedeck-p-prof-1');

    expect(resolveProfilePartitionDirName('prof-1', 0)).toBe('claudedeck-p-prof-1');
    expect(resolveProfilePartitionDirName('prof-1', 3)).toBe('claudedeck-p-prof-1-e3');
  });

  it('sweeps queued partition directories, preserves live partitions, rejects path traversal, and cleans up empty queue file', () => {
    const userDataDir = createTempDir('cd-sweep-');
    const partitionsDir = path.join(userDataDir, 'Partitions');
    const deadOldDir = path.join(partitionsDir, 'claudedeck-p-dead-e0');
    const deadNewDir = path.join(partitionsDir, 'claudedeck-p-dead-e1');
    const liveDir = path.join(partitionsDir, 'claudedeck-p-live-e2');
    const outsideSecretDir = path.join(userDataDir, 'important-outside');

    fs.mkdirSync(deadOldDir, { recursive: true });
    fs.mkdirSync(deadNewDir, { recursive: true });
    fs.mkdirSync(liveDir, { recursive: true });
    fs.mkdirSync(outsideSecretDir, { recursive: true });
    fs.writeFileSync(path.join(deadOldDir, 'Cookies'), 'old-cookie');
    fs.writeFileSync(path.join(liveDir, 'Cookies'), 'live-cookie');
    fs.writeFileSync(path.join(outsideSecretDir, 'state.json'), '{}');

    // Enqueue valid names and reject traversal via enqueuePendingPartitionDeleteSync
    expect(enqueuePendingPartitionDeleteSync(userDataDir, 'claudedeck-p-dead-e0')).toBe(true);
    expect(enqueuePendingPartitionDeleteSync(userDataDir, 'persist:claudedeck-p-dead-e1')).toBe(true);
    expect(enqueuePendingPartitionDeleteSync(userDataDir, '../important-outside')).toBe(false);
    expect(enqueuePendingPartitionDeleteSync(userDataDir, 'claudedeck-p-../important-outside')).toBe(false);

    // Manually tamper queue file with live entry + path traversal payloads to test sweeper defense-in-depth
    const queuePath = path.join(userDataDir, 'pending-partition-deletes.json');
    fs.writeFileSync(
      queuePath,
      JSON.stringify([
        'claudedeck-p-dead-e0',
        'claudedeck-p-dead-e1',
        'claudedeck-p-live-e2',
        '../important-outside',
        'claudedeck-p-../../etc',
        'claudedeck-p-foo/bar',
        'not-a-claudedeck-partition',
      ]),
      'utf8',
    );

    const firstSweep = sweepPendingPartitionDeletesSync(userDataDir, [
      'persist:claudedeck-p-live-e2',
    ]);
    expect(firstSweep.removed).toEqual(['claudedeck-p-dead-e0', 'claudedeck-p-dead-e1']);
    expect(firstSweep.remaining).toEqual(['claudedeck-p-live-e2']);
    expect(fs.existsSync(deadOldDir)).toBe(false);
    expect(fs.existsSync(deadNewDir)).toBe(false);
    expect(fs.existsSync(liveDir)).toBe(true);
    expect(fs.existsSync(outsideSecretDir)).toBe(true);
    expect(fs.existsSync(queuePath)).toBe(true);
    expect(JSON.parse(fs.readFileSync(queuePath, 'utf8'))).toEqual(['claudedeck-p-live-e2']);

    // Once claudedeck-p-live-e2 is no longer live, second sweep removes it and deletes queue file
    const secondSweep = sweepPendingPartitionDeletesSync(userDataDir, []);
    expect(secondSweep.removed).toEqual(['claudedeck-p-live-e2']);
    expect(secondSweep.remaining).toEqual([]);
    expect(fs.existsSync(liveDir)).toBe(false);
    expect(fs.existsSync(queuePath)).toBe(false);
  });

  it('uses profile.partitionEpoch in sessions/windows and queues instantiated old epochs in pending-partition-deletes.json on clearProfilePartition', async () => {
    const userDataDir = createTempDir('cd-epoch-');
    const mock = createMockElectron();
    const manager = new IsolatedWindowManager({
      electronModule: mock.runtime,
      userDataDir,
      show: false,
    });

    const profileId = '11111111-1111-4111-8111-111111111111';
    const profileEpoch1 = makeProfile({ id: profileId, partitionEpoch: 1 });
    const oldPartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${profileId}-e1`);
    fs.mkdirSync(oldPartDir, { recursive: true });
    fs.writeFileSync(path.join(oldPartDir, 'Network'), 'data');

    const info = await manager.openWindow(profileEpoch1, DEFAULT_GEO, {
      profileId: profileEpoch1.id,
      target: 'claude-web',
    });
    expect(info.partition).toBe(`persist:claudedeck-p-${profileId}-e1`);
    expect(mock.sessions.has(`persist:claudedeck-p-${profileId}-e1`)).toBe(true);

    // Clear epoch 1 after instantiating it -> flushes storage AND enqueues pending delete for next startup
    await manager.clearProfilePartition(profileEpoch1.id, { previousPartitionEpoch: 1 });
    const sesState = mock.sessions.get(`persist:claudedeck-p-${profileId}-e1`)!;
    expect(sesState.clearStorageDataCalls).toBe(1);
    expect(sesState.clearCacheCalls).toBe(1);
    expect(sesState.flushStorageDataCalls).toBe(1);

    const queuePath = path.join(userDataDir, 'pending-partition-deletes.json');
    expect(fs.existsSync(queuePath)).toBe(true);
    expect(JSON.parse(fs.readFileSync(queuePath, 'utf8'))).toEqual([
      `claudedeck-p-${profileId}-e1`,
    ]);

    // Simulate next startup sweep with profile now at epoch 2
    const newPartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${profileId}-e2`);
    fs.mkdirSync(newPartDir, { recursive: true });
    const sweep = sweepPendingPartitionDeletesSync(userDataDir, [
      resolveProfilePartition(profileEpoch1.id, 2),
    ]);
    expect(sweep.removed).toEqual([`claudedeck-p-${profileId}-e1`]);
    expect(fs.existsSync(oldPartDir)).toBe(false);
    expect(fs.existsSync(newPartDir)).toBe(true);
  });

  it('scopes allowedDataUrlsByPartition by (partition, ownerId) so isolated windows never revoke embedded browser tab data URLs', async () => {
    const mock = createMockElectron();
    const manager = new IsolatedWindowManager({
      electronModule: mock.runtime,
      show: false,
    });

    const profile = makeProfile({
      id: '22222222-2222-4222-8222-222222222222',
      partitionEpoch: 2,
    });
    const partition = resolveProfilePartition(profile.id, 2);
    const embeddedTabDataUrl = 'data:text/html;charset=utf-8,%3Ch1%3EEmbedded%20Self-Test%3C%2Fh1%3E';
    const embeddedTab2DataUrl = 'data:text/html;charset=utf-8,%3Ch1%3EOAuth%20OK%3C%2Fh1%3E';

    // Embedded tab 1 and tab 2 register their own owner-scoped data URLs
    manager.setAllowedDataUrls(partition, [embeddedTabDataUrl], 'embedded-tab:tab-1');
    manager.setAllowedDataUrls(partition, [embeddedTab2DataUrl], 'embedded-tab:tab-2');
    expect(manager.isDataUrlAllowed(partition, embeddedTabDataUrl)).toBe(true);
    expect(manager.isDataUrlAllowed(partition, embeddedTab2DataUrl)).toBe(true);

    // Opening AND closing an isolated window for the SAME profile/partition must NEVER revoke embedded tabs' URLs
    await manager.openWindow(profile, DEFAULT_GEO, {
      profileId: profile.id,
      target: 'self-test',
    });
    expect(manager.isDataUrlAllowed(partition, embeddedTabDataUrl)).toBe(true);
    expect(manager.isDataUrlAllowed(partition, embeddedTab2DataUrl)).toBe(true);

    // Verify live webRequest.onBeforeRequest allows embedded tab's data URL
    const sesState = mock.sessions.get(partition)!;
    let cancelResult: boolean | undefined;
    sesState.onBeforeRequestHandler?.({ url: embeddedTabDataUrl }, (res) => {
      cancelResult = res.cancel;
    });
    expect(cancelResult).toBe(false);

    // Closing the isolated window clears ONLY isolated-window:<profileId>, keeping embedded tabs intact!
    await manager.closeWindow(profile.id);
    expect(manager.isDataUrlAllowed(partition, embeddedTabDataUrl)).toBe(true);
    expect(manager.isDataUrlAllowed(partition, embeddedTab2DataUrl)).toBe(true);

    // Clearing embedded-tab:tab-1 leaves embedded-tab:tab-2 untouched
    manager.clearAllowedDataUrls(partition, 'embedded-tab:tab-1');
    expect(manager.isDataUrlAllowed(partition, embeddedTabDataUrl)).toBe(false);
    expect(manager.isDataUrlAllowed(partition, embeddedTab2DataUrl)).toBe(true);

    // Clearing entire partition (no ownerId) clears all remaining owners
    manager.clearAllowedDataUrls(partition);
    expect(manager.isDataUrlAllowed(partition, embeddedTab2DataUrl)).toBe(false);
  });

  it('multiplexes will-download via a single Electron Session listener per partition with clean disposer teardown', async () => {
    const mock = createMockElectron();
    const manager = new IsolatedWindowManager({
      electronModule: mock.runtime,
      show: false,
    });

    const profile = makeProfile({
      id: '33333333-3333-4333-8333-333333333333',
      partitionEpoch: 0,
    });
    const partition = resolveProfilePartition(profile.id, 0);

    const callsA: string[] = [];
    const callsB: string[] = [];

    // Register first listener BEFORE session is prepared
    const disposeA = manager.registerPartitionDownloadListener(partition, (_ev, item) => {
      callsA.push(String((item as unknown as { name: string }).name));
      throw new Error('boom in listener A must not break listener B');
    });

    await manager.prepareProfileIsolatedSession(profile, DEFAULT_GEO);

    // Register second listener AFTER session is prepared, and prepare session again (second tab)
    const disposeB = manager.registerPartitionDownloadListener(partition, (_ev, item) => {
      callsB.push(String((item as unknown as { name: string }).name));
    });
    await manager.prepareProfileIsolatedSession(profile, DEFAULT_GEO);

    const sesState = mock.sessions.get(partition)!;
    // Strictly ONE will-download listener attached to the Electron Session
    expect(sesState.onCallCountByEvent.get('will-download')).toBe(1);
    expect(sesState.listeners.get('will-download')).toHaveLength(1);

    // Emit will-download -> both listeners receive it despite A throwing
    const triggerDownload = (name: string) => {
      for (const fn of sesState.listeners.get('will-download') ?? []) {
        fn({}, { name }, {});
      }
    };
    triggerDownload('report.pdf');
    expect(callsA).toEqual(['report.pdf']);
    expect(callsB).toEqual(['report.pdf']);

    // Dispose A -> multiplexer stays attached for B
    disposeA();
    expect(sesState.listeners.get('will-download')).toHaveLength(1);
    triggerDownload('image.png');
    expect(callsA).toEqual(['report.pdf']);
    expect(callsB).toEqual(['report.pdf', 'image.png']);

    // Dispose B -> multiplexer detaches cleanly from Electron Session
    disposeB();
    expect(sesState.listeners.get('will-download')).toHaveLength(0);
  });
});

describe('Direction A2: Real Chrome Full Version, 2026 Client-Hints, W3C deviceMemory & Unified PatchRealm', () => {
  it('extracts real Chrome fullVersion BEFORE UA zeroing, aligns 2026 platformVersion & persona architecture, and caps deviceMemory to [4, 8]', async () => {
    const rawElectronUa =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude-VM/0.3.0 Chrome/156.0.7200.84 Electron/45.6.1 Safari/537.36';
    expect(extractChromeFullVersion(rawElectronUa)).toBe('156.0.7200.84');
    expect(sanitizeIsolatedUserAgent(rawElectronUa, 'Claude-VM')).toBe(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
    );
    // Even if input is already reduced or empty, extractChromeFullVersion never emits *.0.0.0
    expect(extractChromeFullVersion('Mozilla/5.0 Chrome/156.0.0.0 Safari/537.36')).not.toMatch(/\.0\.0\.0$/);
    expect(extractChromeFullVersion('')).not.toMatch(/\.0\.0\.0$/);

    const mock = createMockElectron(rawElectronUa);
    const manager = new IsolatedWindowManager({
      electronModule: mock.runtime,
      show: false,
    });

    for (const osPersona of ['macos', 'windows', 'linux'] as const) {
      const profile = makeProfile({ osPersona });
      const prepared = await manager.prepareProfileIsolatedSession(profile, DEFAULT_GEO);
      const tuple = selectDeterministicHardwareGpuTuple(profile.fingerprint.machineId, osPersona);

      // User-Agent string stays UA-reduced (Chrome/156.0.0.0) without Electron/Claude-VM tokens
      expect(prepared.cleanUa).toContain('Chrome/156.0.0.0');
      expect(prepared.cleanUa).not.toContain('Electron/');
      expect(prepared.cleanUa).not.toContain('Claude-VM/');

      // Client-Hints fullVersion & fullVersionList carry the REAL unreduced Chromium build
      expect(prepared.userAgentMetadata.fullVersion).toBe('156.0.7200.84');
      expect(prepared.userAgentMetadata.fullVersion).not.toMatch(/\.0\.0\.0$/);
      const chromeFullEntries = prepared.userAgentMetadata.fullVersionList.filter(
        (b) => b.brand === 'Chromium' || b.brand === 'Google Chrome',
      );
      expect(chromeFullEntries).toEqual([
        { brand: 'Chromium', version: '156.0.7200.84' },
        { brand: 'Google Chrome', version: '156.0.7200.84' },
      ]);
      const header = formatSecChUaFullVersionList(prepared.userAgentMetadata.fullVersionList);
      expect(header).toContain('"Chromium";v="156.0.7200.84"');
      expect(header).toContain('"Google Chrome";v="156.0.7200.84"');

      // Per-profile 2026 platformVersion from @claudedeck/fingerprint
      expect(prepared.userAgentMetadata.platformVersion).toBe(
        resolvePersonaPlatformVersion(osPersona, profile.fingerprint.machineId),
      );
      expect(OS_PLATFORM_VERSIONS_BY_PERSONA[osPersona]).toContain(
        prepared.userAgentMetadata.platformVersion,
      );

      // Persona architecture derived from persona + GPU tuple (never host process.arch!)
      const expectedArch = resolvePersonaArchitecture(osPersona, tuple);
      expect(prepared.userAgentMetadata.architecture).toBe(expectedArch.architecture);
      expect(prepared.userAgentMetadata.bitness).toBe('64');
      expect(prepared.userAgentMetadata.model).toBe('');
      if (osPersona === 'macos') {
        expect(prepared.userAgentMetadata.architecture).toBe('arm');
      } else {
        expect(prepared.userAgentMetadata.architecture).toBe('x86');
      }

      // W3C deviceMemory strictly in [4, 8], never 16
      expect(SAFE_DEVICE_MEMORY_BUCKETS).toContain(prepared.hardware.deviceMemory);
      expect(prepared.hardware.deviceMemory).toBeLessThanOrEqual(8);
    }

    // Verify 100 distinct machineIds NEVER emit deviceMemory = 16
    const observedMem = new Set<number>();
    for (let i = 0; i < 100; i += 1) {
      const id = crypto.createHash('md5').update(`w3c-mem-${i}`).digest('hex');
      const hw = deriveProfileHardwareProfile(id);
      expect(hw.deviceMemory === 4 || hw.deviceMemory === 8).toBe(true);
      observedMem.add(hw.deviceMemory);
    }
    expect(observedMem).toEqual(new Set([4, 8]));

    // Verify buildChromeUserAgentMetadata never emits .0.0.0 even when called directly with reduced UA
    const directMeta = buildChromeUserAgentMetadata(
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/156.0.0.0 Safari/537.36',
      'windows',
      { seed: 'seed-win-1' },
    );
    expect(directMeta.fullVersion).not.toMatch(/\.0\.0\.0$/);
    expect(directMeta.architecture).toBe('x86');
    expect(OS_PLATFORM_VERSIONS_BY_PERSONA.windows).toContain(directMeta.platformVersion);
  });

  it('folds buildDeepParityRealmPatchSource inside patchRealm(G) for top window AND dynamically created same-origin iframes with shared native toString WeakMap, WebGPU parity, ClientRects union, edge-only canvas, and O(1) DOM fast path', async () => {
    const mock = createMockElectron();
    const manager = new IsolatedWindowManager({
      electronModule: mock.runtime,
      show: false,
    });
    const profile = makeProfile({ osPersona: 'macos', webgl: 'native', canvas: 'native' });
    const prepared = await manager.prepareProfileIsolatedSession(profile, DEFAULT_GEO);

    // Unified single script — no concatenated second standalone script
    expect(prepared.pageWorldScript).toContain('patchDeepParityForRealm(G, markAsNative, maskedNativeFns)');
    expect(prepared.pageWorldScript).toContain('perturbEdgeSafeImageData');
    expect(prepared.pageWorldScript).toContain('childElementCount === 0');

    const createFullBrowserRealm = (topWin?: Record<string, unknown>) => {
      class RealmDOMRect {
        public readonly left: number;
        public readonly top: number;
        public readonly right: number;
        public readonly bottom: number;
        constructor(
          public x = 0,
          public y = 0,
          public width = 0,
          public height = 0,
        ) {
          this.left = Math.min(x, x + width);
          this.top = Math.min(y, y + height);
          this.right = Math.max(x, x + width);
          this.bottom = Math.max(y, y + height);
        }
      }
      class RealmDOMRectList {}
      class RealmWebGLRenderingContext {
        getParameter(pname: number) {
          if (pname === 0x9245) return 'Host Leak Vendor';
          if (pname === 0x9246) return 'Host Leak Renderer';
          return 1234;
        }
        getSupportedExtensions() {
          return ['WEBGL_debug_renderer_info', 'EXT_color_buffer_float', 'FAKE_LEAK_EXT'];
        }
        getExtension(name: string) {
          return { name };
        }
      }
      class RealmWebGL2RenderingContext extends RealmWebGLRenderingContext {}
      class RealmGPUAdapterInfo {
        get vendor() {
          return 'host-leak';
        }
        get architecture() {
          return 'host-arch';
        }
        get device() {
          return 'Host Physical GPU Secret';
        }
        get description() {
          return 'Host Physical Description Secret';
        }
      }
      class RealmGPUDevice {
        get adapterInfo() {
          return new RealmGPUAdapterInfo();
        }
        get features() {
          return new Set(['host-leak-feature']);
        }
        get limits() {
          return { maxTextureDimension2D: 4096 };
        }
      }
      class RealmGPUAdapter {
        get info() {
          return new RealmGPUAdapterInfo();
        }
        get features() {
          return new Set(['host-leak-feature']);
        }
        get limits() {
          return { maxTextureDimension2D: 4096 };
        }
        async requestDevice() {
          return new RealmGPUDevice();
        }
      }
      class RealmGPU {
        async requestAdapter() {
          return new RealmGPUAdapter();
        }
      }
      const gpuInst = new RealmGPU();
      class RealmNavigator {
        get userAgent() {
          return prepared.cleanUa;
        }
        get gpu() {
          return gpuInst;
        }
      }
      class RealmNode {
        public nodeType = 1;
        public childElementCount = 0;
        public childNodes: RealmNode[] = [];
        public tagName = 'DIV';
        public nodeName = 'DIV';
        appendChild(child: RealmNode) {
          this.childNodes.push(child);
          return child;
        }
      }
      class RealmElement extends RealmNode {
        public className = 'probe-heading';
        getClientRects() {
          return [
            new RealmDOMRect(10, 20, 100, 18),
            new RealmDOMRect(10, 40, 80, 18),
          ];
        }
        getBoundingClientRect() {
          return new RealmDOMRect(10, 20, 100, 38);
        }
      }

      let attachedChildWin: Record<string, unknown> | null = null;
      class RealmHTMLIFrameElement extends RealmElement {
        constructor() {
          super();
          this.tagName = 'IFRAME';
          this.nodeName = 'IFRAME';
        }
        get contentWindow() {
          return attachedChildWin;
        }
      }

      const navInst = new RealmNavigator();
      const win: Record<string, unknown> = {
        screen: { width: 2560, height: 1440 },
        navigator: navInst,
        devicePixelRatio: 1,
        DOMRect: RealmDOMRect,
        DOMRectList: RealmDOMRectList,
        WebGLRenderingContext: RealmWebGLRenderingContext,
        WebGL2RenderingContext: RealmWebGL2RenderingContext,
        GPU: RealmGPU,
        GPUAdapter: RealmGPUAdapter,
        GPUAdapterInfo: RealmGPUAdapterInfo,
        GPUDevice: RealmGPUDevice,
        Navigator: RealmNavigator,
        Node: RealmNode,
        Element: RealmElement,
        HTMLIFrameElement: RealmHTMLIFrameElement,
      };
      win.window = win;
      win.top = topWin ?? win;
      win.parent = topWin ?? win;

      const ctx = vm.createContext({
        ...win,
        window: win,
        globalThis: win,
      });
      for (const ctor of [
        'Object',
        'Function',
        'TypeError',
        'Error',
        'WeakMap',
        'WeakSet',
        'Symbol',
        'Reflect',
        'Math',
        'Number',
        'String',
        'Array',
        'Set',
        'Uint8Array',
        'Uint8ClampedArray',
        'Int32Array',
        'Float32Array',
        'Promise',
      ]) {
        win[ctor] = vm.runInContext(ctor, ctx);
      }

      return {
        ctx,
        win,
        setChildWindow: (cw: Record<string, unknown>) => {
          attachedChildWin = cw;
        },
        RealmElement,
        RealmWebGLRenderingContext,
        RealmGPUAdapterInfo,
        RealmHTMLIFrameElement,
      };
    };

    const topRealm = createFullBrowserRealm();
    vm.runInContext(prepared.pageWorldScript, topRealm.ctx);

    // Dynamically create an UNPATCHED same-origin child iframe realm and access iframe.contentWindow!
    const childRealm = createFullBrowserRealm(topRealm.win);
    topRealm.setChildWindow(childRealm.win);
    const iframeEl = new topRealm.RealmHTMLIFrameElement();
    const patchedChildWin = iframeEl.contentWindow as Record<string, unknown>;
    expect(patchedChildWin).toBe(childRealm.win);

    const iframeFnToString = (
      childRealm.win.Function as { prototype: { toString: (this: unknown) => string } }
    ).prototype.toString;
    const topFnToString = (
      topRealm.win.Function as { prototype: { toString: (this: unknown) => string } }
    ).prototype.toString;

    // 1. Cross-realm Function.prototype.toString returns [native code] in BOTH directions!
    expect(
      iframeFnToString.call(topRealm.RealmWebGLRenderingContext.prototype.getParameter),
    ).toBe('function getParameter() { [native code] }');
    expect(
      iframeFnToString.call(topRealm.RealmElement.prototype.getBoundingClientRect),
    ).toBe('function getBoundingClientRect() { [native code] }');
    expect(
      topFnToString.call(childRealm.RealmWebGLRenderingContext.prototype.getParameter),
    ).toBe('function getParameter() { [native code] }');
    expect(
      topFnToString.call(childRealm.RealmElement.prototype.getBoundingClientRect),
    ).toBe('function getBoundingClientRect() { [native code] }');

    // 2. Both top window AND child iframe inherit WebGL + WebGPU parity!
    for (const realm of [topRealm, childRealm]) {
      const gl = new realm.RealmWebGLRenderingContext();
      expect(gl.getParameter(0x9245)).toBe(prepared.webglIdentity.vendor);
      expect(gl.getParameter(0x9246)).toBe(prepared.webglIdentity.renderer);
      expect(gl.getSupportedExtensions()).not.toContain('FAKE_LEAK_EXT');

      const navGpu = (realm.win.navigator as { gpu: { requestAdapter(): Promise<{
        info: Record<string, unknown>;
        requestDevice(): Promise<{ adapterInfo: Record<string, unknown> }>;
      }> } }).gpu;
      const adapter = await navGpu.requestAdapter();
      const device = await adapter.requestDevice();

      // adapter.info === device.adapterInfo, 0 own properties, empty device/description
      expect(adapter.info).toBe(device.adapterInfo);
      expect(Object.getOwnPropertyNames(adapter.info)).toEqual([]);
      expect(adapter.info.device).toBe('');
      expect(adapter.info.description).toBe('');
      expect(adapter.info.vendor).toBe('apple');
      expect(adapter.info instanceof realm.RealmGPUAdapterInfo).toBe(true);

      // WebIDL Illegal invocation brand check on GPUAdapterInfo.prototype.vendor
      const vendorGetter = Object.getOwnPropertyDescriptor(
        realm.RealmGPUAdapterInfo.prototype,
        'vendor',
      )!.get!;
      expect(() => vendorGetter.call({})).toThrow(/Illegal invocation/i);

      // Element.prototype.getBoundingClientRect matches bounding union of getClientRects()
      const el = new realm.RealmElement();
      const br = el.getBoundingClientRect();
      const rects = el.getClientRects();
      const minL = Math.min(...rects.map((r) => r.left));
      const minT = Math.min(...rects.map((r) => r.top));
      const maxR = Math.max(...rects.map((r) => r.right));
      const maxB = Math.max(...rects.map((r) => r.bottom));
      expect(Math.abs(br.left - minL)).toBeLessThan(1e-9);
      expect(Math.abs(br.top - minT)).toBeLessThan(1e-9);
      expect(Math.abs(br.right - maxR)).toBeLessThan(1e-9);
      expect(Math.abs(br.bottom - maxB)).toBeLessThan(1e-9);
      // Perturbed slightly from raw integers (10, 20)
      expect(br.left).not.toBe(10);
    }

    // 3. Standalone buildIsolatedPageWorldScript also clamps deviceMemory <= 8
    const standalone = buildIsolatedPageWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      deviceMemory: 16,
    });
    expect(standalone).toContain('"deviceMemory":8');
    expect(standalone).not.toContain('"deviceMemory":16');
  });

  it('verifies all 5 expanded self-test probes (deviceMemory, uaFullVersion, webgpu, clientRects, iframeNativeToString) for both PASS and FAIL states', async () => {
    const html = buildSelfTestHtml({
      profileName: 'Expanded-SelfTest',
      hostname: 'thinkpad-t14g4',
      expectedTz: 'America/Los_Angeles',
      expectedLocale: 'en-US',
      expectedExitIp: '198.51.100.42',
      proxyPort: 24200,
      webgl: 'native',
      canvas: 'native',
      screenWidth: 1920,
      screenHeight: 1080,
      expectedHardwareConcurrency: 8,
      expectedDeviceMemory: 8,
    });
    const match = /<script>([\s\S]*?)<\/script>/i.exec(html);
    expect(match).toBeTruthy();

    const runSelfTest = async (overrides: {
      deviceMemory?: number;
      uaFullVersion?: string;
      gpuInfoOwnProps?: boolean;
      gpuDevice?: string;
      rectMismatch?: boolean;
      iframeLeakSource?: boolean;
    }) => {
      const elements = new Map<
        string,
        { textContent: string; replaceChildren: (el: { textContent: string }) => void }
      >();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = {
            textContent: '',
            replaceChildren(child: { textContent: string }) {
              el!.textContent = child.textContent;
            },
          };
          elements.set(id, el);
        }
        return el;
      };

      const gpuInfoProto = {};
      Object.defineProperties(gpuInfoProto, {
        vendor: { get: () => 'apple', enumerable: true, configurable: true },
        architecture: { get: () => 'metal-3', enumerable: true, configurable: true },
        device: { get: () => overrides.gpuDevice ?? '', enumerable: true, configurable: true },
        description: { get: () => '', enumerable: true, configurable: true },
      });
      const gpuInfo = overrides.gpuInfoOwnProps
        ? { vendor: 'apple', architecture: 'metal-3', device: '', description: '' }
        : Object.create(gpuInfoProto);

      const h1Target = {
        getBoundingClientRect: () =>
          overrides.rectMismatch
            ? { left: 999, top: 20, right: 110, bottom: 58, width: 100, height: 38 }
            : { left: 10.001, top: 20.002, right: 110.003, bottom: 58.004, width: 100.002, height: 38.002 },
        getClientRects: () => [
          { left: 10.001, top: 20.002, right: 110.003, bottom: 38.002, width: 100.002, height: 18 },
          { left: 10.001, top: 40.004, right: 90.001, bottom: 58.004, width: 80, height: 18 },
        ],
      };

      const fakeIframe = {
        style: {} as Record<string, string>,
        parentNode: { removeChild: () => {} },
        contentWindow: {
          Function: {
            prototype: {
              toString: function (this: unknown) {
                if (overrides.iframeLeakSource) {
                  return 'function getBoundingClientRect() { /* leaked wrapper */ }';
                }
                return 'function () { [native code] }';
              },
            },
          },
        },
      };

      class MockElement {
        getBoundingClientRect() {
          return h1Target.getBoundingClientRect();
        }
      }
      class MockHTMLCanvasElement {
        toDataURL() {
          return 'data:image/png;base64,AAAA';
        }
      }
      class MockWebGL {
        getParameter() {
          return 'ANGLE (Apple)';
        }
      }

      const fixedNowMs = Date.UTC(2026, 11, 5, 2, 0, 0);
      class MockDate {
        getTime() {
          return fixedNowMs;
        }
        getTimezoneOffset() {
          return 480;
        }
        static UTC = Date.UTC;
      }

      const ctx = {
        window: {
          screen: { width: 1920, height: 1080 },
          devicePixelRatio: 1,
        },
        navigator: {
          language: 'en-US',
          languages: ['en-US', 'en'],
          webdriver: false,
          deviceMemory: overrides.deviceMemory ?? 8,
          userAgent:
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36',
          userAgentData: {
            brands: [
              { brand: 'Not:A-Brand', version: '8' },
              { brand: 'Chromium', version: '156' },
              { brand: 'Google Chrome', version: '156' },
            ],
            getHighEntropyValues: async () => ({
              uaFullVersion: overrides.uaFullVersion ?? '156.0.7200.84',
              fullVersionList: [
                { brand: 'Not:A-Brand', version: '8.0.0.0' },
                { brand: 'Chromium', version: overrides.uaFullVersion ?? '156.0.7200.84' },
                { brand: 'Google Chrome', version: overrides.uaFullVersion ?? '156.0.7200.84' },
              ],
            }),
          },
          gpu: {
            requestAdapter: async () => ({ info: gpuInfo }),
          },
          getBattery: async () => ({ charging: true, level: 1 }),
        },
        document: {
          body: {
            appendChild: () => {},
            removeChild: () => {},
          },
          getElementById: (id: string) => getEl(id),
          querySelector: (sel: string) => (sel === 'h1' ? h1Target : null),
          createElement: (tag: string) => {
            if (tag === 'iframe') return fakeIframe;
            if (tag === 'canvas') {
              return {
                width: 0,
                height: 0,
                getContext: (type: string) =>
                  type === '2d'
                    ? {
                        fillStyle: '',
                        fillRect() {},
                        fillText() {},
                        getImageData: () => ({ data: new Uint8ClampedArray(4) }),
                      }
                    : {
                        RENDERER: 0x1f01,
                        getExtension: () => ({ UNMASKED_RENDERER_WEBGL: 0x9246 }),
                        getParameter: () => 'ANGLE (Apple, Apple M3)',
                      },
                toDataURL: () => 'data:image/png;base64,AAAA',
              };
            }
            return { className: '', textContent: '' };
          },
        },
        Element: MockElement,
        HTMLCanvasElement: MockHTMLCanvasElement,
        WebGLRenderingContext: MockWebGL,
        Intl: {
          DateTimeFormat: function MockDTF() {
            return {
              resolvedOptions: () => ({ timeZone: 'America/Los_Angeles' }),
              formatToParts: () => [
                { type: 'year', value: '2026' },
                { type: 'month', value: '12' },
                { type: 'day', value: '04' },
                { type: 'hour', value: '18' },
                { type: 'minute', value: '00' },
                { type: 'second', value: '00' },
              ],
            };
          },
        },
        Date: MockDate,
        Object,
        Math,
        Promise,
        Set,
        Array,
        String,
        Number,
        JSON,
        setTimeout,
      };

      vm.runInNewContext(match![1]!, ctx);
      await vi.waitFor(() => {
        expect(elements.get('status-ua-full-version')?.textContent).toMatch(/^(PASS|FAIL)$/);
        expect(elements.get('status-webgpu')?.textContent).toMatch(/^(PASS|FAIL)$/);
      });

      return {
        deviceMemory: elements.get('status-device-memory')?.textContent ?? '',
        uaFullVersion: elements.get('status-ua-full-version')?.textContent ?? '',
        webgpu: elements.get('status-webgpu')?.textContent ?? '',
        clientRects: elements.get('status-client-rects')?.textContent ?? '',
        iframeNativeToString: elements.get('status-iframe-native-tostring')?.textContent ?? '',
      };
    };

    // All 5 pass under compliant spoofed environment
    expect(await runSelfTest({})).toEqual({
      deviceMemory: 'PASS',
      uaFullVersion: 'PASS',
      webgpu: 'PASS',
      clientRects: 'PASS',
      iframeNativeToString: 'PASS',
    });

    // Each individual lie-detector regression triggers FAIL
    expect((await runSelfTest({ deviceMemory: 16 })).deviceMemory).toBe('FAIL');
    expect((await runSelfTest({ uaFullVersion: '156.0.0.0' })).uaFullVersion).toBe('FAIL');
    expect((await runSelfTest({ gpuInfoOwnProps: true })).webgpu).toBe('FAIL');
    expect((await runSelfTest({ gpuDevice: 'RTX 4090' })).webgpu).toBe('FAIL');
    expect((await runSelfTest({ rectMismatch: true })).clientRects).toBe('FAIL');
    expect((await runSelfTest({ iframeLeakSource: true })).iframeNativeToString).toBe('FAIL');
  });

  it('attaches CDP iframe deep-parity hooks even when preload ran first, enforces WebIDL receiver brand checks, and blocks symlink escapes in partition sweep/clear', async () => {
    // 1. Preload-before-CDP iframe deep-parity hook (Code Review Medium #8)
    const sharedToken = '0123456789abcdef0123456789abcdef';
    const preloadScript = buildPageWorldPolicyScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      disableWebgl: false,
      blockCanvasReadback: false,
      languages: ['en-US', 'en'],
      hardwareConcurrency: 8,
      deviceMemory: 8,
      noiseSeed: 0x11223344,
      webglVendor: 'Google Inc. (NVIDIA)',
      webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
      realmGuardToken: sharedToken,
    });
    const cdpScript = buildIsolatedPageWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      hardwareConcurrency: 8,
      deviceMemory: 8,
      noiseSeed: 0x11223344,
      osPersona: 'windows',
      webglVendor: 'Google Inc. (NVIDIA)',
      webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
      realmGuardToken: sharedToken,
    });

    const createRealm = (topWin?: Record<string, unknown>) => {
      class RealmWebGL {
        getParameter(pname: number) {
          if (pname === 0x9245) return 'Host Vendor';
          if (pname === 0x9246) return 'Host Renderer';
          return 1024;
        }
        getSupportedExtensions() {
          return ['WEBGL_debug_renderer_info', 'FAKE_HOST_LEAK_EXT'];
        }
      }
      class RealmGPUAdapterInfo {
        get vendor() {
          return 'host';
        }
        get architecture() {
          return 'host-arch';
        }
        get device() {
          return 'Host Secret';
        }
        get description() {
          return 'Host Desc';
        }
      }
      class RealmGPUAdapter {
        get info() {
          return new RealmGPUAdapterInfo();
        }
        async requestAdapterInfo() {
          return new RealmGPUAdapterInfo();
        }
      }
      class RealmGPU {
        async requestAdapter() {
          return new RealmGPUAdapter();
        }
      }
      class RealmCanvas {
        getContext(type: string) {
          return { type };
        }
      }
      let childWin: Record<string, unknown> | null = null;
      class RealmIFrame {
        public tagName = 'IFRAME';
        public nodeName = 'IFRAME';
        get contentWindow() {
          return childWin;
        }
      }
      const gpuInst = new RealmGPU();
      const win: Record<string, unknown> = {
        screen: { width: 1920, height: 1080 },
        navigator: { gpu: gpuInst, userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/156.0.0.0' },
        devicePixelRatio: 1,
        WebGLRenderingContext: RealmWebGL,
        GPU: RealmGPU,
        GPUAdapter: RealmGPUAdapter,
        GPUAdapterInfo: RealmGPUAdapterInfo,
        HTMLCanvasElement: RealmCanvas,
        HTMLIFrameElement: RealmIFrame,
      };
      win.window = win;
      win.top = topWin ?? win;
      win.parent = topWin ?? win;
      const ctx = vm.createContext({ ...win, window: win, globalThis: win });
      for (const k of ['Object', 'Function', 'TypeError', 'Error', 'WeakMap', 'WeakSet', 'Symbol', 'Reflect', 'Math', 'Number', 'String', 'Array', 'Set', 'Promise']) {
        win[k] = vm.runInContext(k, ctx);
      }
      return {
        ctx,
        win,
        setChildWin: (cw: Record<string, unknown>) => {
          childWin = cw;
        },
        RealmWebGL,
        RealmGPU,
        RealmGPUAdapter,
        RealmCanvas,
        RealmIFrame,
      };
    };

    const topRealm = createRealm();
    // Run PRELOAD first and verify preload uses 'lovelace' (matching catalogs.ts) and enforces WebIDL brand checks
    vm.runInContext(preloadScript, topRealm.ctx);
    const topGpu = (topRealm.win.navigator as { gpu: { requestAdapter(): Promise<{ info: { architecture: string }; requestAdapterInfo(): Promise<{ architecture: string }> }> } }).gpu;
    const topAdapter = await topGpu.requestAdapter();
    expect(topAdapter.info.architecture).toBe('lovelace');
    await expect(topRealm.RealmGPU.prototype.requestAdapter.call({})).rejects.toThrow(/Illegal invocation/i);
    await expect(topRealm.RealmGPUAdapter.prototype.requestAdapterInfo.call({})).rejects.toThrow(/Illegal invocation/i);

    // Then run CDP pageWorldScript on the already-patched realm (realmAlreadyPatched === true)
    vm.runInContext(cdpScript, topRealm.ctx);

    // Dynamically created child iframe STILL runs CDP patchDeepParityForRealm even though preload ran first!
    const childRealm = createRealm(topRealm.win);
    topRealm.setChildWin(childRealm.win);
    const iframe = new topRealm.RealmIFrame();
    expect(iframe.contentWindow).toBe(childRealm.win);
    const childGl = new childRealm.RealmWebGL();
    expect(childGl.getSupportedExtensions()).not.toContain('FAKE_HOST_LEAK_EXT');
    expect(
      (topRealm.win.Function as { prototype: { toString: (this: unknown) => string } }).prototype.toString.call(
        childRealm.RealmWebGL.prototype.getSupportedExtensions,
      ),
    ).toBe('function getSupportedExtensions() { [native code] }');

    // Disable-WebGL HTMLCanvasElement.prototype.getContext brand check
    const disabledScript = buildIsolatedPageWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    const disabledRealm = createRealm();
    vm.runInContext(disabledScript, disabledRealm.ctx);
    expect(() => disabledRealm.RealmCanvas.prototype.getContext.call({}, 'webgl')).toThrow(/Illegal invocation/i);
    await expect(disabledRealm.RealmGPU.prototype.requestAdapter.call({})).rejects.toThrow(/Illegal invocation/i);

    // 2. Security M-2: sweepPendingPartitionDeletesSync & clearProfilePartition refuse symlinks
    if (process.platform !== 'win32') {
      const victimDir = createTempDir('cd-m2-victim-');
      const victimFile = path.join(victimDir, 'keep-me.txt');
      fs.writeFileSync(victimFile, 'important');

      // 2a. Symlinked Partitions parent dir
      const symUserData = createTempDir('cd-m2-sym-part-');
      fs.symlinkSync(victimDir, path.join(symUserData, 'Partitions'));
      fs.writeFileSync(
        path.join(symUserData, 'pending-partition-deletes.json'),
        JSON.stringify(['claudedeck-p-victim-e0']),
        'utf8',
      );
      fs.mkdirSync(path.join(victimDir, 'claudedeck-p-victim-e0'), { recursive: true });
      const symParentSweep = sweepPendingPartitionDeletesSync(symUserData, []);
      expect(symParentSweep.removed).toEqual([]);
      expect(fs.existsSync(path.join(victimDir, 'claudedeck-p-victim-e0'))).toBe(true);

      // 2b. Symlinked leaf inside real Partitions dir
      const leafUserData = createTempDir('cd-m2-sym-leaf-');
      const realPartitions = path.join(leafUserData, 'Partitions');
      fs.mkdirSync(realPartitions, { recursive: true });
      fs.symlinkSync(victimDir, path.join(realPartitions, 'claudedeck-p-leaf-e0'));
      fs.writeFileSync(
        path.join(leafUserData, 'pending-partition-deletes.json'),
        JSON.stringify(['claudedeck-p-leaf-e0']),
        'utf8',
      );
      const symLeafSweep = sweepPendingPartitionDeletesSync(leafUserData, []);
      expect(symLeafSweep.removed).toEqual([]);
      expect(fs.existsSync(victimFile)).toBe(true);

      // 2c. Symlinked queue file refused
      const symQueueUserData = createTempDir('cd-m2-sym-q-');
      const extQueue = path.join(victimDir, 'ext-queue.json');
      fs.writeFileSync(extQueue, JSON.stringify(['claudedeck-p-x-e0']), 'utf8');
      fs.symlinkSync(extQueue, path.join(symQueueUserData, 'pending-partition-deletes.json'));
      const symQueueSweep = sweepPendingPartitionDeletesSync(symQueueUserData, []);
      expect(symQueueSweep).toEqual({ removed: [], remaining: [] });

      // 2d. clearProfilePartition refuses symlinked leaf dir
      const mock = createMockElectron();
      const mgr = new IsolatedWindowManager({
        electronModule: mock.runtime,
        userDataDir: leafUserData,
        show: false,
      });
      await mgr.clearProfilePartition('leaf', { partitionEpoch: 0 });
      expect(fs.existsSync(victimFile)).toBe(true);
    }
  });
});
