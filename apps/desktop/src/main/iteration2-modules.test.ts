import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  FleetAuditReportSchema,
  ProfileSchema,
  computeProfileSubnetSlot as computeProfileSubnetSlotShared,
  resolveEffectiveDisplayScale,
  type AlignedGeoLocale,
  type Profile,
} from '@claudedeck/shared';
import { computeProfileSubnetSlot, runFleetIsolationAudit } from './fleet-audit.js';
import {
  ISOLATED_TRANSLATOR_CHANNELS,
  IsolatedWindowManager,
  buildChromeUserAgentMetadata,
  buildIsolatedPageWorldScript,
  buildIsolatedWorkerWorldScript,
  buildSelfTestHtml,
  computeSideBySideBounds,
  deriveProfileHardwareProfile,
  deriveProfileWebglIdentity,
  isAllowedIsolatedNavigationUrl,
  isAllowedIsolatedRequestUrl,
  resolveAudioMaxChannels,
  resolveIsolatedNavigatorPlatform,
  resolveIsolatedTargetUrl,
  sanitizeIsolatedUserAgent,
  type Bounds,
  type CompanionWindowFactoryParams,
  type CompanionWindowLike,
  type ElectronRuntimeLike,
  type IsolatedBrowserWindowLike,
} from './isolated-window-manager.js';
import {
  exportEncryptedProfilesBackup,
  importEncryptedProfilesBackup,
} from './profile-backup.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const tempDirs: string[] = [];

function createTempDir(prefix: string): string {
  const base = path.join(os.tmpdir(), 'claudedeck-iter2-tests');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeProfile(overrides: {
  id?: string;
  name?: string;
  status?: Profile['status'];
  mixedPort?: number;
  dnsPort?: number;
  proxyTargetId?: string | null;
  expectedCountryCode?: string | null;
  resolvedCountryCode?: string | null;
  resolvedTimezone?: string | null;
  resolvedLocale?: string;
  resolvedBrowserLang?: string;
  resolvedExitIp?: string | null;
  authorizedMounts?: Profile['authorizedMounts'];
  remoteVps?: Profile['remoteVps'];
  fingerprint?: Profile['fingerprint'];
  webgl?: 'native' | 'disabled';
  canvas?: 'native' | 'block-readback';
} = {}): Profile {
  const nowIso = new Date().toISOString();
  const fp =
    overrides.fingerprint ??
    generateFingerprint({
      webgl: overrides.webgl ?? 'native',
      canvas: overrides.canvas ?? 'native',
    });

  return ProfileSchema.parse({
    id: overrides.id ?? crypto.randomUUID(),
    name: overrides.name ?? 'US-West-Alpha',
    group: 'Default',
    tags: ['work'],
    notes: 'Test profile',
    accentColor: '#6366f1',
    runtimeMode: 'local-container',
    fingerprint: fp,
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: overrides.resolvedExitIp !== undefined ? overrides.resolvedExitIp : '73.162.10.22',
      resolvedCountryCode:
        overrides.resolvedCountryCode !== undefined ? overrides.resolvedCountryCode : 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS7922',
      resolvedTimezone:
        overrides.resolvedTimezone !== undefined ? overrides.resolvedTimezone : 'America/Los_Angeles',
      resolvedLocale: overrides.resolvedLocale ?? 'en_US.UTF-8',
      resolvedBrowserLang: overrides.resolvedBrowserLang ?? 'en-US',
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: overrides.proxyTargetId !== undefined ? overrides.proxyTargetId : 'node-us-1',
      expectedCountryCode:
        overrides.expectedCountryCode !== undefined ? overrides.expectedCountryCode : 'US',
      dedicatedMixedPort: overrides.mixedPort ?? 24100,
      dedicatedDnsPort: overrides.dnsPort ?? 34100,
    },
    authorizedMounts: overrides.authorizedMounts ?? [],
    remoteVps: overrides.remoteVps ?? null,
    claudeAccount: {
      email: null,
      plan: null,
      desktopAuthorized: false,
      codeAuthorized: false,
      autoDispatch: false,
    },
    status: overrides.status ?? 'stopped',
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

function createMockElectronRuntime(
  workArea: Bounds = { x: 0, y: 24, width: 1920, height: 1056 },
  options: { loadDelayMs?: number; cancellableClose?: boolean } = {},
) {
  let nextWinId = 100;

  const sessionCalls: Array<{
    partition: string;
    proxyConfig: unknown;
    permissionHandler: ((wc: unknown, perm: string, cb: (granted: boolean) => void) => void) | null;
    userAgentCalls: Array<{ userAgent: string; acceptLanguages?: string }>;
    beforeRequestListener:
      | ((
          details: { url: string; resourceType?: string },
          callback: (response: { cancel?: boolean }) => void,
        ) => void)
      | null;
    clearStorageDataCalls: number;
    clearCacheCalls: number;
    clearAuthCacheCalls: number;
    clearHostResolverCacheCalls: number;
    closeAllConnectionsCalls: number;
    clearCodeCachesCalls: number;
  }> = [];

  const sessionsByPartition = new Map<string, (typeof sessionCalls)[number]>();

  const createdWindows: Array<{
    id: number;
    options: Record<string, unknown>;
    webrtcPolicy: string | null;
    cdpAttachedVersion: string | null;
    cdpAttached: boolean;
    cdpDetachCalls: number;
    cdpCommands: Array<{
      method: string;
      params: Record<string, unknown> | undefined;
      sessionId: string | undefined;
    }>;
    loadedUrls: string[];
    boundsHistory: Bounds[];
    showCalls: number;
    closed: boolean;
    destroyed: boolean;
    webContentsListeners: Map<string, Array<(...args: unknown[]) => void>>;
    debuggerListeners: Map<string, Array<(...args: unknown[]) => void>>;
    windowListeners: Map<string, Array<(...args: unknown[]) => void>>;
    windowOpenHandler: ((details: { url: string }) => { action: 'allow' | 'deny' }) | null;
  }> = [];

  const runtime: ElectronRuntimeLike = {
    app: {
      isPackaged: false,
      getName: () => 'claudedeck-desktop',
    },
    session: {
      fromPartition(partition: string) {
        let record = sessionsByPartition.get(partition);
        if (!record) {
          record = {
            partition,
            proxyConfig: null as unknown,
            permissionHandler: null,
            userAgentCalls: [],
            beforeRequestListener: null,
            clearStorageDataCalls: 0,
            clearCacheCalls: 0,
            clearAuthCacheCalls: 0,
            clearHostResolverCacheCalls: 0,
            closeAllConnectionsCalls: 0,
            clearCodeCachesCalls: 0,
          };
          sessionsByPartition.set(partition, record);
          sessionCalls.push(record);
        }
        return {
          async setProxy(config) {
            record.proxyConfig = config;
          },
          setPermissionRequestHandler(handler) {
            record.permissionHandler = handler;
          },
          setPermissionCheckHandler() {
            // no-op
          },
          getUserAgent() {
            return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) claudedeck-desktop/0.1.0 Chrome/134.0.0.0 Electron/35.0.2 Safari/537.36';
          },
          setUserAgent(userAgent: string, acceptLanguages?: string) {
            record.userAgentCalls.push({ userAgent, acceptLanguages });
          },
          webRequest: {
            onBeforeRequest(listener) {
              record.beforeRequestListener = listener;
            },
          },
          async clearStorageData() {
            record.clearStorageDataCalls += 1;
          },
          async clearCache() {
            record.clearCacheCalls += 1;
          },
          async clearAuthCache() {
            record.clearAuthCacheCalls += 1;
          },
          async clearHostResolverCache() {
            record.clearHostResolverCacheCalls += 1;
          },
          async closeAllConnections() {
            record.closeAllConnectionsCalls += 1;
          },
          async clearCodeCaches() {
            record.clearCodeCachesCalls += 1;
          },
        };
      },
    },
    screen: {
      getPrimaryDisplay() {
        return { workArea };
      },
    },
    BrowserWindow: class MockBrowserWindow implements IsolatedBrowserWindowLike {
      public readonly id: number;
      public readonly webContents: IsolatedBrowserWindowLike['webContents'];
      private readonly rec: (typeof createdWindows)[number];

      constructor(winOptions?: Record<string, unknown>) {
        this.id = nextWinId++;
        const rec: (typeof createdWindows)[number] = {
          id: this.id,
          options: winOptions ?? {},
          webrtcPolicy: null,
          cdpAttachedVersion: null,
          cdpAttached: false,
          cdpDetachCalls: 0,
          cdpCommands: [],
          loadedUrls: [],
          boundsHistory: [],
          showCalls: 0,
          closed: false,
          destroyed: false,
          webContentsListeners: new Map(),
          debuggerListeners: new Map(),
          windowListeners: new Map(),
          windowOpenHandler: null,
        };
        this.rec = rec;
        createdWindows.push(rec);

        this.webContents = {
          debugger: {
            isAttached: () => rec.cdpAttached,
            attach: (version?: string) => {
              rec.cdpAttached = true;
              rec.cdpAttachedVersion = version ?? null;
            },
            detach: () => {
              rec.cdpAttached = false;
              rec.cdpDetachCalls += 1;
            },
            sendCommand: async (
              method: string,
              params?: Record<string, unknown>,
              sessionId?: string,
            ) => {
              rec.cdpCommands.push({ method, params, sessionId });
              return {};
            },
            on: (event, listener) => {
              const list = rec.debuggerListeners.get(event) ?? [];
              list.push(listener);
              rec.debuggerListeners.set(event, list);
            },
          },
          setWebRTCIPHandlingPolicy: (policy) => {
            rec.webrtcPolicy = policy;
          },
          setWindowOpenHandler: (handler) => {
            rec.windowOpenHandler = handler;
          },
          on: (event, listener) => {
            const list = rec.webContentsListeners.get(event) ?? [];
            list.push(listener);
            rec.webContentsListeners.set(event, list);
          },
        };
      }

      isDestroyed(): boolean {
        return this.rec.destroyed;
      }

      async loadURL(url: string): Promise<void> {
        if (options.loadDelayMs && options.loadDelayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, options.loadDelayMs));
        }
        this.rec.loadedUrls.push(url);
      }

      setBounds(bounds: Bounds): void {
        this.rec.boundsHistory.push(bounds);
      }

      show(): void {
        this.rec.showCalls += 1;
      }

      close(): void {
        this.rec.closed = true;
        if (options.cancellableClose) {
          return;
        }
        this.rec.destroyed = true;
        for (const fn of this.rec.windowListeners.get('closed') ?? []) {
          fn();
        }
      }

      destroy(): void {
        this.rec.destroyed = true;
      }

      on(event: string, listener: (...args: unknown[]) => void): void {
        const list = this.rec.windowListeners.get(event) ?? [];
        list.push(listener);
        this.rec.windowListeners.set(event, list);
      }
    } as unknown as ElectronRuntimeLike['BrowserWindow'],
  };

  return { runtime, sessionCalls, sessionsByPartition, createdWindows };
}

describe('Isolated Window Helpers & Manager', () => {
  it('resolves built-in targets and strictly validates custom-url against non-https & local/private hosts', () => {
    expect(resolveIsolatedTargetUrl('claude-web')).toBe('https://claude.ai');
    expect(resolveIsolatedTargetUrl('ip-check')).toBe('https://ip.sb');
    expect(resolveIsolatedTargetUrl('self-test')).toBe('self-test');
    expect(resolveIsolatedTargetUrl('custom-url', 'https://console.anthropic.com/settings')).toBe(
      'https://console.anthropic.com/settings',
    );

    const rejectedUrls = [
      'file:///etc/passwd',
      'javascript:alert(1)',
      'http://claude.ai',
      'http://127.0.0.1:8080',
      'https://127.0.0.1/admin',
      'https://127.0.0.1./admin',
      'https://localhost/internal',
      'https://localhost./internal',
      'https://foo.localhost/test',
      'https://foo.local./printer',
      'https://metadata.google.internal./computeMetadata/v1/',
      'https://[::1]/secret',
      'https://10.0.0.1/router',
      'https://192.168.1.1/login',
      'https://172.16.0.1/meta',
      'https://169.254.169.254/latest/meta-data/',
      'https://user:pass@example.com/',
      'data:text/html,<script>alert(1)</script>',
      'chrome://settings',
    ];

    for (const bad of rejectedUrls) {
      expect(() => resolveIsolatedTargetUrl('custom-url', bad)).toThrow();
    }

    expect(() => resolveIsolatedTargetUrl('custom-url')).toThrow();
    expect(isAllowedIsolatedNavigationUrl('https://claude.ai/new')).toBe(true);
    // Arbitrary data:text/html navigations MUST be blocked
    expect(isAllowedIsolatedNavigationUrl('data:text/html;charset=utf-8,%3Ch1%3Eok%3C%2Fh1%3E')).toBe(
      false,
    );
    expect(isAllowedIsolatedNavigationUrl('file:///etc/hosts')).toBe(false);
    expect(isAllowedIsolatedNavigationUrl('javascript:void(0)')).toBe(false);
    expect(isAllowedIsolatedNavigationUrl('https://127.0.0.1:24100')).toBe(false);
    expect(isAllowedIsolatedNavigationUrl('https://localhost./')).toBe(false);
    expect(isAllowedIsolatedNavigationUrl('https://foo.local./')).toBe(false);
    expect(isAllowedIsolatedNavigationUrl('https://metadata.google.internal./')).toBe(false);

    // Request filter allows public https:/wss: and exact self-test data URL only
    const exactSelfTest = 'data:text/html;charset=utf-8,%3Ch1%3Eself%3C%2Fh1%3E';
    expect(isAllowedIsolatedRequestUrl('https://claude.ai/api/bootstrap', exactSelfTest)).toBe(true);
    expect(isAllowedIsolatedRequestUrl('wss://claude.ai/socket', exactSelfTest)).toBe(true);
    expect(isAllowedIsolatedRequestUrl(exactSelfTest, exactSelfTest)).toBe(true);
    expect(isAllowedIsolatedRequestUrl('data:text/html;charset=utf-8,%3Cscript%3Eevil%3C%2Fscript%3E', exactSelfTest)).toBe(false);
    expect(isAllowedIsolatedRequestUrl('http://claude.ai/insecure', exactSelfTest)).toBe(false);
    expect(isAllowedIsolatedRequestUrl('ws://claude.ai/insecure', exactSelfTest)).toBe(false);
    expect(isAllowedIsolatedRequestUrl('https://localhost./api', exactSelfTest)).toBe(false);
    expect(isAllowedIsolatedRequestUrl('wss://127.0.0.1:8787/ws', exactSelfTest)).toBe(false);
  });

  it('builds XSS-safe zero-dependency self-test HTML with live TZ, Locale, Screen, WebGL, Canvas, and WebRTC probes', () => {
    const html = buildSelfTestHtml({
      profileName: 'Team <script>alert("xss")</script> & "Prod"',
      hostname: 'DESKTOP-9X4K2M1',
      expectedTz: 'America/Los_Angeles',
      expectedLocale: 'en-US',
      expectedExitIp: '73.162.10.22</script><img src=x onerror=alert(1)>',
      proxyPort: 24100,
      webgl: 'disabled',
      canvas: 'block-readback',
      screenWidth: 1920,
      screenHeight: 1080,
    });

    // Zero external dependencies
    expect(html).not.toMatch(/https?:\/\//i);

    // Strict HTML & inline script XSS escaping
    expect(html).not.toContain('<script>alert("xss")</script>');
    expect(html).not.toContain('</script><img');
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(html).toContain('73.162.10.22&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;');

    // Required diagnostic probes & expected values
    expect(html).toContain('America/Los_Angeles');
    expect(html).toContain('en-US');
    expect(html).toContain('127.0.0.1:24100');
    expect(html).toContain('Intl.DateTimeFormat().resolvedOptions().timeZone');
    expect(html).toContain('getTimezoneOffset');
    expect(html).toContain('navigator.language');
    expect(html).toContain('navigator.languages');
    expect(html).toContain('devicePixelRatio');
    expect(html).toContain("getContext('webgl')");
    expect(html).toContain('toDataURL');
    expect(html).toContain('RTCPeerConnection');
  });

  it('computes side-by-side bounds cleanly with an exact 8px gutter for even and odd widths', () => {
    const [leftEven, rightEven] = computeSideBySideBounds({
      x: 0,
      y: 25,
      width: 1920,
      height: 1055,
    });
    expect(leftEven).toEqual({ x: 0, y: 25, width: 956, height: 1055 });
    expect(rightEven).toEqual({ x: 964, y: 25, width: 956, height: 1055 });
    expect(rightEven.x - (leftEven.x + leftEven.width)).toBe(8);
    expect(rightEven.x + rightEven.width).toBe(1920);

    const [leftOdd, rightOdd] = computeSideBySideBounds({
      x: 100,
      y: 40,
      width: 1441,
      height: 900,
    });
    expect(leftOdd).toEqual({ x: 100, y: 40, width: 716, height: 900 });
    expect(rightOdd).toEqual({ x: 824, y: 40, width: 717, height: 900 });
    expect(rightOdd.x - (leftOdd.x + leftOdd.width)).toBe(8);
    expect(rightOdd.x + rightOdd.width).toBe(100 + 1441);
  });

  it('enforces fail-closed preconditions, isolated session proxy, CDP overrides, navigation guards, and side-by-side tiling in IsolatedWindowManager', async () => {
    const { runtime, sessionCalls, createdWindows } = createMockElectronRuntime({
      x: 0,
      y: 24,
      width: 1920,
      height: 1056,
    });
    const manager = new IsolatedWindowManager({
      preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
      electronModule: runtime,
    });

    const unboundProfile = makeProfile({ proxyTargetId: null });
    const geoUs: AlignedGeoLocale = {
      tz: 'America/New_York',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    // Fail-closed: no bound proxy
    await expect(
      manager.openWindow(unboundProfile, geoUs, {
        profileId: unboundProfile.id,
        target: 'claude-web',
      }),
    ).rejects.toThrow(/no proxy/i);

    // Fail-closed: missing or invalid timezone
    const profileA = makeProfile({
      name: 'Profile-A',
      mixedPort: 24100,
      dnsPort: 34100,
      webgl: 'disabled',
      canvas: 'block-readback',
    });
    await expect(
      manager.openWindow(
        profileA,
        { ...geoUs, tz: '' },
        { profileId: profileA.id, target: 'claude-web' },
      ),
    ).rejects.toThrow(/timezone/i);

    // Happy path: open self-test window for Profile-A
    const infoA = await manager.openWindow(profileA, geoUs, {
      profileId: profileA.id,
      target: 'self-test',
    });

    expect(infoA.profileId).toBe(profileA.id);
    expect(infoA.partition).toBe(`persist:claudedeck-p-${profileA.id}`);
    expect(infoA.appliedTz).toBe('America/New_York');
    expect(infoA.appliedLocale).toBe('en-US');
    expect(infoA.appliedAcceptLanguage).toBe('en-US,en;q=0.9');
    expect(infoA.cdpOverridesApplied).toBe(true);
    expect(infoA.currentUrl).toBe('self-test');

    // Verify isolated session proxy (with <-loopback>), userAgent, webRequest, & permission denial
    expect(sessionCalls).toHaveLength(1);
    expect(sessionCalls[0]!.proxyConfig).toEqual({
      mode: 'fixed_servers',
      proxyRules: 'http=http://127.0.0.1:24100;https=http://127.0.0.1:24100;socks=socks5://127.0.0.1:24100',
      proxyBypassRules: '<-loopback>',
    });
    const expectedCleanUa =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
    expect(sessionCalls[0]!.userAgentCalls).toEqual([
      {
        userAgent: expectedCleanUa,
        acceptLanguages: 'en-US,en;q=0.9',
      },
    ]);
    expect(sessionCalls[0]!.userAgentCalls[0]!.userAgent).not.toContain('Electron/');
    expect(sessionCalls[0]!.userAgentCalls[0]!.userAgent).not.toContain('claudedeck-desktop/');
    const permCb = vi.fn();
    sessionCalls[0]!.permissionHandler?.({}, 'geolocation', permCb);
    expect(permCb).toHaveBeenCalledWith(false);

    // Verify BrowserWindow hardening (including devTools: false), preload arg, WebRTC policy, and all 9 CDP commands
    const winA = createdWindows[0]!;
    const webPrefs = winA.options.webPreferences as Record<string, unknown>;
    expect(webPrefs.contextIsolation).toBe(true);
    expect(webPrefs.nodeIntegration).toBe(false);
    expect(webPrefs.sandbox).toBe(true);
    expect(webPrefs.webSecurity).toBe(true);
    expect(webPrefs.devTools).toBe(false);
    expect(webPrefs.preload).toBe('/app/dist-electron/preload/isolated-window.cjs');

    const extraArgs = webPrefs.additionalArguments as string[];
    const fpArg = extraArgs.find((a) => a.startsWith('--claudedeck-fp-b64='));
    expect(fpArg).toBeDefined();
    const expectedHw = deriveProfileHardwareProfile(profileA.fingerprint.machineId);
    const expectedWebgl = deriveProfileWebglIdentity(
      profileA.fingerprint.machineId,
      profileA.fingerprint.browserPolicy.graphicsBackend,
    );
    const expectedNavPlatform = resolveIsolatedNavigatorPlatform(process.platform);
    const expectedUaMetadata = buildChromeUserAgentMetadata(
      expectedCleanUa,
      process.platform,
      process.arch,
      expectedWebgl.renderer,
      { seed: profileA.fingerprint.machineId },
    );
    const expectedPixelRatio = resolveEffectiveDisplayScale(profileA.fingerprint.display);
    const decodedFpJson = Buffer.from(
      fpArg!.slice('--claudedeck-fp-b64='.length),
      'base64',
    ).toString('utf8');
    expect(decodedFpJson).not.toContain(profileA.fingerprint.machineId);
    const decodedFp = JSON.parse(decodedFpJson);
    const expectedAudioSink = profileA.fingerprint.audioDevice.sinkName;
    const expectedAudioChannels = resolveAudioMaxChannels(expectedAudioSink);
    expect(winA.options.maxWidth).toBe(profileA.fingerprint.display.screenWidth);
    expect(winA.options.maxHeight).toBe(profileA.fingerprint.display.screenHeight);
    expect(decodedFp).toEqual({
      screenWidth: profileA.fingerprint.display.screenWidth,
      screenHeight: profileA.fingerprint.display.screenHeight,
      pixelRatio: expectedPixelRatio,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      hardwareConcurrency: expectedHw.hardwareConcurrency,
      deviceMemory: expectedHw.deviceMemory,
      noiseSeed: expectedHw.noiseSeed,
      webglVendor: expectedWebgl.vendor,
      webglRenderer: expectedWebgl.renderer,
      realmGuardToken: expect.stringMatching(/^[0-9a-f]{32}$/),
      audioSinkName: expectedAudioSink,
      audioMaxChannels: expectedAudioChannels,
    });

    expect(winA.webrtcPolicy).toBe('disable_non_proxied_udp');
    expect(winA.cdpAttachedVersion).toBe('1.3');
    expect(winA.cdpCommands.map((c) => c.method)).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Network.enable',
      'Network.setExtraHTTPHeaders',
      'Emulation.setDeviceMetricsOverride',
      'Page.enable',
      'Page.addScriptToEvaluateOnNewDocument',
      'Target.getTargetInfo',
      'Target.setAutoAttach',
      'Target.setDiscoverTargets',
    ]);
    expect(winA.cdpCommands[0]!.params).toEqual({ timezoneId: 'America/New_York' });
    expect(winA.cdpCommands[1]!.params).toEqual({ locale: 'en-US' });
    expect(winA.cdpCommands[2]!.params).toEqual({
      userAgent: expectedCleanUa,
      acceptLanguage: 'en-US,en;q=0.9',
      platform: expectedNavPlatform,
      userAgentMetadata: expectedUaMetadata,
    });
    expect(winA.cdpCommands[3]!.params).toEqual({
      hardwareConcurrency: expectedHw.hardwareConcurrency,
    });
    expect(winA.cdpCommands[5]!.params).toEqual({
      headers: { 'Accept-Language': 'en-US,en;q=0.9' },
    });
    expect(winA.cdpCommands[6]!.params).toEqual({
      width: 0,
      height: 0,
      deviceScaleFactor: expectedPixelRatio,
      mobile: false,
      screenWidth: profileA.fingerprint.display.screenWidth,
      screenHeight: profileA.fingerprint.display.screenHeight,
      dontSetVisibleSize: true,
      screenOrientation: { type: 'landscapePrimary', angle: 0 },
    });
    const injectedSource = String(winA.cdpCommands[8]!.params?.source ?? '');
    expect(injectedSource).toContain('Navigator.prototype');
    expect(injectedSource).toContain('"disableWebgl":true');
    expect(injectedSource).toContain('"blockCanvasReadback":true');
    expect(injectedSource).toContain(`"hardwareConcurrency":${expectedHw.hardwareConcurrency}`);
    expect(injectedSource).toContain(`"deviceMemory":${expectedHw.deviceMemory}`);
    expect(injectedSource).not.toContain(profileA.fingerprint.machineId);
    expect(winA.cdpCommands[10]!.params).toEqual({
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    // Verify Target.attachedToTarget propagates TZ, Locale, UA+ClientHints, and hardwareConcurrency overrides to worker via Debugger.setInstrumentationBreakpoint (without leaving Runtime.enable active) & runs Runtime.runIfWaitingForDebugger
    const cdpCountBeforeWorker = winA.cdpCommands.length;
    for (const msgListener of winA.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'worker-sess-1',
        targetInfo: { targetId: 'w-1', type: 'worker', url: 'blob:https://claude.ai/1' },
        waitingForDebugger: true,
      });
    }
    await vi.waitFor(() => {
      const cmds = winA.cdpCommands
        .slice(cdpCountBeforeWorker)
        .filter((c) => c.sessionId === 'worker-sess-1');
      expect(cmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
    });
    const workerCmds = winA.cdpCommands
      .slice(cdpCountBeforeWorker)
      .filter((c) => c.sessionId === 'worker-sess-1');
    expect(workerCmds.map((c) => c.method)).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Target.setAutoAttach',
      'Debugger.enable',
      'Debugger.setInstrumentationBreakpoint',
      'Runtime.runIfWaitingForDebugger',
    ]);
    expect(workerCmds[0]!.params).toEqual({ timezoneId: 'America/New_York' });
    expect(workerCmds[1]!.params).toEqual({ locale: 'en-US' });
    expect(workerCmds[2]!.params).toEqual({
      userAgent: expectedCleanUa,
      acceptLanguage: 'en-US,en;q=0.9',
      platform: expectedNavPlatform,
      userAgentMetadata: expectedUaMetadata,
    });
    expect(workerCmds[3]!.params).toEqual({
      hardwareConcurrency: expectedHw.hardwareConcurrency,
    });
    expect(workerCmds[4]!.params).toEqual({
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });
    expect(workerCmds[6]!.params).toEqual({
      instrumentation: 'beforeScriptExecution',
    });

    // Debugger.paused on beforeScriptExecution evaluates workerWorldScript once, resumes, and disables Debugger cleanly
    const cdpCountBeforePaused = winA.cdpCommands.length;
    for (const msgListener of winA.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Debugger.paused', { reason: 'instrumentation' }, 'worker-sess-1');
      // Duplicate Debugger.paused for same session MUST be ignored by one-shot guard
      msgListener({}, 'Debugger.paused', { reason: 'instrumentation' }, 'worker-sess-1');
    }
    await vi.waitFor(() => {
      const pausedCmds = winA.cdpCommands
        .slice(cdpCountBeforePaused)
        .filter((c) => c.sessionId === 'worker-sess-1');
      expect(pausedCmds.map((c) => c.method)).toEqual([
        'Runtime.evaluate',
        'Debugger.resume',
        'Debugger.disable',
      ]);
    });
    const pausedEvalCmd = winA.cdpCommands
      .slice(cdpCountBeforePaused)
      .find((c) => c.sessionId === 'worker-sess-1' && c.method === 'Runtime.evaluate')!;
    expect(pausedEvalCmd.params?.silent).toBe(true);
    expect(String(pausedEvalCmd.params?.expression ?? '')).toContain('WorkerNavigator');

    // Async Runtime.executionContextCreated on tracked worker session evaluates workerWorldScript in contextId
    const cdpCountBeforeWorkerCtx = winA.cdpCommands.length;
    for (const msgListener of winA.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Runtime.executionContextCreated', {
        context: { id: 7 },
      }, 'worker-sess-1');
    }
    await vi.waitFor(() => {
      const workerCtxCmds = winA.cdpCommands
        .slice(cdpCountBeforeWorkerCtx)
        .filter((c) => c.sessionId === 'worker-sess-1');
      expect(workerCtxCmds).toHaveLength(1);
    });
    const workerCtxCmds = winA.cdpCommands
      .slice(cdpCountBeforeWorkerCtx)
      .filter((c) => c.sessionId === 'worker-sess-1');
    expect(workerCtxCmds[0]!.method).toBe('Runtime.evaluate');
    expect(workerCtxCmds[0]!.params?.contextId).toBe(7);
    expect(String(workerCtxCmds[0]!.params?.expression ?? '')).toContain('WorkerNavigator');

    // Target.detachedFromTarget cleans up tracked worker session
    for (const msgListener of winA.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.detachedFromTarget', { sessionId: 'worker-sess-1' });
      msgListener({}, 'Runtime.executionContextCreated', { context: { id: 8 } }, 'worker-sess-1');
    }
    await Promise.resolve();
    expect(
      winA.cdpCommands.some(
        (c) => c.sessionId === 'worker-sess-1' && c.params?.contextId === 8,
      ),
    ).toBe(false);

    // Verify Target.attachedToTarget propagates full OOPIF overrides (Network, DeviceMetrics, Page script, AutoAttach) BEFORE Runtime.runIfWaitingForDebugger
    const cdpCountBeforeIframe = winA.cdpCommands.length;
    for (const msgListener of winA.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'iframe-sess-1',
        targetInfo: {
          targetId: 'f-1',
          type: 'iframe',
          url: 'https://challenges.cloudflare.com/turnstile',
        },
        waitingForDebugger: true,
      });
    }
    await vi.waitFor(() => {
      const cmds = winA.cdpCommands
        .slice(cdpCountBeforeIframe)
        .filter((c) => c.sessionId === 'iframe-sess-1');
      expect(cmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
    });
    const iframeCmds = winA.cdpCommands
      .slice(cdpCountBeforeIframe)
      .filter((c) => c.sessionId === 'iframe-sess-1');
    expect(iframeCmds.map((c) => c.method)).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Network.enable',
      'Network.setExtraHTTPHeaders',
      'Emulation.setDeviceMetricsOverride',
      'Page.enable',
      'Page.addScriptToEvaluateOnNewDocument',
      'Target.setAutoAttach',
      'Runtime.runIfWaitingForDebugger',
    ]);
    expect(iframeCmds[5]!.params).toEqual({
      headers: { 'Accept-Language': 'en-US,en;q=0.9' },
    });
    expect(iframeCmds[6]!.params).toEqual({
      width: 0,
      height: 0,
      deviceScaleFactor: expectedPixelRatio,
      mobile: false,
      screenWidth: profileA.fingerprint.display.screenWidth,
      screenHeight: profileA.fingerprint.display.screenHeight,
      dontSetVisibleSize: true,
      screenOrientation: { type: 'landscapePrimary', angle: 0 },
    });
    const iframeInjectedSource = String(iframeCmds[8]!.params?.source ?? '');
    expect(iframeInjectedSource).toContain('Navigator.prototype');
    expect(iframeInjectedSource).toContain('"disableWebgl":true');
    expect(iframeInjectedSource).toContain('"blockCanvasReadback":true');
    expect(iframeInjectedSource).not.toContain(profileA.fingerprint.machineId);
    expect(iframeCmds[9]!.params).toEqual({
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    // Verify self-test data URL loaded, webRequest allows exact self-test + public https/wss and blocks loopback/untrusted data
    const exactSelfTestUrl = winA.loadedUrls[0]!;
    expect(exactSelfTestUrl.startsWith('data:text/html;charset=utf-8,')).toBe(true);
    const reqFilter = sessionCalls[0]!.beforeRequestListener;
    expect(reqFilter).toBeTypeOf('function');

    const checkReq = (url: string): boolean => {
      let cancelled = false;
      reqFilter!({ url }, (resp) => {
        cancelled = Boolean(resp.cancel);
      });
      return !cancelled;
    };
    expect(checkReq(exactSelfTestUrl)).toBe(true);
    expect(checkReq('https://claude.ai/api/chat')).toBe(true);
    expect(checkReq('wss://claude.ai/stream')).toBe(true);
    expect(checkReq('data:text/html;charset=utf-8,%3Ch1%3Euntrusted%3C%2Fh1%3E')).toBe(false);
    expect(checkReq('http://127.0.0.1:24100/')).toBe(false);
    expect(checkReq('https://localhost./secret')).toBe(false);
    expect(checkReq('https://metadata.google.internal./v1')).toBe(false);
    expect(checkReq('ws://claude.ai/plaintext')).toBe(false);

    // Verify will-navigate, will-redirect, and will-frame-navigate block untrusted data:, file:, http:, and local hosts
    const preventFileNav = vi.fn();
    const preventDataNav = vi.fn();
    const preventHttpRedirect = vi.fn();
    const preventLoopbackRedirect = vi.fn();
    const allowHttpsRedirect = vi.fn();
    const preventFrameLocal = vi.fn();
    const preventUnload = vi.fn();
    for (const listener of winA.webContentsListeners.get('will-navigate') ?? []) {
      listener({ preventDefault: preventFileNav }, 'file:///etc/passwd');
      listener({ preventDefault: preventDataNav }, 'data:text/html;charset=utf-8,%3Cscript%3E1%3C%2Fscript%3E');
    }
    for (const listener of winA.webContentsListeners.get('will-redirect') ?? []) {
      listener({ preventDefault: preventHttpRedirect }, 'http://claude.ai/downgrade');
      listener({ preventDefault: preventLoopbackRedirect }, 'https://127.0.0.1:8080/internal');
      listener({ preventDefault: allowHttpsRedirect }, 'https://claude.ai/chats');
    }
    for (const listener of winA.webContentsListeners.get('will-frame-navigate') ?? []) {
      listener({ url: 'https://foo.local./iframe', preventDefault: preventFrameLocal });
    }
    for (const listener of winA.webContentsListeners.get('will-prevent-unload') ?? []) {
      listener({ preventDefault: preventUnload });
    }
    expect(preventFileNav).toHaveBeenCalledTimes(1);
    expect(preventDataNav).toHaveBeenCalledTimes(1);
    expect(preventHttpRedirect).toHaveBeenCalledTimes(1);
    expect(preventLoopbackRedirect).toHaveBeenCalledTimes(1);
    expect(allowHttpsRedirect).not.toHaveBeenCalled();
    expect(preventFrameLocal).toHaveBeenCalledTimes(1);
    expect(preventUnload).toHaveBeenCalledTimes(1);

    // Open second profile window & tile side-by-side (verifying CDP device metrics keep width:0/height:0!)
    const profileB = makeProfile({ name: 'Profile-B', mixedPort: 24101, dnsPort: 34101 });
    await manager.openWindow(profileB, geoUs, {
      profileId: profileB.id,
      target: 'claude-web',
    });
    expect(manager.listOpen()).toHaveLength(2);

    const tiled = await manager.tileSideBySide([profileA.id, profileB.id]);
    expect(tiled).toHaveLength(2);
    expect(createdWindows[0]!.boundsHistory[0]).toEqual({ x: 0, y: 24, width: 956, height: 1056 });
    expect(createdWindows[1]!.boundsHistory[0]).toEqual({
      x: 964,
      y: 24,
      width: 956,
      height: 1056,
    });
    const lastMetricsA = createdWindows[0]!.cdpCommands
      .filter((c) => c.method === 'Emulation.setDeviceMetricsOverride')
      .at(-1);
    const lastMetricsB = createdWindows[1]!.cdpCommands
      .filter((c) => c.method === 'Emulation.setDeviceMetricsOverride')
      .at(-1);
    expect(lastMetricsA?.params).toMatchObject({
      width: 0,
      height: 0,
      screenWidth: profileA.fingerprint.display.screenWidth,
      screenHeight: profileA.fingerprint.display.screenHeight,
    });
    expect(lastMetricsB?.params).toMatchObject({
      width: 0,
      height: 0,
      screenWidth: profileB.fingerprint.display.screenWidth,
      screenHeight: profileB.fingerprint.display.screenHeight,
    });

    await manager.closeWindow(profileA.id);
    expect(manager.listOpen()).toHaveLength(1);

    await manager.closeAll();
    expect(manager.listOpen()).toHaveLength(0);
  });

  it('enforces CDP detach fail-closed kill-switch, preserves CDP on cancellable close, serializes concurrent openWindow, and clears profile partitions', async () => {
    const geoUs: AlignedGeoLocale = {
      tz: 'America/New_York',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    // 1. CDP detach kill-switch destroys window immediately
    const mock1 = createMockElectronRuntime();
    const mgr1 = new IsolatedWindowManager({ electronModule: mock1.runtime });
    const profileA = makeProfile({ name: 'Detach-Kill', mixedPort: 24110, dnsPort: 34110 });

    await mgr1.openWindow(profileA, geoUs, { profileId: profileA.id, target: 'claude-web' });
    const winA = mock1.createdWindows[0]!;
    expect(winA.destroyed).toBe(false);
    expect(mgr1.listOpen()).toHaveLength(1);

    for (const listener of winA.debuggerListeners.get('detach') ?? []) {
      listener({}, 'target_closed');
    }
    expect(winA.destroyed).toBe(true);
    expect(mgr1.listOpen()).toHaveLength(0);

    // 2. Never strip CDP before a cancellable close(); detach only on 'closed' (or after 500ms destroy fallback)
    const mock2 = createMockElectronRuntime(undefined, { cancellableClose: true });
    const mgr2 = new IsolatedWindowManager({ electronModule: mock2.runtime });
    await mgr2.openWindow(profileA, geoUs, { profileId: profileA.id, target: 'claude-web' });
    const winCancellable = mock2.createdWindows[0]!;
    const closePromise = mgr2.closeWindow(profileA.id);
    await Promise.resolve();
    expect(winCancellable.closed).toBe(true);
    expect(winCancellable.destroyed).toBe(false);
    expect(winCancellable.cdpAttached).toBe(true);
    expect(winCancellable.cdpDetachCalls).toBe(0);
    // Once Electron emits 'closed', closeWindow resolves and CDP detaches cleanly
    for (const listener of winCancellable.windowListeners.get('closed') ?? []) {
      listener();
    }
    await closePromise;
    expect(winCancellable.cdpAttached).toBe(false);
    expect(winCancellable.cdpDetachCalls).toBe(1);

    // 3. Concurrent openWindow calls for the same profileId serialize cleanly (no orphan window)
    const mock3 = createMockElectronRuntime(undefined, { loadDelayMs: 15 });
    const mgr3 = new IsolatedWindowManager({ electronModule: mock3.runtime });
    const [firstInfo, secondInfo] = await Promise.all([
      mgr3.openWindow(profileA, geoUs, { profileId: profileA.id, target: 'claude-web' }),
      mgr3.openWindow(profileA, geoUs, { profileId: profileA.id, target: 'ip-check' }),
    ]);
    expect(firstInfo.windowId).not.toBe(secondInfo.windowId);
    expect(mock3.createdWindows).toHaveLength(2);
    expect(mock3.createdWindows[0]!.destroyed).toBe(true);
    expect(mock3.createdWindows[1]!.destroyed).toBe(false);
    expect(mgr3.listOpen()).toHaveLength(1);
    expect(mgr3.listOpen()[0]!.windowId).toBe(secondInfo.windowId);

    // 4. clearProfilePartition closes any open window and clears storage, cache, auth, host resolver, connections, and code caches
    await mgr3.clearProfilePartition(profileA.id);
    expect(mock3.createdWindows[1]!.destroyed).toBe(true);
    expect(mgr3.listOpen()).toHaveLength(0);
    const partRecord = mock3.sessionsByPartition.get(`persist:claudedeck-p-${profileA.id}`);
    expect(partRecord?.clearStorageDataCalls).toBe(1);
    expect(partRecord?.clearCacheCalls).toBe(1);
    expect(partRecord?.clearAuthCacheCalls).toBe(1);
    expect(partRecord?.clearHostResolverCacheCalls).toBe(1);
    expect(partRecord?.closeAllConnectionsCalls).toBe(1);
    expect(partRecord?.clearCodeCachesCalls).toBe(1);

    // 5. Sanitized page-world script rejects untrusted language injection
    const script = buildIsolatedPageWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-GB";alert(1);//',
      acceptLanguage: 'en-GB,en;q=0.9',
    });
    expect(script).not.toContain('alert(1)');
    expect(script).toContain('"en-GB"');
  });

  it('destroys stalled windows after 500ms fallback before clearProfilePartition, guards tileSideBySide show(), handles rejected windowOpen loadURL, and blocks inspectWindowForSmoke when packaged', async () => {
    const geoUs: AlignedGeoLocale = {
      tz: 'America/New_York',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    // 1. Stalled close() triggers 500ms fallback destroy() before clearing partition
    vi.useFakeTimers();
    try {
      const mockStalled = createMockElectronRuntime(undefined, { cancellableClose: true });
      const mgrStalled = new IsolatedWindowManager({ electronModule: mockStalled.runtime });
      const pStalled = makeProfile({ name: 'Stalled-Close', mixedPort: 24120, dnsPort: 34120 });
      await mgrStalled.openWindow(pStalled, geoUs, {
        profileId: pStalled.id,
        target: 'claude-web',
      });
      const stalledWin = mockStalled.createdWindows[0]!;
      const clearPromise = mgrStalled.clearProfilePartition(pStalled.id);
      await vi.advanceTimersByTimeAsync(520);
      await clearPromise;
      expect(stalledWin.closed).toBe(true);
      expect(stalledWin.destroyed).toBe(true);
      expect(stalledWin.cdpAttached).toBe(false);
      const stalledPart = mockStalled.sessionsByPartition.get(`persist:claudedeck-p-${pStalled.id}`);
      expect(stalledPart?.clearStorageDataCalls).toBe(1);
    } finally {
      vi.useRealTimers();
    }

    // 2. inspectWindowForSmoke rejects when app.isPackaged === true
    const mockPackaged = createMockElectronRuntime();
    const packagedRuntime: ElectronRuntimeLike = {
      ...mockPackaged.runtime,
      app: { isPackaged: true },
    };
    const mgrPackaged = new IsolatedWindowManager({ electronModule: packagedRuntime });
    const pPackaged = makeProfile({ name: 'Packaged-Guard', mixedPort: 24121, dnsPort: 34121 });
    await mgrPackaged.openWindow(pPackaged, geoUs, {
      profileId: pPackaged.id,
      target: 'self-test',
    });
    await expect(mgrPackaged.inspectWindowForSmoke(pPackaged.id)).rejects.toThrow(/packaged/i);
    await mgrPackaged.closeAll();

    // 3. tileSideBySide does not call show() if a window is destroyed during CDP metrics sync,
    //    and setWindowOpenHandler catches loadURL rejections cleanly.
    const showCalledByWinId = new Map<number, number>();
    let nextId = 800;
    let firstWindowId: number | null = null;
    const openHandlerHolder: {
      current: ((details: { url: string }) => { action: 'allow' | 'deny' }) | null;
    } = { current: null };
    let rejectNextLoad = false;

    const raceRuntime: ElectronRuntimeLike = {
      app: { isPackaged: false },
      session: mockPackaged.runtime.session,
      screen: mockPackaged.runtime.screen,
      BrowserWindow: class RaceBrowserWindow implements IsolatedBrowserWindowLike {
        public readonly id = nextId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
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
            sendCommand: async (method: string) => {
              if (
                method === 'Emulation.setDeviceMetricsOverride' &&
                firstWindowId !== null &&
                this.id === firstWindowId &&
                showCalledByWinId.has(-1)
              ) {
                this.destroy();
              }
              return {};
            },
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler(handler: (details: { url: string }) => { action: 'allow' | 'deny' }) {
            openHandlerHolder.current = handler;
          },
          on() {},
        };

        constructor() {
          if (firstWindowId === null) {
            firstWindowId = this.id;
          }
        }
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {
          if (rejectNextLoad) {
            rejectNextLoad = false;
            throw new Error('Navigation aborted');
          }
        }
        setBounds() {}
        show() {
          showCalledByWinId.set(this.id, (showCalledByWinId.get(this.id) ?? 0) + 1);
        }
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.destroyed = true;
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
    };

    const mgrRace = new IsolatedWindowManager({ electronModule: raceRuntime });
    const p1 = makeProfile({ name: 'Race-1', mixedPort: 24122, dnsPort: 34122 });
    const p2 = makeProfile({ name: 'Race-2', mixedPort: 24123, dnsPort: 34123 });
    const info1 = await mgrRace.openWindow(p1, geoUs, { profileId: p1.id, target: 'claude-web' });
    const info2 = await mgrRace.openWindow(p2, geoUs, { profileId: p2.id, target: 'claude-web' });

    // Trigger setWindowOpenHandler with a failing loadURL -> must not cause unhandled rejection
    rejectNextLoad = true;
    expect(openHandlerHolder.current?.({ url: 'https://claude.ai/chats' })).toEqual({
      action: 'deny',
    });
    await Promise.resolve();
    await Promise.resolve();

    // Arm mid-tiling destruction of win 1 -> show() MUST NOT be called on destroyed win 1
    showCalledByWinId.set(-1, 1);
    await mgrRace.tileSideBySide([p1.id, p2.id]);
    expect(showCalledByWinId.get(info1.windowId) ?? 0).toBe(0);
    expect(showCalledByWinId.get(info2.windowId)).toBe(1);
    await mgrRace.closeAll();
  });

  it('sanitizes Electron and app UA tokens, guards tileSideBySide show() when show: false, and aborts in-flight openWindow on closeAll()', async () => {
    // 1. UA sanitization strips Electron/*, claudedeck-desktop/*, and custom app names cleanly while applying Chrome 110+ UA Reduction (Chrome/<major>.0.0.0)
    const stripped = sanitizeIsolatedUserAgent(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) claudedeck-desktop/0.1.0 Chrome/134.0.6998.44 Electron/35.0.2 Safari/537.36',
    );
    expect(stripped).toBe(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
    );
    expect(stripped).not.toContain('Electron/');
    expect(stripped).not.toContain('claudedeck-desktop/');

    const claudeVmStripped = sanitizeIsolatedUserAgent(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude-VM/0.1.0 Chrome/156.0.8078.129 Electron/45.6.1 Safari/537.36',
      'Claude-VM',
    );
    expect(claudeVmStripped).toBe(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
    );
    expect(claudeVmStripped).not.toContain('Claude-VM/');
    expect(claudeVmStripped).not.toContain('Electron/');

    const customAppStripped = sanitizeIsolatedUserAgent(
      'Mozilla/5.0 MyCustomShell/2.0 Chrome/134.0.0.0 Electron/35.0.2 Safari/537.36',
      'MyCustomShell',
    );
    expect(customAppStripped).toBe('Mozilla/5.0 Chrome/134.0.0.0 Safari/537.36');

    expect(sanitizeIsolatedUserAgent('')).toMatch(/Chrome\//);

    const geoUs: AlignedGeoLocale = {
      tz: 'America/New_York',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    // 2. tileSideBySide respects show: false and never calls win.show()
    const hiddenMock = createMockElectronRuntime();
    const hiddenMgr = new IsolatedWindowManager({
      electronModule: hiddenMock.runtime,
      show: false,
    });
    const pHidden1 = makeProfile({ name: 'Hidden-1', mixedPort: 24130, dnsPort: 34130 });
    const pHidden2 = makeProfile({ name: 'Hidden-2', mixedPort: 24131, dnsPort: 34131 });
    await hiddenMgr.openWindow(pHidden1, geoUs, { profileId: pHidden1.id, target: 'claude-web' });
    await hiddenMgr.openWindow(pHidden2, geoUs, { profileId: pHidden2.id, target: 'claude-web' });
    await hiddenMgr.tileSideBySide([pHidden1.id, pHidden2.id]);
    expect(hiddenMock.createdWindows[0]!.showCalls).toBe(0);
    expect(hiddenMock.createdWindows[1]!.showCalls).toBe(0);
    await hiddenMgr.closeAll();

    // 3. closeAll() aborts an in-flight openWindow() via closeAllGeneration and drains profileLocks
    const slowMock = createMockElectronRuntime(undefined, { loadDelayMs: 80 });
    const slowMgr = new IsolatedWindowManager({ electronModule: slowMock.runtime });
    const pSlow = makeProfile({ name: 'Slow-Open', mixedPort: 24132, dnsPort: 34132 });
    const openPromise = slowMgr.openWindow(pSlow, geoUs, {
      profileId: pSlow.id,
      target: 'claude-web',
    });
    await vi.waitFor(
      () => {
        expect(slowMock.createdWindows).toHaveLength(1);
      },
      { interval: 2 },
    );
    const closeAllPromise = slowMgr.closeAll();
    await expect(openPromise).rejects.toThrow(/closeAll/i);
    await closeAllPromise;
    expect(slowMgr.listOpen()).toHaveLength(0);
    expect(slowMock.createdWindows.every((w) => w.destroyed)).toBe(true);
  });

  it('builds realistic Chrome Client Hints metadata and deterministic per-profile hardware profiles', () => {
    const macMeta = buildChromeUserAgentMetadata(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.129 Safari/537.36',
      'darwin',
      'arm64',
    );
    expect(macMeta).toEqual({
      brands: [
        { brand: 'Not:A-Brand', version: '8' },
        { brand: 'Chromium', version: '156' },
        { brand: 'Google Chrome', version: '156' },
      ],
      fullVersionList: [
        { brand: 'Not:A-Brand', version: '8.0.0.0' },
        { brand: 'Chromium', version: '156.0.8078.129' },
        { brand: 'Google Chrome', version: '156.0.8078.129' },
      ],
      fullVersion: '156.0.8078.129',
      platform: 'macOS',
      platformVersion: '15.2.0',
      architecture: 'arm',
      model: '',
      mobile: false,
      bitness: '64',
      wow64: false,
      formFactors: ['Desktop'],
    });

    // Coherent darwin architecture='arm' when Apple Silicon M-series WebGL renderer is selected even on Rosetta/x64 arch
    const macRosettaMSeriesMeta = buildChromeUserAgentMetadata(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/134.0.6998.44 Safari/537.36',
      'darwin',
      'x64',
      'ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)',
    );
    expect(macRosettaMSeriesMeta.architecture).toBe('arm');
    expect(macRosettaMSeriesMeta.fullVersion).toBe('134.0.6998.44');

    const winMeta = buildChromeUserAgentMetadata(
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.1.2.3 Safari/537.36',
      'win32',
      'x64',
    );
    expect(winMeta.platform).toBe('Windows');
    expect(winMeta.platformVersion).toBe('15.0.0');
    expect(winMeta.architecture).toBe('x86');
    expect(winMeta.fullVersion).toBe('142.1.2.3');
    expect(winMeta.formFactors).toEqual(['Desktop']);
    expect(winMeta.brands).toContainEqual({ brand: 'Chromium', version: '142' });

    const linuxMeta = buildChromeUserAgentMetadata('Mozilla/5.0 Safari/537.36', 'linux', 'x64');
    expect(linuxMeta.platform).toBe('Linux');
    expect(linuxMeta.platformVersion).toBe('6.11.0');
    expect(linuxMeta.architecture).toBe('x86');
    expect(linuxMeta.fullVersion).toBe('156.0.7200.84');
    expect(linuxMeta.formFactors).toEqual(['Desktop']);
    expect(resolveIsolatedNavigatorPlatform('darwin')).toBe('MacIntel');
    expect(resolveIsolatedNavigatorPlatform('win32')).toBe('Win32');
    expect(resolveIsolatedNavigatorPlatform('linux')).toBe('Linux x86_64');

    // Deterministic hardware profile derivation + valid buckets across 100 distinct machineIds
    const sampleId = 'a'.repeat(32);
    expect(deriveProfileHardwareProfile(sampleId)).toEqual(deriveProfileHardwareProfile(sampleId));

    const validCores = new Set([4, 6, 8, 10, 12, 16]);
    const validMemory = new Set([4, 8]);
    const observedCores = new Set<number>();
    const observedMemory = new Set<number>();
    const observedSeeds = new Set<number>();

    for (let i = 0; i < 100; i += 1) {
      const id = crypto.createHash('md5').update(`profile-${i}`).digest('hex');
      const hw = deriveProfileHardwareProfile(id);
      expect(validCores.has(hw.hardwareConcurrency)).toBe(true);
      expect(validMemory.has(hw.deviceMemory)).toBe(true);
      expect(Number.isInteger(hw.noiseSeed)).toBe(true);
      expect(hw.noiseSeed).toBeGreaterThanOrEqual(1);
      expect(hw.noiseSeed).toBeLessThanOrEqual(0xffffffff);
      observedCores.add(hw.hardwareConcurrency);
      observedMemory.add(hw.deviceMemory);
      observedSeeds.add(hw.noiseSeed);
    }

    expect(observedCores.size).toBeGreaterThan(2);
    expect(observedMemory.size).toBe(2);
    expect(observedSeeds.size).toBe(100);

    // Deterministic per-profile WebGL vendor/renderer derivation aligned with platform & graphicsBackend
    const safeWebglRegex = /^[A-Za-z0-9 ._,():/-]{2,128}$/;
    expect(deriveProfileWebglIdentity(sampleId, 'auto', 'darwin')).toEqual(
      deriveProfileWebglIdentity(sampleId, 'auto', 'darwin'),
    );

    const darwinMetal = deriveProfileWebglIdentity(sampleId, 'auto', 'darwin');
    expect(darwinMetal.vendor).toBe('Google Inc. (Apple)');
    expect(darwinMetal.renderer).toMatch(/ANGLE Metal Renderer: Apple M/);
    expect(safeWebglRegex.test(darwinMetal.vendor)).toBe(true);
    expect(safeWebglRegex.test(darwinMetal.renderer)).toBe(true);

    const darwinGl = deriveProfileWebglIdentity(sampleId, 'angle-opengl', 'darwin');
    expect(darwinGl.vendor).toBe('Google Inc. (Apple)');
    expect(darwinGl.renderer).toMatch(/OpenGL/);

    const winD3d = deriveProfileWebglIdentity(sampleId, 'auto', 'win32');
    expect(winD3d.vendor).toMatch(/^Google Inc\. \((?:NVIDIA|AMD|Intel)\)$/);
    expect(winD3d.renderer).toMatch(/Direct3D11/);

    const winVk = deriveProfileWebglIdentity(sampleId, 'angle-vulkan', 'win32');
    expect(winVk.renderer).toMatch(/Vulkan/);

    const winGl = deriveProfileWebglIdentity(sampleId, 'angle-opengl', 'win32');
    expect(winGl.renderer).toMatch(/OpenGL/);

    const linuxVk = deriveProfileWebglIdentity(sampleId, 'auto', 'linux');
    expect(linuxVk.vendor).toMatch(/^Google Inc\. \((?:NVIDIA|AMD|Intel)\)$/);
    expect(linuxVk.renderer).toMatch(/Vulkan/);

    const linuxGl = deriveProfileWebglIdentity(sampleId, 'angle-opengl', 'linux');
    expect(linuxGl.renderer).toMatch(/OpenGL/);

    const swift = deriveProfileWebglIdentity(sampleId, 'swiftshader', 'darwin');
    expect(swift.vendor).toBe('Google Inc. (Google)');
    expect(swift.renderer).toMatch(/SwiftShader/);

    // Distinct machineIds cover multiple GPU renderers without leaking raw machineId
    const seenRenderers = new Set<string>();
    for (let i = 0; i < 40; i += 1) {
      const id = crypto.createHash('md5').update(`gpu-profile-${i}`).digest('hex');
      const gpu = deriveProfileWebglIdentity(id, 'auto', 'darwin');
      expect(gpu.vendor).not.toContain(id);
      expect(gpu.renderer).not.toContain(id);
      expect(safeWebglRegex.test(gpu.vendor)).toBe(true);
      expect(safeWebglRegex.test(gpu.renderer)).toBe(true);
      seenRenderers.add(gpu.renderer);
    }
    expect(seenRenderers.size).toBeGreaterThanOrEqual(4);
  });

  it('keeps isolated-window-preload strictly free of Main-World Electron IPC bridge exposure', () => {
    const preloadSourcePath = path.resolve(
      __dirname,
      '..',
      'preload',
      'isolated-window-preload.ts',
    );
    const source = fs.readFileSync(preloadSourcePath, 'utf8');
    expect(source).not.toContain('contextBridge');
    expect(source).not.toContain('exposeInMainWorld');
    expect(source).not.toContain('window.claudedeck =');
    expect(source).toContain('webFrame.executeJavaScript');
    expect(source).toContain('--claudedeck-fp-b64=');
    expect(source).toContain('claudedeck:isolated-i18n:get-config');
    expect(source).toContain('claudedeck:isolated-i18n:translate-input');
    expect(source).toContain('claudedeck:isolated-i18n:push-output');
  });

  it('injects worker anti-detect script into worker, shared_worker, and service_worker targets before runIfWaitingForDebugger and notifies onWindowClosed once', async () => {
    const closedEvents: string[] = [];
    const { runtime, createdWindows } = createMockElectronRuntime();
    const manager = new IsolatedWindowManager({
      electronModule: runtime,
      onWindowClosed: (closedProfileId) => {
        closedEvents.push(closedProfileId);
      },
    });
    const profile = makeProfile({
      name: 'Worker-Guard',
      mixedPort: 24140,
      dnsPort: 34140,
      webgl: 'disabled',
      canvas: 'block-readback',
    });
    const geo: AlignedGeoLocale = {
      tz: 'Europe/London',
      posixLocale: 'en_GB.UTF-8',
      browserLang: 'en-GB',
      acceptLanguage: 'en-GB,en;q=0.9',
    };

    await manager.openWindow(profile, geo, { profileId: profile.id, target: 'claude-web' });
    const win = createdWindows[0]!;

    for (const workerType of ['worker', 'shared_worker', 'service_worker'] as const) {
      const sessId = `${workerType}-sess`;
      for (const msgListener of win.debuggerListeners.get('message') ?? []) {
        msgListener({}, 'Target.attachedToTarget', {
          sessionId: sessId,
          targetInfo: { targetId: `t-${workerType}`, type: workerType, url: 'https://claude.ai/sw.js' },
          waitingForDebugger: true,
        });
      }
      await vi.waitFor(() => {
        const cmds = win.cdpCommands.filter((c) => c.sessionId === sessId);
        expect(cmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
      });
      const cmds = win.cdpCommands.filter((c) => c.sessionId === sessId);
      expect(cmds.map((c) => c.method)).toEqual([
        'Emulation.setTimezoneOverride',
        'Emulation.setLocaleOverride',
        'Emulation.setUserAgentOverride',
        'Emulation.setHardwareConcurrencyOverride',
        'Target.setAutoAttach',
        'Debugger.enable',
        'Debugger.setInstrumentationBreakpoint',
        'Runtime.runIfWaitingForDebugger',
      ]);
    }

    // Execute worker script inside a pure WorkerGlobalScope (NO window, document, or screen!)
    const createWorkerGlobalSandbox = () => {
      class MockGPU {
        async requestAdapter() {
          return {
            info: {
              vendor: 'apple',
              architecture: 'metal-3',
              device: 'Apple M4 Max Host Leak',
              description: '',
            },
          };
        }
      }
      const gpuInstance = new MockGPU();
      class MockWorkerNavigator {
        get hardwareConcurrency() {
          return 14;
        }
        get deviceMemory() {
          return 32;
        }
        get language() {
          return 'zh-CN';
        }
        get languages() {
          return ['zh-CN'];
        }
        get gpu() {
          return gpuInstance;
        }
      }
      class MockOffscreenCtx2D {
        getImageData(_sx: number, _sy: number, sw: number, sh: number) {
          const buf = new Uint8ClampedArray(sw * sh * 4);
          for (let i = 0; i < sw * sh; i += 1) {
            buf[i * 4] = 80 + i;
            buf[i * 4 + 1] = 120 + i;
            buf[i * 4 + 2] = 160 + i;
            buf[i * 4 + 3] = 255;
          }
          return { data: buf, width: sw, height: sh };
        }
        putImageData() {}
        drawImage() {}
      }
      class MockOffscreenCanvas {
        public width: number;
        public height: number;
        constructor(w = 4, h = 4) {
          this.width = w;
          this.height = h;
        }
        getContext(type: string) {
          if (type === '2d') return new MockOffscreenCtx2D();
          return { kind: `worker-${type}` };
        }
        async convertToBlob() {
          return { size: 16 };
        }
      }
      class MockWebGL {
        getParameter(pname: number) {
          if (pname === 0x9245) return 'Host Apple Vendor';
          if (pname === 0x9246) return 'Host Apple M4 Max';
          return 'ok';
        }
        readPixels(_x: number, _y: number, w: number, h: number, _f: number, _t: number, dst: Uint8Array) {
          for (let i = 0; i < w * h; i += 1) {
            const v = i % 2 === 0 ? 200 : 120;
            dst[i * 4] = v;
            dst[i * 4 + 1] = v;
            dst[i * 4 + 2] = v;
            dst[i * 4 + 3] = 255;
          }
        }
      }
      class MockWebGL2 extends MockWebGL {}

      const workerNav = new MockWorkerNavigator();
      const workerScope: Record<string, unknown> = {
        WorkerNavigator: MockWorkerNavigator,
        navigator: workerNav,
        GPU: MockGPU,
        OffscreenCanvas: MockOffscreenCanvas,
        OffscreenCanvasRenderingContext2D: MockOffscreenCtx2D,
        WebGLRenderingContext: MockWebGL,
        WebGL2RenderingContext: MockWebGL2,
      };
      workerScope.self = workerScope;
      return { workerScope, MockOffscreenCanvas, MockOffscreenCtx2D, MockWebGL };
    };

    // Mode 1: Strict WebGL disabled + Canvas block-readback inside WorkerGlobalScope
    const strictWorkerScript = buildIsolatedWorkerWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-GB',
      acceptLanguage: 'en-GB,en;q=0.9',
      hardwareConcurrency: 6,
      deviceMemory: 8,
      noiseSeed: 0x13572468,
    });
    const strictWorker = createWorkerGlobalSandbox();
    vm.runInNewContext(strictWorkerScript, strictWorker.workerScope);

    const sNav = strictWorker.workerScope.navigator as {
      hardwareConcurrency: number;
      deviceMemory: number;
      language: string;
      languages: readonly string[];
      webdriver?: boolean;
      gpu: { requestAdapter(): Promise<unknown> };
    };
    expect(sNav.hardwareConcurrency).toBe(6);
    expect(sNav.deviceMemory).toBe(8);
    expect(sNav.language).toBe('en-GB');
    expect(sNav.languages).toEqual(['en-GB', 'en']);
    expect(Object.isFrozen(sNav.languages)).toBe(true);
    // WorkerNavigator.prototype must NEVER define webdriver (matches real Chromium Workers)
    expect(
      'webdriver' in
        (strictWorker.workerScope.WorkerNavigator as { prototype: object }).prototype,
    ).toBe(false);
    expect('webdriver' in sNav).toBe(false);
    expect(sNav.webdriver).toBeUndefined();
    expect(await sNav.gpu.requestAdapter()).toBeNull();

    const sOff = new strictWorker.MockOffscreenCanvas(4, 4);
    expect(sOff.getContext('webgl')).toBeNull();
    expect(sOff.getContext('webgl2')).toBeNull();
    expect(sOff.getContext('webgpu')).toBeNull();
    await expect(sOff.convertToBlob()).rejects.toThrow(/Tainted OffscreenCanvases may not be exported/i);
    const sCtx2d = sOff.getContext('2d') as InstanceType<typeof strictWorker.MockOffscreenCtx2D>;
    expect(() => sCtx2d.getImageData(0, 0, 4, 4)).toThrow(/tainted by cross-origin data/i);

    // Mode 2: Native WebGL + Canvas with noiseSeed inside WorkerGlobalScope
    const nativeWorkerScript = buildIsolatedWorkerWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      hardwareConcurrency: 12,
      deviceMemory: 16,
      noiseSeed: 0x24681357,
      webglVendor: 'Google Inc. (Intel)',
      webglRenderer: 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics, OpenGL 4.6.0)',
    });
    const nativeWorker = createWorkerGlobalSandbox();
    vm.runInNewContext(nativeWorkerScript, nativeWorker.workerScope);

    const nNav = nativeWorker.workerScope.navigator as {
      gpu: { requestAdapter(): Promise<{ info: { vendor: string; architecture: string; device: string } }> };
    };
    const wAdapter = await nNav.gpu.requestAdapter();
    expect(wAdapter.info.vendor).toBe('intel');
    expect(wAdapter.info.architecture).toBe('gen-12lp');
    expect(wAdapter.info.device).toBe('');

    const wGl = new nativeWorker.MockWebGL();
    expect(wGl.getParameter(0x9245)).toBe('Google Inc. (Intel)');
    expect(wGl.getParameter(0x9246)).toBe('ANGLE (Intel, Intel(R) Iris(R) Xe Graphics, OpenGL 4.6.0)');
    const wPixels = new Uint8Array(4 * 4 * 4);
    const expectedUnperturbed: number[] = [];
    for (let i = 0; i < 16; i += 1) {
      const v = i % 2 === 0 ? 200 : 120;
      expectedUnperturbed.push(v, v, v, 255);
    }
    wGl.readPixels(0, 0, 4, 4, 0x1908, 0x1401, wPixels);
    expect(Array.from(wPixels)).not.toEqual(expectedUnperturbed);

    // Verify onWindowClosed fires exactly once when window closes
    expect(closedEvents).toEqual([]);
    await manager.closeWindow(profile.id);
    await manager.closeWindow(profile.id);
    expect(closedEvents).toEqual([profile.id]);

    // Verify buildIsolatedPageWorldScript shares maskedNativeFns across same-origin iframes and preserves silent AudioBuffer zeros
    const sharedRealmToken = 'fedcba9876543210fedcba9876543210';
    const pageScript = buildIsolatedPageWorldScript({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-GB',
      acceptLanguage: 'en-GB,en;q=0.9',
      hardwareConcurrency: 8,
      deviceMemory: 16,
      noiseSeed: 0x2468ace0,
      realmGuardToken: sharedRealmToken,
    });
    const buildFrameRealm = (topWin?: Record<string, unknown>) => {
      class FrameCanvas {
        getContext() {
          return null;
        }
        toDataURL() {
          return '';
        }
        toBlob() {}
      }
      class FrameAudioBuffer {
        private readonly ch = new Float32Array(32);
        getChannelData() {
          return this.ch;
        }
        copyFromChannel(dst: Float32Array, _c: number, offset = 0) {
          dst.set(this.ch.subarray(offset, offset + dst.length), 0);
        }
      }
      const winObj: Record<string, unknown> = {
        screen: { width: 2560, height: 1440 },
        devicePixelRatio: 1,
      };
      winObj.window = winObj;
      winObj.top = topWin ?? winObj;
      winObj.parent = topWin ?? winObj;
      const vmCtx = vm.createContext({
        window: winObj,
        HTMLCanvasElement: FrameCanvas,
        AudioBuffer: FrameAudioBuffer,
      });
      winObj.Function = vm.runInContext('Function', vmCtx);
      return { vmCtx, winObj, FrameCanvas, FrameAudioBuffer };
    };
    const parentFrame = buildFrameRealm();
    vm.runInContext(pageScript, parentFrame.vmCtx);
    const childFrame = buildFrameRealm(parentFrame.winObj);
    vm.runInContext(pageScript, childFrame.vmCtx);
    const childToStr = (
      childFrame.winObj.Function as { prototype: { toString: (this: unknown) => string } }
    ).prototype.toString;
    expect(childToStr.call(parentFrame.FrameCanvas.prototype.toDataURL)).toBe(
      'function toDataURL() { [native code] }',
    );
    const silentAudio = new parentFrame.FrameAudioBuffer();
    expect(Array.from(silentAudio.getChannelData())).toEqual(new Array(32).fill(0));
  });

  it('scopes Target.targetCreated shared_worker attachment to ownBrowserContextId, falls back cleanly when Debugger.enable rejects, and prevents orphaned partitions in clearProfilePartition', async () => {
    const userDataDir = createTempDir('isolated-userdata-');
    const mockEnv = createMockElectronRuntime();

    // Override sendCommand on created windows to return browserContextId='ctx-own' on Target.getTargetInfo
    // and optionally reject Debugger.enable for session 'fallback-worker-sess'
    const origBW = mockEnv.runtime.BrowserWindow;
    mockEnv.runtime.BrowserWindow = class CustomMockBW extends origBW {
      constructor(opts?: Record<string, unknown>) {
        super(opts);
        const origSend = this.webContents.debugger.sendCommand.bind(this.webContents.debugger);
        this.webContents.debugger.sendCommand = async (
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ) => {
          if (method === 'Target.getTargetInfo' && !sessionId) {
            await origSend(method, params, sessionId);
            return { targetInfo: { targetId: 'page-1', browserContextId: 'ctx-own' } };
          }
          if (method === 'Debugger.enable' && sessionId === 'fallback-worker-sess') {
            throw new Error('Debugger domain unsupported in mock');
          }
          if (
            method === 'Debugger.setInstrumentationBreakpoint' &&
            sessionId === 'real-bp-worker-sess'
          ) {
            await origSend(method, params, sessionId);
            return { breakpointId: 'bp-before-script-1' };
          }
          return origSend(method, params, sessionId);
        };
      }
    };

    const manager = new IsolatedWindowManager({
      electronModule: mockEnv.runtime,
      userDataDir,
    });
    const geo: AlignedGeoLocale = {
      tz: 'America/Chicago',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    // 1. clearProfilePartition on never-instantiated profile without disk dir:
    //    must NOT call session.fromPartition and must NOT materialize an empty dir!
    const neverOpened = makeProfile({ name: 'Never-Opened', mixedPort: 24150, dnsPort: 34150 });
    await manager.clearProfilePartition(neverOpened.id);
    expect(mockEnv.sessionCalls).toHaveLength(0);
    expect(
      fs.existsSync(path.join(userDataDir, 'Partitions', `claudedeck-p-${neverOpened.id}`)),
    ).toBe(false);

    // 2. clearProfilePartition on uninstantiated profile WITH pre-existing disk dir:
    //    removes disk dir without instantiating Chromium session!
    const diskOnly = makeProfile({ name: 'Disk-Only', mixedPort: 24151, dnsPort: 34151 });
    const diskOnlyDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${diskOnly.id}`);
    fs.mkdirSync(path.join(diskOnlyDir, 'Cache'), { recursive: true });
    fs.writeFileSync(path.join(diskOnlyDir, 'Cache', 'data_0'), 'cached');
    await manager.clearProfilePartition(diskOnly.id);
    expect(mockEnv.sessionCalls).toHaveLength(0);
    expect(fs.existsSync(diskOnlyDir)).toBe(false);

    // 3. Open window -> verify Target.targetCreated attaches ONLY to matching browserContextId='ctx-own'
    const liveProfile = makeProfile({ name: 'Live-Worker', mixedPort: 24152, dnsPort: 34152 });
    const livePartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${liveProfile.id}`);
    fs.mkdirSync(livePartDir, { recursive: true });
    await manager.openWindow(liveProfile, geo, {
      profileId: liveProfile.id,
      target: 'claude-web',
    });
    const win = mockEnv.createdWindows[0]!;

    for (const msgListener of win.debuggerListeners.get('message') ?? []) {
      // Foreign profile's shared_worker -> MUST be ignored!
      msgListener({}, 'Target.targetCreated', {
        targetInfo: {
          targetId: 'sw-foreign',
          type: 'shared_worker',
          browserContextId: 'ctx-other-profile',
        },
      });
      // Same profile's shared_worker -> MUST trigger Target.attachToTarget!
      msgListener({}, 'Target.targetCreated', {
        targetInfo: {
          targetId: 'sw-own',
          type: 'shared_worker',
          browserContextId: 'ctx-own',
        },
      });
    }
    await vi.waitFor(() => {
      const attachCmds = win.cdpCommands.filter((c) => c.method === 'Target.attachToTarget');
      expect(attachCmds).toHaveLength(1);
      expect(attachCmds[0]!.params).toEqual({ targetId: 'sw-own', flatten: true });
    });

    // 4. Fallback when Debugger.enable rejects -> Runtime.enable -> Runtime.evaluate -> Runtime.disable (never left enabled!)
    for (const msgListener of win.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'fallback-worker-sess',
        targetInfo: { targetId: 'sw-own', type: 'shared_worker', url: 'https://claude.ai/shared.js' },
        waitingForDebugger: true,
      });
    }
    await vi.waitFor(() => {
      const fbCmds = win.cdpCommands.filter((c) => c.sessionId === 'fallback-worker-sess');
      expect(fbCmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
    });
    const fbMethods = win.cdpCommands
      .filter((c) => c.sessionId === 'fallback-worker-sess')
      .map((c) => c.method);
    expect(fbMethods).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Target.setAutoAttach',
      'Runtime.enable',
      'Runtime.evaluate',
      'Runtime.disable',
      'Runtime.runIfWaitingForDebugger',
    ]);

    // 4b. Real Chromium breakpointId + callFrameId path: removeBreakpoint -> evaluateOnCallFrame -> resume -> disable
    for (const msgListener of win.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'real-bp-worker-sess',
        targetInfo: { targetId: 'w-real', type: 'worker', url: 'blob:https://claude.ai/real' },
        waitingForDebugger: true,
      });
    }
    await vi.waitFor(() => {
      const cmds = win.cdpCommands.filter((c) => c.sessionId === 'real-bp-worker-sess');
      expect(cmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
    });
    const prePauseIdx = win.cdpCommands.length;
    for (const msgListener of win.debuggerListeners.get('message') ?? []) {
      msgListener(
        {},
        'Debugger.paused',
        { reason: 'instrumentation', callFrames: [{ callFrameId: 'frame-top-0' }] },
        'real-bp-worker-sess',
      );
    }
    await vi.waitFor(() => {
      const postPause = win.cdpCommands
        .slice(prePauseIdx)
        .filter((c) => c.sessionId === 'real-bp-worker-sess');
      expect(postPause.map((c) => c.method)).toEqual([
        'Debugger.removeBreakpoint',
        'Debugger.evaluateOnCallFrame',
        'Debugger.resume',
        'Debugger.disable',
      ]);
      expect(postPause[0]!.params).toEqual({ breakpointId: 'bp-before-script-1' });
      expect(postPause[1]!.params?.callFrameId).toBe('frame-top-0');
    });

    // 4c. Already-running worker (waitingForDebugger: false) evaluates directly without Debugger.enable
    for (const msgListener of win.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'running-sw-sess',
        targetInfo: { targetId: 'sw-running', type: 'shared_worker', url: 'https://claude.ai/sw.js' },
        waitingForDebugger: false,
      });
    }
    await vi.waitFor(() => {
      const runningSwCmds = win.cdpCommands.filter((c) => c.sessionId === 'running-sw-sess');
      expect(runningSwCmds.map((c) => c.method)).toEqual([
        'Emulation.setTimezoneOverride',
        'Emulation.setLocaleOverride',
        'Emulation.setUserAgentOverride',
        'Emulation.setHardwareConcurrencyOverride',
        'Target.setAutoAttach',
        'Runtime.evaluate',
        'Runtime.runIfWaitingForDebugger',
      ]);
    });

    // 5. clearProfilePartition on instantiated partition invokes Chromium session clear methods
    await manager.clearProfilePartition(liveProfile.id);
    expect(mockEnv.sessionCalls).toHaveLength(1);
    expect(mockEnv.sessionCalls[0]!.clearStorageDataCalls).toBe(1);
    expect(mockEnv.sessionCalls[0]!.clearCacheCalls).toBe(1);
  });

  it('aligns screenHeight upper bound to 2400 and applies resolveEffectiveDisplayScale for 3840x2160 default vs custom 1x profiles', async () => {
    // 1. buildIsolatedPageWorldScript supports 2400 height and clamps above 2400
    const script2400 = buildIsolatedPageWorldScript({
      screenWidth: 3840,
      screenHeight: 2400,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    expect(script2400).toContain('"screenHeight":2400');

    const scriptClamped = buildIsolatedPageWorldScript({
      screenWidth: 3840,
      screenHeight: 2800,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    expect(scriptClamped).toContain('"screenHeight":2400');

    // 2. 3840x2160 preset with pixelRatio=1 & customConfigured=undefined resolves to 2x;
    //    3840x2160 with customConfigured=true & pixelRatio=1 preserves 1x!
    const { runtime, createdWindows } = createMockElectronRuntime();
    const manager = new IsolatedWindowManager({
      preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
      electronModule: runtime,
    });
    const geoUs: AlignedGeoLocale = {
      tz: 'America/Los_Angeles',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    const baseFp = generateFingerprint({
      screenWidth: 3840,
      screenHeight: 2160,
      pixelRatio: 1,
      customDisplay: false,
    });
    expect(baseFp.display.pixelRatio).toBe(1);
    expect(baseFp.display.customConfigured).toBeUndefined();

    const preset4kProfile = makeProfile({
      name: 'Preset-4K-Auto-2x',
      mixedPort: 24110,
      dnsPort: 34110,
      fingerprint: baseFp,
    });

    const custom4k1xFp = generateFingerprint({
      screenWidth: 3840,
      screenHeight: 2160,
      pixelRatio: 1,
      customDisplay: true,
    });
    expect(custom4k1xFp.display.pixelRatio).toBe(1);
    expect(custom4k1xFp.display.customConfigured).toBe(true);

    const custom4k1xProfile = makeProfile({
      name: 'Custom-4K-Explicit-1x',
      mixedPort: 24111,
      dnsPort: 34111,
      fingerprint: custom4k1xFp,
    });

    await manager.openWindow(preset4kProfile, geoUs, {
      profileId: preset4kProfile.id,
      target: 'self-test',
    });
    await manager.openWindow(custom4k1xProfile, geoUs, {
      profileId: custom4k1xProfile.id,
      target: 'self-test',
    });

    const winPreset = createdWindows[0]!;
    const presetArgs = (winPreset.options.webPreferences as Record<string, unknown>)
      .additionalArguments as string[];
    const presetPayload = JSON.parse(
      Buffer.from(
        presetArgs.find((a) => a.startsWith('--claudedeck-fp-b64='))!.slice('--claudedeck-fp-b64='.length),
        'base64',
      ).toString('utf8'),
    ) as Record<string, unknown>;
    expect(presetPayload.pixelRatio).toBe(2);
    const presetMetricsCmd = winPreset.cdpCommands.find(
      (c) => c.method === 'Emulation.setDeviceMetricsOverride',
    )!;
    expect(presetMetricsCmd.params?.deviceScaleFactor).toBe(2);
    const presetPageScriptCmd = winPreset.cdpCommands.find(
      (c) => c.method === 'Page.addScriptToEvaluateOnNewDocument',
    )!;
    expect(String(presetPageScriptCmd.params?.source ?? '')).toContain('"pixelRatio":2');

    const winCustom = createdWindows[1]!;
    const customArgs = (winCustom.options.webPreferences as Record<string, unknown>)
      .additionalArguments as string[];
    const customPayload = JSON.parse(
      Buffer.from(
        customArgs.find((a) => a.startsWith('--claudedeck-fp-b64='))!.slice('--claudedeck-fp-b64='.length),
        'base64',
      ).toString('utf8'),
    ) as Record<string, unknown>;
    expect(customPayload.pixelRatio).toBe(1);
    const customMetricsCmd = winCustom.cdpCommands.find(
      (c) => c.method === 'Emulation.setDeviceMetricsOverride',
    )!;
    expect(customMetricsCmd.params?.deviceScaleFactor).toBe(1);
    const customPageScriptCmd = winCustom.cdpCommands.find(
      (c) => c.method === 'Page.addScriptToEvaluateOnNewDocument',
    )!;
    expect(String(customPageScriptCmd.params?.source ?? '')).toContain('"pixelRatio":1');

    // tileSideBySide preserves tracked effectivePixelRatio (2 for preset4kProfile, 1 for custom4k1xProfile)
    await manager.tileSideBySide([preset4kProfile.id, custom4k1xProfile.id]);
    const lastPresetMetrics = [...winPreset.cdpCommands]
      .reverse()
      .find((c) => c.method === 'Emulation.setDeviceMetricsOverride')!;
    const lastCustomMetrics = [...winCustom.cdpCommands]
      .reverse()
      .find((c) => c.method === 'Emulation.setDeviceMetricsOverride')!;
    expect(lastPresetMetrics.params?.deviceScaleFactor).toBe(2);
    expect(lastCustomMetrics.params?.deviceScaleFactor).toBe(1);

    await manager.closeAll();
  });

  it('hardens prerender page targets, worklet other targets, early ownBrowserContextId race, senderFrame verification, and zero-DOM companion window lifecycle', async () => {
    expect(ISOLATED_TRANSLATOR_CHANNELS).toEqual({
      GET_CONFIG: 'claudedeck:isolated-i18n:get-config',
      TRANSLATE_INPUT: 'claudedeck:isolated-i18n:translate-input',
      PUSH_OUTPUT: 'claudedeck:isolated-i18n:push-output',
    });
    expect(resolveAudioMaxChannels('usb_focusrite_scarlett_4i4_4g')).toBe(4);
    expect(resolveAudioMaxChannels('usb_behringer_umc404hd')).toBe(4);
    expect(resolveAudioMaxChannels('usb_steinberg_ur24c')).toBe(4);
    expect(resolveAudioMaxChannels('usb_focusrite_scarlett_solo_4g')).toBe(2);
    expect(resolveAudioMaxChannels(null)).toBe(2);

    const mockEnv = createMockElectronRuntime();
    const mainFramesByWinId = new Map<number, object>();
    const liveUrlsByWinId = new Map<number, string>();
    const currentBoundsByWinId = new Map<number, Bounds>();
    let earlyWorkerFiredDuringAutoAttach = false;

    const origBW = mockEnv.runtime.BrowserWindow;
    mockEnv.runtime.BrowserWindow = class CompanionAndPrerenderBW extends origBW {
      constructor(opts?: ConstructorParameters<typeof origBW>[0]) {
        super(opts);
        const rawOpts = (opts ?? {}) as Record<string, unknown>;
        const frameToken = { frameKind: 'main', winId: this.id };
        mainFramesByWinId.set(this.id, frameToken);
        const initialB: Bounds = {
          x: 120,
          y: 90,
          width: typeof rawOpts.width === 'number' ? rawOpts.width : 1536,
          height: typeof rawOpts.height === 'number' ? rawOpts.height : 920,
        };
        currentBoundsByWinId.set(this.id, initialB);

        Object.assign(this.webContents, {
          mainFrame: frameToken,
          getURL: () => liveUrlsByWinId.get(this.id) ?? '',
        });

        const origLoadUrl = this.loadURL.bind(this);
        this.loadURL = async (url: string) => {
          liveUrlsByWinId.set(this.id, url);
          await origLoadUrl(url);
        };

        const origSetBounds = this.setBounds.bind(this);
        this.setBounds = (bounds: Bounds) => {
          currentBoundsByWinId.set(this.id, { ...bounds });
          origSetBounds(bounds);
        };
        (this as unknown as { getBounds: () => Bounds }).getBounds = () => ({
          ...(currentBoundsByWinId.get(this.id) ?? initialB),
        });
        (
          this as unknown as {
            removeListener: (event: string, listener: (...args: unknown[]) => void) => void;
          }
        ).removeListener = (event: string, listener: (...args: unknown[]) => void) => {
          const rec = mockEnv.createdWindows.find((w) => w.id === this.id);
          const list = rec?.windowListeners.get(event);
          if (list) {
            const idx = list.indexOf(listener);
            if (idx >= 0) list.splice(idx, 1);
          }
        };

        const origSend = this.webContents.debugger.sendCommand.bind(this.webContents.debugger);
        this.webContents.debugger.sendCommand = async (
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ) => {
          if (method === 'Target.getTargetInfo' && !sessionId) {
            await origSend(method, params, sessionId);
            return { targetInfo: { targetId: `self-${this.id}`, browserContextId: `ctx-${this.id}` } };
          }
          if (method === 'Target.setAutoAttach' && !sessionId && !earlyWorkerFiredDuringAutoAttach) {
            earlyWorkerFiredDuringAutoAttach = true;
            await origSend(method, params, sessionId);
            const rec = mockEnv.createdWindows.find((w) => w.id === this.id);
            for (const msgListener of rec?.debuggerListeners.get('message') ?? []) {
              // Fires synchronously BEFORE Target.setDiscoverTargets — proves ownBrowserContextId was already resolved!
              msgListener({}, 'Target.targetCreated', {
                targetInfo: {
                  targetId: 'early-sw-1',
                  type: 'service_worker',
                  browserContextId: `ctx-${this.id}`,
                },
              });
              msgListener({}, 'Target.targetCreated', {
                targetInfo: {
                  targetId: 'prerender-page-1',
                  type: 'page',
                  subtype: 'prerender',
                  browserContextId: `ctx-${this.id}`,
                },
              });
              // Non-prerender page target MUST NOT be auto-attached via targetCreated
              msgListener({}, 'Target.targetCreated', {
                targetInfo: {
                  targetId: 'normal-popup-page',
                  type: 'page',
                  browserContextId: `ctx-${this.id}`,
                },
              });
            }
            return {};
          }
          return origSend(method, params, sessionId);
        };
      }
    };

    interface MockCompanionRecord {
      profileId: string;
      initialParentBounds: Bounds;
      destroyed: boolean;
      closedCalls: number;
      hideCalls: number;
      showInactiveCalls: number;
      boundsUpdates: Bounds[];
      instance: CompanionWindowLike;
    }

    const spawnedCompanions: MockCompanionRecord[] = [];
    const manager = new IsolatedWindowManager({ electronModule: mockEnv.runtime });
    manager.setCompanionWindowFactory((params: CompanionWindowFactoryParams) => {
      const rec: MockCompanionRecord = {
        profileId: params.profileId,
        initialParentBounds: { ...params.parentBounds },
        destroyed: false,
        closedCalls: 0,
        hideCalls: 0,
        showInactiveCalls: 0,
        boundsUpdates: [],
        instance: {
          isDestroyed: () => rec.destroyed,
          close: () => {
            rec.closedCalls += 1;
            rec.destroyed = true;
          },
          setBounds: (b) => {
            rec.boundsUpdates.push({ ...b });
          },
          hide: () => {
            rec.hideCalls += 1;
          },
          showInactive: () => {
            rec.showInactiveCalls += 1;
          },
        },
      };
      spawnedCompanions.push(rec);
      return rec.instance;
    });

    const geoUs: AlignedGeoLocale = {
      tz: 'America/Los_Angeles',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    const claudeProfile = makeProfile({ name: 'Claude-Companion', mixedPort: 24160, dnsPort: 34160 });
    const ipProfile = makeProfile({ name: 'IP-No-Companion', mixedPort: 24161, dnsPort: 34161 });

    const infoClaude = await manager.openWindow(claudeProfile, geoUs, {
      profileId: claudeProfile.id,
      target: 'claude-web',
    });
    const infoIp = await manager.openWindow(ipProfile, geoUs, {
      profileId: ipProfile.id,
      target: 'ip-check',
    });

    // 1. Companion spawned ONLY for claude.ai, NEVER for ip-check, and parent window dimensions are untouched
    expect(spawnedCompanions).toHaveLength(1);
    expect(spawnedCompanions[0]!.profileId).toBe(claudeProfile.id);
    const claudeWinRec = mockEnv.createdWindows[0]!;
    expect(claudeWinRec.boundsHistory).toEqual([]);

    // 2. Early service_worker + prerender page targetCreated attached cleanly using pre-resolved ownBrowserContextId
    await vi.waitFor(() => {
      const attachCmds = claudeWinRec.cdpCommands.filter((c) => c.method === 'Target.attachToTarget');
      expect(attachCmds.map((c) => c.params?.targetId)).toEqual(['early-sw-1', 'prerender-page-1']);
    });

    // 3. Prerender ('page') receives frame-level Emulation/Network/Page overrides, and Worklet ('other') receives worker-level instrumentation
    for (const msgListener of claudeWinRec.debuggerListeners.get('message') ?? []) {
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'prerender-sess-1',
        targetInfo: { targetId: 'prerender-page-1', type: 'page', subtype: 'prerender', url: 'https://claude.ai/chats' },
        waitingForDebugger: true,
      });
      msgListener({}, 'Target.attachedToTarget', {
        sessionId: 'worklet-sess-1',
        targetInfo: { targetId: 'worklet-1', type: 'other', url: 'https://claude.ai/audio-worklet.js' },
        waitingForDebugger: true,
      });
    }
    await vi.waitFor(() => {
      const prerenderCmds = claudeWinRec.cdpCommands.filter((c) => c.sessionId === 'prerender-sess-1');
      const workletCmds = claudeWinRec.cdpCommands.filter((c) => c.sessionId === 'worklet-sess-1');
      expect(prerenderCmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
      expect(workletCmds.some((c) => c.method === 'Runtime.runIfWaitingForDebugger')).toBe(true);
    });
    expect(
      claudeWinRec.cdpCommands
        .filter((c) => c.sessionId === 'prerender-sess-1')
        .map((c) => c.method),
    ).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Network.enable',
      'Network.setExtraHTTPHeaders',
      'Emulation.setDeviceMetricsOverride',
      'Page.enable',
      'Page.addScriptToEvaluateOnNewDocument',
      'Target.setAutoAttach',
      'Runtime.runIfWaitingForDebugger',
    ]);
    expect(
      claudeWinRec.cdpCommands
        .filter((c) => c.sessionId === 'worklet-sess-1')
        .map((c) => c.method),
    ).toEqual([
      'Emulation.setTimezoneOverride',
      'Emulation.setLocaleOverride',
      'Emulation.setUserAgentOverride',
      'Emulation.setHardwareConcurrencyOverride',
      'Target.setAutoAttach',
      'Debugger.enable',
      'Debugger.setInstrumentationBreakpoint',
      'Runtime.runIfWaitingForDebugger',
    ]);

    // 4. resolveIsolatedSenderFrame strictly accepts ONLY live mainFrame and rejects null/undefined/subframes/destroyed
    const claudeMainFrame = mainFramesByWinId.get(infoClaude.windowId)!;
    const ipMainFrame = mainFramesByWinId.get(infoIp.windowId)!;
    liveUrlsByWinId.set(infoClaude.windowId, 'https://claude.ai/chat/live-123');

    expect(manager.resolveIsolatedSenderFrame(null)).toBeNull();
    expect(manager.resolveIsolatedSenderFrame(undefined)).toBeNull();
    expect(manager.resolveIsolatedSenderFrame({ subframe: true })).toBeNull();
    expect(manager.resolveIsolatedSenderFrame(claudeMainFrame)).toEqual({
      profileId: claudeProfile.id,
      currentUrl: 'https://claude.ai/chat/live-123',
    });
    expect(manager.resolveIsolatedSenderFrame(ipMainFrame)).toEqual({
      profileId: ipProfile.id,
      currentUrl: 'https://ip.sb',
    });

    // 5. Companion syncs on move/resize, hides on minimize, shows inactive on restore
    const comp1 = spawnedCompanions[0]!;
    currentBoundsByWinId.set(infoClaude.windowId, { x: 200, y: 140, width: 1400, height: 860 });
    for (const fn of claudeWinRec.windowListeners.get('move') ?? []) fn();
    expect(comp1.boundsUpdates.at(-1)).toEqual({
      x: 200 + 1400 + 8,
      y: 140,
      width: 380,
      height: 860,
    });
    for (const fn of claudeWinRec.windowListeners.get('minimize') ?? []) fn();
    expect(comp1.hideCalls).toBe(1);
    for (const fn of claudeWinRec.windowListeners.get('restore') ?? []) fn();
    expect(comp1.showInactiveCalls).toBe(1);

    // 6. Toggling setCompanionPanelEnabled(false) closes companion; setCompanionPanelEnabled(true) re-spawns for open claude.ai window
    await manager.setCompanionPanelEnabled(false);
    expect(comp1.closedCalls).toBe(1);
    expect(comp1.destroyed).toBe(true);

    await manager.setCompanionPanelEnabled(true);
    expect(spawnedCompanions).toHaveLength(2);
    const comp2 = spawnedCompanions[1]!;
    expect(comp2.destroyed).toBe(false);

    // 7. Closing parent isolated window automatically closes its companion window and invalidates senderFrame
    await manager.closeWindow(claudeProfile.id);
    expect(comp2.closedCalls).toBe(1);
    expect(comp2.destroyed).toBe(true);
    expect(manager.resolveIsolatedSenderFrame(claudeMainFrame)).toBeNull();

    await manager.closeAll();
  });
});

describe('Fleet Isolation Audit', () => {
  it('scores a clean isolated fleet at 100% with zero findings', () => {
    const fakeHome = createTempDir('audit-home-');
    const projA = path.join(fakeHome, 'projects', 'alpha');
    const projB = path.join(fakeHome, 'projects', 'beta');
    fs.mkdirSync(projA, { recursive: true });
    fs.mkdirSync(projB, { recursive: true });

    const p1 = makeProfile({
      name: 'Clean-1',
      mixedPort: 24100,
      dnsPort: 34100,
      proxyTargetId: 'node-us-1',
      expectedCountryCode: 'US',
      resolvedCountryCode: 'US',
      resolvedExitIp: '73.162.10.22',
      authorizedMounts: [{ id: 'm1', hostPath: projA, guestAlias: 'alpha', readOnly: false }],
    });
    const p2 = makeProfile({
      name: 'Clean-2',
      mixedPort: 24101,
      dnsPort: 34101,
      proxyTargetId: 'node-uk-2',
      expectedCountryCode: 'GB',
      resolvedCountryCode: 'GB',
      resolvedExitIp: '81.2.69.142',
      resolvedTimezone: 'Europe/London',
      resolvedLocale: 'en_GB.UTF-8',
      resolvedBrowserLang: 'en-GB',
      authorizedMounts: [{ id: 'm2', hostPath: projB, guestAlias: 'beta', readOnly: true }],
    });

    const report = runFleetIsolationAudit([p1, p2], { homeDir: fakeHome });
    expect(() => FleetAuditReportSchema.parse(report)).not.toThrow();
    expect(report.totalProfiles).toBe(2);
    expect(report.findings).toEqual([]);
    expect(report.passedChecks).toBe(report.totalChecks);
    expect(report.scorePercent).toBe(100);
  });

  it('detects duplicate hostname (case-insensitive), MAC, machineId, hardwareUuid, SMBIOS serials, guest users, ports, and /30 subnet slots', () => {
    const p1 = makeProfile({ name: 'Alpha', mixedPort: 24100, dnsPort: 34100 });
    const p2 = makeProfile({
      name: 'Beta',
      // Distinct mixed port (24350 != 24100) that wraps to the SAME /30 subnet slot 1!
      mixedPort: 24350,
      dnsPort: 34100,
      fingerprint: {
        ...p1.fingerprint,
        hostname: p1.fingerprint.hostname.toLowerCase(),
        // Swap macAddress with p1.gatewayMacAddress to verify cross-field MAC collision detection
        macAddress: p1.fingerprint.gatewayMacAddress,
        gatewayMacAddress: p1.fingerprint.macAddress,
      },
    });
    const p3 = makeProfile({
      name: 'Gamma',
      mixedPort: 24100, // Direct duplicate mixed port with Alpha
      dnsPort: 34102,
    });

    expect(computeProfileSubnetSlot).toBe(computeProfileSubnetSlotShared);
    expect(computeProfileSubnetSlot(24100)).toBe(1);
    expect(computeProfileSubnetSlot(24350)).toBe(1);

    const report = runFleetIsolationAudit([p1, p2, p3]);
    expect(report.scorePercent).toBeLessThan(100);

    const summaryText = report.findings.map((f) => `${f.category}:${f.id}:${f.summary}`).join('\n');
    expect(summaryText).toContain('collision-hostname');
    expect(summaryText).toContain('collision-mac');
    expect(summaryText).toContain('collision-machine-id');
    expect(summaryText).toContain('collision-hardware-uuid');
    expect(summaryText).toContain('collision-smbios-serial');
    expect(summaryText).toContain('collision-guest-user');
    expect(summaryText).toContain('collision-audio-sink');
    expect(summaryText).toContain('collision-extension-id');
    expect(summaryText).toContain('collision-mixed-port');
    expect(summaryText).toContain('collision-dns-port');
    expect(summaryText).toContain('collision-subnet-slot');

    const subnetFinding = report.findings.find((f) => f.id.startsWith('collision-subnet-slot'));
    expect(subnetFinding).toBeDefined();
    expect(subnetFinding!.severity).toBe('critical');
    expect(subnetFinding!.profileIds).toContain(p1.id);
    expect(subnetFinding!.profileIds).toContain(p2.id);
    expect(subnetFinding!.profileIds).toContain(p3.id);
  });

  it('flags unbound proxy, missing/invalid geo alignment (critical when running, warning when stopped), and dangerous mounts', () => {
    const fakeHome = createTempDir('audit-danger-home-');
    const sshDir = path.join(fakeHome, '.ssh');
    fs.mkdirSync(sshDir, { recursive: true });

    const stoppedUnbound = makeProfile({
      name: 'Stopped-Unbound',
      status: 'stopped',
      proxyTargetId: null,
      resolvedTimezone: null,
      mixedPort: 24100,
      dnsPort: 34100,
    });

    const runningBadGeoAndMount = makeProfile({
      name: 'Running-Leaky',
      status: 'running',
      resolvedTimezone: null,
      mixedPort: 24101,
      dnsPort: 34101,
      authorizedMounts: [
        { id: 'bad-mount', hostPath: sshDir, guestAlias: 'sshkeys', readOnly: true },
      ],
    });

    const report = runFleetIsolationAudit([stoppedUnbound, runningBadGeoAndMount], {
      homeDir: fakeHome,
    });

    const unboundFinding = report.findings.find(
      (f) => f.category === 'proxy-binding' && f.profileIds.includes(stoppedUnbound.id),
    );
    expect(unboundFinding?.severity).toBe('warning');

    const stoppedGeoFinding = report.findings.find(
      (f) => f.category === 'geo-alignment' && f.profileIds.includes(stoppedUnbound.id),
    );
    expect(stoppedGeoFinding?.severity).toBe('warning');

    const runningGeoFinding = report.findings.find(
      (f) => f.category === 'geo-alignment' && f.profileIds.includes(runningBadGeoAndMount.id),
    );
    expect(runningGeoFinding?.severity).toBe('critical');

    const mountFinding = report.findings.find(
      (f) => f.category === 'mount-isolation' && f.profileIds.includes(runningBadGeoAndMount.id),
    );
    expect(mountFinding?.severity).toBe('critical');
    // Raw hostPath must be redacted to neutral /workspace/projects/<guestAlias> in audit findings
    expect(mountFinding?.summary).toContain('/workspace/projects/sshkeys');
    expect(mountFinding?.summary).not.toContain(sshDir);
    expect(mountFinding?.summary).not.toContain(fakeHome);
  });

  it('detects isolated smbios.chassisSerial, audioDevice.sinkName, browserPolicy.extensionId collisions and expectedCountryCode mismatch', () => {
    const base = makeProfile({
      name: 'Base-US',
      mixedPort: 24100,
      dnsPort: 34100,
      expectedCountryCode: 'US',
      resolvedCountryCode: 'US',
    });
    const collidedAndMismatched = makeProfile({
      name: 'Mismatch-JP',
      status: 'running',
      mixedPort: 24101,
      dnsPort: 34101,
      expectedCountryCode: 'US',
      resolvedCountryCode: 'JP',
      resolvedTimezone: 'Asia/Tokyo',
    });
    collidedAndMismatched.fingerprint.smbios.chassisSerial = base.fingerprint.smbios.chassisSerial;
    collidedAndMismatched.fingerprint.audioDevice.sinkName = base.fingerprint.audioDevice.sinkName;
    collidedAndMismatched.fingerprint.browserPolicy.extensionId =
      base.fingerprint.browserPolicy.extensionId;

    const report = runFleetIsolationAudit([base, collidedAndMismatched]);
    expect(report.findings.some((f) => f.id.startsWith('collision-smbios-serial'))).toBe(true);
    expect(report.findings.some((f) => f.id.startsWith('collision-audio-sink'))).toBe(true);
    expect(report.findings.some((f) => f.id.startsWith('collision-extension-id'))).toBe(true);

    const countryFinding = report.findings.find(
      (f) => f.id === `geo-country-mismatch-${collidedAndMismatched.id}`,
    );
    expect(countryFinding).toBeDefined();
    expect(countryFinding?.severity).toBe('critical');
    expect(countryFinding?.category).toBe('geo-alignment');
    expect(countryFinding?.summary).toContain('US');
    expect(countryFinding?.summary).toContain('JP');
  });
});

describe('Encrypted .cdeck Profile Backup', () => {
  it('roundtrips profiles with AES-256-GCM + scrypt, stripping authorizedMounts, transient status, and remoteVps credentials', () => {
    const sourceProfile = makeProfile({
      name: 'Backup-Primary',
      status: 'running',
      mixedPort: 24105,
      dnsPort: 34105,
      authorizedMounts: [
        {
          id: 'm-secret',
          hostPath: '/Users/alice/private-repo',
          guestAlias: 'private-repo',
          readOnly: false,
        },
      ],
      remoteVps: {
        endpointUrl: 'wss://vps.example.com:8443/tunnel',
        pinnedCertSha256: 'a'.repeat(64),
        credentialSecretId: 'sec_local_vault_token_999',
      },
    });
    sourceProfile.lastError = 'Transient network blip';

    const passphrase = 'correct-horse-battery-staple!';
    const exported = exportEncryptedProfilesBackup([sourceProfile], passphrase);
    expect(exported.count).toBe(1);

    // Ciphertext must not leak host paths, profile name, or secret references in plaintext
    expect(exported.payload).not.toContain('private-repo');
    expect(exported.payload).not.toContain('Backup-Primary');
    expect(exported.payload).not.toContain('sec_local_vault_token_999');

    const envelope = JSON.parse(exported.payload) as Record<string, unknown>;
    expect(envelope.format).toBe('claudedeck-backup');
    expect(envelope.version).toBe(3);
    expect(envelope.cipher).toBe('aes-256-gcm');
    expect(envelope.kdf).toBe('scrypt');
    expect(envelope.kdfParams).toEqual({ N: 131072, r: 8, p: 1 });
    expect(Buffer.from(String(envelope.iv), 'base64').length).toBe(12);

    const imported = importEncryptedProfilesBackup({
      payload: exported.payload,
      passphrase,
      existingProfiles: [],
    });

    expect(imported).toHaveLength(1);
    const restored = imported[0]!;
    expect(restored.name).toBe('Backup-Primary');
    expect(restored.id).toBe(sourceProfile.id);
    expect(restored.fingerprint.macAddress).toBe(sourceProfile.fingerprint.macAddress);
    expect(restored.authorizedMounts).toEqual([]);
    expect(restored.remoteVps).toBeNull();
    expect(restored.status).toBe('stopped');
    expect(restored.lastError).toBeNull();
    expect(restored.proxy.dedicatedMixedPort).toBe(24100);
    expect(restored.proxy.dedicatedDnsPort).toBe(34100);
    // Stale geo verification metadata must be cleared on import
    expect(restored.geo.resolvedExitIp).toBeNull();
    expect(restored.geo.resolvedCountryCode).toBeNull();
    expect(restored.geo.resolvedCity).toBeNull();
    expect(restored.geo.resolvedAsn).toBeNull();
    expect(restored.geo.resolvedTimezone).toBeNull();
    expect(restored.geo.lastVerifiedAt).toBeNull();
  });

  it('rejects wrong passphrase, oversized >16MiB payload, tampered ciphertext/auth tag/header AAD, and supports v1 legacy decrypt', () => {
    const p1 = makeProfile({ name: 'Tamper-Check' });
    const exported = exportEncryptedProfilesBackup([p1], 'strong-passphrase-123');

    // Oversized > 16 MiB payload guard directly in importEncryptedProfilesBackup
    const hugePayload = 'x'.repeat(16 * 1024 * 1024 + 1);
    expect(() =>
      importEncryptedProfilesBackup({
        payload: hugePayload,
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/maximum allowed size/i);

    // Wrong passphrase
    expect(() =>
      importEncryptedProfilesBackup({
        payload: exported.payload,
        passphrase: 'wrong-passphrase-999',
        existingProfiles: [],
      }),
    ).toThrow(/decrypt|passphrase|tampered/i);

    // Tampered ciphertext byte
    const tamperedCt = JSON.parse(exported.payload) as Record<string, unknown>;
    const ctBuf = Buffer.from(String(tamperedCt.ciphertext), 'base64');
    ctBuf[0] = ctBuf[0]! ^ 0xff;
    tamperedCt.ciphertext = ctBuf.toString('base64');
    expect(() =>
      importEncryptedProfilesBackup({
        payload: JSON.stringify(tamperedCt),
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/decrypt|passphrase|tampered/i);

    // Tampered auth tag
    const tamperedTag = JSON.parse(exported.payload) as Record<string, unknown>;
    const tagBuf = Buffer.from(String(tamperedTag.tag), 'base64');
    tagBuf[0] = tagBuf[0]! ^ 0x01;
    tamperedTag.tag = tagBuf.toString('base64');
    expect(() =>
      importEncryptedProfilesBackup({
        payload: JSON.stringify(tamperedTag),
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/decrypt|passphrase|tampered/i);

    // Downgrading v3 envelope version -> 2 or 1 fails KDF / GCM AAD verification
    const downgradedVersion2 = JSON.parse(exported.payload) as Record<string, unknown>;
    downgradedVersion2.version = 2;
    expect(() =>
      importEncryptedProfilesBackup({
        payload: JSON.stringify(downgradedVersion2),
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/KDF|decrypt|passphrase|tampered/i);

    const downgradedVersion1 = JSON.parse(exported.payload) as Record<string, unknown>;
    downgradedVersion1.version = 1;
    downgradedVersion1.kdfParams = { N: 16384, r: 8, p: 1 };
    expect(() =>
      importEncryptedProfilesBackup({
        payload: JSON.stringify(downgradedVersion1),
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/decrypt|passphrase|tampered/i);

    // Unsupported version (4)
    const wrongVersion = JSON.parse(exported.payload) as Record<string, unknown>;
    wrongVersion.version = 4;
    expect(() =>
      importEncryptedProfilesBackup({
        payload: JSON.stringify(wrongVersion),
        passphrase: 'strong-passphrase-123',
        existingProfiles: [],
      }),
    ).toThrow(/version/i);

    // Legacy v1 envelope backward-compatibility decrypt (with stale geo cleared on import)
    const legacySalt = crypto.randomBytes(32);
    const legacyIv = crypto.randomBytes(12);
    const legacyKey = crypto.scryptSync('legacy-passphrase-v1', legacySalt, 32, {
      N: 16384,
      r: 8,
      p: 1,
    });
    const legacyCipher = crypto.createCipheriv('aes-256-gcm', legacyKey, legacyIv);
    legacyCipher.setAAD(Buffer.from('claudedeck-backup-v1', 'utf8'));
    const legacyPlaintext = JSON.stringify({
      version: 1,
      exportedAt: new Date().toISOString(),
      profiles: [p1],
    });
    const legacyCt = Buffer.concat([legacyCipher.update(legacyPlaintext, 'utf8'), legacyCipher.final()]);
    const legacyTag = legacyCipher.getAuthTag();
    const legacyEnvelope = JSON.stringify({
      format: 'claudedeck-backup',
      version: 1,
      kdf: 'scrypt',
      kdfParams: { N: 16384, r: 8, p: 1 },
      cipher: 'aes-256-gcm',
      salt: legacySalt.toString('base64'),
      iv: legacyIv.toString('base64'),
      tag: legacyTag.toString('base64'),
      ciphertext: legacyCt.toString('base64'),
    });

    const restoredLegacy = importEncryptedProfilesBackup({
      payload: legacyEnvelope,
      passphrase: 'legacy-passphrase-v1',
      existingProfiles: [],
    });
    expect(restoredLegacy).toHaveLength(1);
    expect(restoredLegacy[0]!.name).toBe('Tamper-Check');
    expect(restoredLegacy[0]!.geo.resolvedExitIp).toBeNull();
    expect(restoredLegacy[0]!.geo.resolvedTimezone).toBeNull();
    expect(restoredLegacy[0]!.geo.lastVerifiedAt).toBeNull();

    // Legacy v2 envelope backward-compatibility decrypt (N=16384 with canonical v2 AAD)
    const legacyV2Salt = crypto.randomBytes(32);
    const legacyV2Iv = crypto.randomBytes(12);
    const legacyV2SaltB64 = legacyV2Salt.toString('base64');
    const legacyV2IvB64 = legacyV2Iv.toString('base64');
    const legacyV2Key = crypto.scryptSync('legacy-passphrase-v2', legacyV2Salt, 32, {
      N: 16384,
      r: 8,
      p: 1,
    });
    const legacyV2Aad = Buffer.from(
      JSON.stringify({
        format: 'claudedeck-backup',
        version: 2,
        kdf: 'scrypt',
        kdfParams: { N: 16384, r: 8, p: 1 },
        cipher: 'aes-256-gcm',
        salt: legacyV2SaltB64,
        iv: legacyV2IvB64,
      }),
      'utf8',
    );
    const legacyV2Cipher = crypto.createCipheriv('aes-256-gcm', legacyV2Key, legacyV2Iv);
    legacyV2Cipher.setAAD(legacyV2Aad);
    const legacyV2Plaintext = JSON.stringify({
      version: 2,
      exportedAt: new Date().toISOString(),
      profiles: [p1],
    });
    const legacyV2Ct = Buffer.concat([
      legacyV2Cipher.update(legacyV2Plaintext, 'utf8'),
      legacyV2Cipher.final(),
    ]);
    const legacyV2Tag = legacyV2Cipher.getAuthTag();
    const legacyV2Envelope = JSON.stringify({
      format: 'claudedeck-backup',
      version: 2,
      kdf: 'scrypt',
      kdfParams: { N: 16384, r: 8, p: 1 },
      cipher: 'aes-256-gcm',
      salt: legacyV2SaltB64,
      iv: legacyV2IvB64,
      tag: legacyV2Tag.toString('base64'),
      ciphertext: legacyV2Ct.toString('base64'),
    });

    const restoredLegacyV2 = importEncryptedProfilesBackup({
      payload: legacyV2Envelope,
      passphrase: 'legacy-passphrase-v2',
      existingProfiles: [],
    });
    expect(restoredLegacyV2).toHaveLength(1);
    expect(restoredLegacyV2[0]!.name).toBe('Tamper-Check');
    expect(restoredLegacyV2[0]!.geo.resolvedTimezone).toBeNull();
  });

  it('regenerates UUID, dedicated ports, and hardware fingerprint automatically on collision or when regenerateFingerprints is enabled', () => {
    const existing = makeProfile({ name: 'Existing-US', mixedPort: 24100, dnsPort: 34100 });
    const exported = exportEncryptedProfilesBackup([existing], 'vault-secret-passphrase');

    // Re-importing into a fleet that already contains `existing` must resolve all collisions
    const importedOnCollision = importEncryptedProfilesBackup({
      payload: exported.payload,
      passphrase: 'vault-secret-passphrase',
      existingProfiles: [existing],
    });

    expect(importedOnCollision).toHaveLength(1);
    const reimported = importedOnCollision[0]!;
    expect(reimported.id).not.toBe(existing.id);
    expect(reimported.proxy.dedicatedMixedPort).toBe(24101);
    expect(reimported.proxy.dedicatedDnsPort).toBe(34101);
    expect(reimported.fingerprint.hostname).not.toBe(existing.fingerprint.hostname);
    expect(reimported.fingerprint.macAddress).not.toBe(existing.fingerprint.macAddress);
    expect(reimported.fingerprint.machineId).not.toBe(existing.fingerprint.machineId);
    expect(reimported.fingerprint.hardwareUuid).not.toBe(existing.fingerprint.hardwareUuid);
    expect(reimported.geo.resolvedTimezone).toBeNull();
    expect(reimported.geo.resolvedExitIp).toBeNull();
    expect(reimported.geo.lastVerifiedAt).toBeNull();

    // Combined fleet must have ZERO fingerprint or network collision findings
    const audit = runFleetIsolationAudit([existing, reimported]);
    const collisionFindings = audit.findings.filter(
      (f) => f.category === 'fingerprint-collision' || f.category === 'network-collision',
    );
    expect(collisionFindings).toEqual([]);

    // Explicit regenerateFingerprints: true regenerates even on an empty fleet
    const regeneratedFresh = importEncryptedProfilesBackup({
      payload: exported.payload,
      passphrase: 'vault-secret-passphrase',
      existingProfiles: [],
      regenerateFingerprints: true,
    });
    expect(regeneratedFresh[0]!.fingerprint.hostname).not.toBe(existing.fingerprint.hostname);
    expect(regeneratedFresh[0]!.fingerprint.macAddress).not.toBe(existing.fingerprint.macAddress);
    expect(regeneratedFresh[0]!.fingerprint.machineId).not.toBe(existing.fingerprint.machineId);
  });
});
