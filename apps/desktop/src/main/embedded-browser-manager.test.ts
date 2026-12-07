import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  ProfileSchema,
  type EmbeddedBrowserBounds,
  type EmbeddedBrowserStateSnapshot,
  type Profile,
  type WorkbenchNavigationEvent,
} from '@claudedeck/shared';
import {
  EmbeddedBrowserManager,
  MAX_EMBEDDED_TABS_PER_PROFILE,
  parseLoopbackOAuthCallbackUrl,
  type EmbeddedWebContentsViewConstructorOptions,
  type EmbeddedWebContentsViewLike,
  type HostBaseWindowLike,
} from './embedded-browser-manager.js';
import {
  IsolatedWindowManager,
  type Bounds,
  type ElectronRuntimeLike,
  type IsolatedWindowSessionLike,
  type PassiveAccountTelemetrySignal,
} from './isolated-window-manager.js';

function makeProfile(
  overrides: {
    id?: string;
    name?: string;
    mixedPort?: number;
    dnsPort?: number;
    proxyTargetId?: string | null;
    expectedCountryCode?: string | null;
    resolvedCountryCode?: string | null;
    resolvedTimezone?: string | null;
    resolvedExitIp?: string | null;
    osPersona?: 'macos' | 'windows' | 'linux';
  } = {},
): Profile {
  const nowIso = new Date().toISOString();
  const fp = generateFingerprint({
    osPersona: overrides.osPersona ?? 'macos',
    webgl: 'native',
    canvas: 'native',
  });

  return ProfileSchema.parse({
    id: overrides.id ?? crypto.randomUUID(),
    name: overrides.name ?? 'Embedded-Profile-US',
    group: 'Default',
    tags: ['embedded-test'],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'local-container',
    fingerprint: fp,
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp:
        overrides.resolvedExitIp !== undefined ? overrides.resolvedExitIp : '73.162.10.22',
      resolvedCountryCode:
        overrides.resolvedCountryCode !== undefined ? overrides.resolvedCountryCode : 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS7922',
      resolvedTimezone:
        overrides.resolvedTimezone !== undefined
          ? overrides.resolvedTimezone
          : 'America/Los_Angeles',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en_US'.replace('_', '-'),
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: overrides.proxyTargetId !== undefined ? overrides.proxyTargetId : 'node-us-west-1',
      expectedCountryCode:
        overrides.expectedCountryCode !== undefined ? overrides.expectedCountryCode : 'US',
      dedicatedMixedPort: overrides.mixedPort ?? 24110,
      dedicatedDnsPort: overrides.dnsPort ?? 34110,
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
    status: 'running',
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

class MockEmbeddedWebContentsView implements EmbeddedWebContentsViewLike {
  public readonly options: EmbeddedWebContentsViewConstructorOptions;
  public bounds: EmbeddedBrowserBounds = { x: 0, y: 0, width: 0, height: 0 };
  public visible = true;
  public backgroundColor: string | null = null;
  public webrtcPolicy: string | null = null;
  public cdpAttachedVersion: string | null = null;
  public cdpAttached = false;
  public destroyed = false;
  public loading = false;
  public title = '';
  public loadedUrls: string[] = [];
  public historyEntries: string[] = [];
  public historyIndex = -1;
  public reloadCalls = 0;
  public stopCalls = 0;
  public closeCalls = 0;
  public focused = false;
  public editCalls: string[] = [];
  public cdpCommands: Array<{
    method: string;
    params?: Record<string, unknown>;
    sessionId?: string;
  }> = [];
  public windowOpenHandler:
    | ((details: { url: string; frame?: unknown }) => { action: 'allow' | 'deny' })
    | null = null;
  public readonly mainFrameToken = { frameId: crypto.randomUUID() };
  private readonly wcListeners = new Map<string, Array<(...args: unknown[]) => void>>();
  private readonly dbgListeners = new Map<string, Array<(...args: unknown[]) => void>>();

  public readonly webContents: EmbeddedWebContentsViewLike['webContents'];

  constructor(options: EmbeddedWebContentsViewConstructorOptions = {}) {
    this.options = options;

    const navigationHistory = {
      canGoBack: (): boolean => this.historyIndex > 0,
      canGoForward: (): boolean =>
        this.historyIndex >= 0 && this.historyIndex < this.historyEntries.length - 1,
      goBack: (): void => {
        if (this.historyIndex > 0) {
          this.historyIndex -= 1;
          const url = this.historyEntries[this.historyIndex]!;
          this.emitWebContents('did-navigate', {}, url);
        }
      },
      goForward: (): void => {
        if (this.historyIndex < this.historyEntries.length - 1) {
          this.historyIndex += 1;
          const url = this.historyEntries[this.historyIndex]!;
          this.emitWebContents('did-navigate', {}, url);
        }
      },
    };

    const debuggerMock = {
      isAttached: (): boolean => this.cdpAttached,
      attach: (protocolVersion?: string): void => {
        this.cdpAttached = true;
        this.cdpAttachedVersion = protocolVersion ?? '1.3';
      },
      detach: (): void => {
        if (!this.cdpAttached) {
          return;
        }
        this.cdpAttached = false;
        this.emitDebugger('detach', {}, 'target_closed');
      },
      sendCommand: async (
        method: string,
        commandParams?: Record<string, unknown>,
        sessionId?: string,
      ): Promise<unknown> => {
        this.cdpCommands.push({
          method,
          params: commandParams,
          ...(sessionId !== undefined ? { sessionId } : {}),
        });
        if (method === 'Target.getTargetInfo') {
          return {
            targetInfo: {
              targetId: `target-${this.mainFrameToken.frameId}`,
              type: 'page',
              browserContextId: 'ctx-isolated',
            },
          };
        }
        if (method === 'Network.getResponseBody') {
          return {
            body: JSON.stringify({
              account: { email_address: 'member@example.com' },
              rate_limit_tier: 'claude_max_20x',
              five_hour: { utilization: 0.42 },
              seven_day: { utilization: 0.18 },
            }),
            base64Encoded: false,
          };
        }
        return {};
      },
      on: (event: string, listener: (...args: unknown[]) => void): unknown => {
        const list = this.dbgListeners.get(event) ?? [];
        list.push(listener);
        this.dbgListeners.set(event, list);
        return debuggerMock;
      },
      removeListener: (event: string, listener: (...args: unknown[]) => void): unknown => {
        const list = this.dbgListeners.get(event) ?? [];
        this.dbgListeners.set(
          event,
          list.filter((fn) => fn !== listener),
        );
        return debuggerMock;
      },
    };

    const wcMock: EmbeddedWebContentsViewLike['webContents'] = {
      mainFrame: this.mainFrameToken,
      navigationHistory,
      debugger: debuggerMock,
      setWebRTCIPHandlingPolicy: (policy): void => {
        this.webrtcPolicy = policy;
      },
      setWindowOpenHandler: (handler): void => {
        this.windowOpenHandler = handler;
      },
      on: (event: string, listener: (...args: unknown[]) => void): unknown => {
        const list = this.wcListeners.get(event) ?? [];
        list.push(listener);
        this.wcListeners.set(event, list);
        return wcMock;
      },
      once: (event: string, listener: (...args: unknown[]) => void): unknown => {
        const wrapper = (...args: unknown[]): void => {
          wcMock.removeListener?.(event, wrapper);
          listener(...args);
        };
        return wcMock.on(event, wrapper);
      },
      removeListener: (event: string, listener: (...args: unknown[]) => void): unknown => {
        const list = this.wcListeners.get(event) ?? [];
        this.wcListeners.set(
          event,
          list.filter((fn) => fn !== listener),
        );
        return wcMock;
      },
      isDestroyed: (): boolean => this.destroyed,
      isFocused: (): boolean => this.focused,
      isLoading: (): boolean => this.loading,
      isLoadingMainFrame: (): boolean => this.loading,
      getURL: (): string => {
        if (this.historyIndex >= 0 && this.historyEntries[this.historyIndex]) {
          return this.historyEntries[this.historyIndex]!;
        }
        return this.loadedUrls.at(-1) ?? '';
      },
      getTitle: (): string => this.title,
      loadURL: async (url: string): Promise<void> => {
        this.loadedUrls.push(url);
        if (url !== 'about:blank') {
          this.historyEntries = this.historyEntries.slice(0, this.historyIndex + 1);
          this.historyEntries.push(url);
          this.historyIndex = this.historyEntries.length - 1;
          this.emitWebContents('did-navigate', {}, url);
        }
      },
      reload: (): void => {
        this.reloadCalls += 1;
      },
      stop: (): void => {
        this.stopCalls += 1;
        this.loading = false;
      },
      undo: (): void => {
        this.editCalls.push('undo');
      },
      redo: (): void => {
        this.editCalls.push('redo');
      },
      cut: (): void => {
        this.editCalls.push('cut');
      },
      copy: (): void => {
        this.editCalls.push('copy');
      },
      paste: (): void => {
        this.editCalls.push('paste');
      },
      selectAll: (): void => {
        this.editCalls.push('selectAll');
      },
      close: (): void => {
        this.closeCalls += 1;
        this.destroyed = true;
        this.emitWebContents('destroyed');
      },
      destroy: (): void => {
        this.destroyed = true;
        this.emitWebContents('destroyed');
      },
    };

    this.webContents = wcMock;
  }

  public setBounds(bounds: EmbeddedBrowserBounds): void {
    this.bounds = { ...bounds };
  }

  public getBounds(): EmbeddedBrowserBounds {
    return { ...this.bounds };
  }

  public setVisible(visible: boolean): void {
    this.visible = visible;
  }

  public getVisible(): boolean {
    return this.visible;
  }

  public setBackgroundColor(color: string): void {
    this.backgroundColor = color;
  }

  public emitWebContents(event: string, ...args: unknown[]): void {
    for (const listener of [...(this.wcListeners.get(event) ?? [])]) {
      listener(...args);
    }
  }

  public emitDebugger(event: string, ...args: unknown[]): void {
    for (const listener of [...(this.dbgListeners.get(event) ?? [])]) {
      listener(...args);
    }
  }
}

interface RecordedSessionRecord {
  partition: string;
  proxyConfig: unknown;
  permissionHandler:
    | ((wc: unknown, perm: string, cb: (granted: boolean) => void) => void)
    | null;
  permissionCheckHandler: (() => boolean) | null;
  userAgentCalls: Array<{ userAgent: string; acceptLanguages?: string }>;
  beforeRequestListener:
    | ((
        details: { url: string; resourceType?: string },
        callback: (response: { cancel?: boolean }) => void,
      ) => void)
    | null;
  clearStorageDataCalls: number;
}

function createTestHarness() {
  const sessionsByPartition = new Map<string, RecordedSessionRecord>();
  const sessionInstances = new Map<string, IsolatedWindowSessionLike>();
  const createdViews: MockEmbeddedWebContentsView[] = [];
  const childViews: unknown[] = [];
  const addChildCalls: unknown[] = [];
  const removeChildCalls: unknown[] = [];
  let hostDestroyed = false;

  const hostWindow: HostBaseWindowLike = {
    isDestroyed: () => hostDestroyed,
    contentView: {
      get children() {
        return childViews;
      },
      addChildView(view: unknown) {
        addChildCalls.push(view);
        const existingIdx = childViews.indexOf(view);
        if (existingIdx >= 0) {
          childViews.splice(existingIdx, 1);
        }
        childViews.push(view);
      },
      removeChildView(view: unknown) {
        removeChildCalls.push(view);
        const idx = childViews.indexOf(view);
        if (idx >= 0) {
          childViews.splice(idx, 1);
        }
      },
    },
  };

  const electronRuntime: ElectronRuntimeLike = {
    app: {
      isPackaged: false,
      getName: () => 'Claude-VM',
    },
    BrowserWindow: class {
      public readonly id = 1;
      public readonly webContents = new MockEmbeddedWebContentsView().webContents;
      isDestroyed(): boolean {
        return false;
      }
      async loadURL(_url: string): Promise<void> {}
      setBounds(_b: Bounds): void {}
      show(): void {}
      close(): void {}
      destroy(): void {}
      on(): unknown {
        return this;
      }
    } as unknown as ElectronRuntimeLike['BrowserWindow'],
    session: {
      fromPartition(partition: string): IsolatedWindowSessionLike {
        const existing = sessionInstances.get(partition);
        if (existing) {
          return existing;
        }
        const rec: RecordedSessionRecord = {
          partition,
          proxyConfig: null,
          permissionHandler: null,
          permissionCheckHandler: null,
          userAgentCalls: [],
          beforeRequestListener: null,
          clearStorageDataCalls: 0,
        };
        sessionsByPartition.set(partition, rec);

        const ses: IsolatedWindowSessionLike = {
          async setProxy(cfg) {
            rec.proxyConfig = cfg;
          },
          setPermissionRequestHandler(handler) {
            rec.permissionHandler = handler;
          },
          setPermissionCheckHandler(handler) {
            rec.permissionCheckHandler = handler;
          },
          getUserAgent() {
            return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude-VM/0.2.0 Chrome/134.0.6998.44 Electron/45.6.1 Safari/537.36';
          },
          setUserAgent(userAgent: string, acceptLanguages?: string) {
            rec.userAgentCalls.push({ userAgent, acceptLanguages });
          },
          webRequest: {
            onBeforeRequest(listener) {
              rec.beforeRequestListener = listener;
            },
          },
          async clearStorageData() {
            rec.clearStorageDataCalls += 1;
          },
          async clearCache() {},
          async clearAuthCache() {},
          async clearHostResolverCache() {},
          async closeAllConnections() {},
          async clearCodeCaches() {},
        };
        sessionInstances.set(partition, ses);
        return ses;
      },
    },
    screen: {
      getPrimaryDisplay: () => ({ workArea: { x: 0, y: 0, width: 1920, height: 1080 } }),
    },
  };

  const telemetrySignals: PassiveAccountTelemetrySignal[] = [];
  const isolatedWindowManager = new IsolatedWindowManager({
    preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
    electronModule: electronRuntime,
    onAccountTelemetrySignal: (sig) => telemetrySignals.push(sig),
  });

  const stateSnapshots: EmbeddedBrowserStateSnapshot[] = [];
  const workbenchEvents: WorkbenchNavigationEvent[] = [];
  const loopbackCalls: Array<{ profileId: string; url: string; source: string }> = [];
  const claudeProtocolCalls: Array<{ profileId: string; claudeUrl: string; source: string }> = [];

  let loopbackResponse: {
    ok: boolean;
    statusCode: number | null;
    bodyPreview?: string;
    deliveredClaudeProtocol?: boolean;
    error?: string | null;
  } = {
    ok: true,
    statusCode: 200,
    bodyPreview: 'Authentication successful',
  };

  let claudeProtocolResponse: { ok: boolean; detail: string } = {
    ok: true,
    detail: 'Delivered claude:// callback to isolated Guest Claude Desktop',
  };

  const manager = new EmbeddedBrowserManager({
    isolatedWindowManager,
    hostWindowResolver: () => hostWindow,
    preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
    webContentsViewFactory: (opts) => {
      const view = new MockEmbeddedWebContentsView(opts);
      createdViews.push(view);
      return view;
    },
    onStateChanged: (snap) => stateSnapshots.push(snap),
    onWorkbenchNavigate: (ev) => workbenchEvents.push(ev),
    onLoopbackOAuthCallback: async (params) => {
      loopbackCalls.push(params);
      return loopbackResponse;
    },
    onClaudeProtocolCallback: async (params) => {
      claudeProtocolCalls.push(params);
      return claudeProtocolResponse;
    },
  });

  return {
    manager,
    isolatedWindowManager,
    hostWindow,
    childViews,
    addChildCalls,
    removeChildCalls,
    createdViews,
    sessionsByPartition,
    telemetrySignals,
    stateSnapshots,
    workbenchEvents,
    loopbackCalls,
    claudeProtocolCalls,
    setHostDestroyed(val: boolean) {
      hostDestroyed = val;
    },
    setLoopbackResponse(next: typeof loopbackResponse) {
      loopbackResponse = next;
    },
    setClaudeProtocolResponse(next: typeof claudeProtocolResponse) {
      claudeProtocolResponse = next;
    },
  };
}

describe('EmbeddedBrowserManager', () => {
  it('enforces fail-closed preconditions when profile proxy, egress IP, timezone, or country lock is unverified', async () => {
    const harness = createTestHarness();

    const noProxyProfile = makeProfile({ proxyTargetId: null });
    await expect(
      harness.manager.handleManage(noProxyProfile, {
        action: 'open-tab',
        profileId: noProxyProfile.id,
      }),
    ).rejects.toThrow(/no proxy/i);

    const unverifiedIpProfile = makeProfile({ resolvedExitIp: null });
    await expect(
      harness.manager.handleManage(unverifiedIpProfile, {
        action: 'open-tab',
        profileId: unverifiedIpProfile.id,
      }),
    ).rejects.toThrow(/unverified/i);

    const missingTzProfile = makeProfile({ resolvedTimezone: null });
    await expect(
      harness.manager.handleManage(missingTzProfile, {
        action: 'open-tab',
        profileId: missingTzProfile.id,
      }),
    ).rejects.toThrow(/timezone/i);

    const countryMismatchProfile = makeProfile({
      expectedCountryCode: 'US',
      resolvedCountryCode: 'DE',
    });
    await expect(
      harness.manager.handleManage(countryMismatchProfile, {
        action: 'open-tab',
        profileId: countryMismatchProfile.id,
      }),
    ).rejects.toThrow(/does not match expected country/i);

    // Zero native views or sessions spawned when fail-closed checks reject
    expect(harness.createdViews).toHaveLength(0);
    expect(harness.sessionsByPartition.size).toBe(0);

    // get-state does NOT eagerly spawn a view when 0 tabs exist
    const validProfile = makeProfile();
    const initialState = await harness.manager.handleManage(validProfile, {
      action: 'get-state',
      profileId: validProfile.id,
    });
    expect(initialState.tabs).toEqual([]);
    expect(initialState.activeTabId).toBeNull();
    expect(initialState.cdpOverridesApplied).toBe(false);
    expect(harness.createdViews).toHaveLength(0);
  });

  it('applies full anti-detect session & CDP pipeline, senderFrame resolution, passive telemetry, and target presets', async () => {
    const harness = createTestHarness();
    const profile = makeProfile({
      name: 'AntiDetect-WinPersona',
      mixedPort: 24250,
      dnsPort: 34250,
      osPersona: 'windows',
      resolvedTimezone: 'America/New_York',
    });

    const state1 = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      target: 'self-test',
    });

    expect(state1.tabs).toHaveLength(1);
    expect(state1.tabs[0]!.url).toBe('self-test');
    expect(state1.appliedTz).toBe('America/New_York');
    expect(state1.appliedLocale).toBe('en-US');
    expect(state1.proxyPort).toBe(24250);
    expect(state1.cdpOverridesApplied).toBe(true);

    const partition = `persist:claudedeck-p-${profile.id}`;
    const sesRec = harness.sessionsByPartition.get(partition)!;
    expect(sesRec).toBeDefined();
    expect(sesRec.proxyConfig).toEqual({
      mode: 'fixed_servers',
      proxyRules:
        'http=http://127.0.0.1:24250;https=http://127.0.0.1:24250;socks=socks5://127.0.0.1:24250',
      proxyBypassRules: '<-loopback>',
    });

    // Permission checks are strictly denied
    const permCb = vi.fn();
    sesRec.permissionHandler?.({}, 'geolocation', permCb);
    expect(permCb).toHaveBeenCalledWith(false);
    expect(sesRec.permissionCheckHandler?.()).toBe(false);

    // Clean Chrome UA aligned to Windows persona without Electron or Claude-VM tokens
    expect(sesRec.userAgentCalls[0]!.userAgent).toContain('Windows NT 10.0; Win64; x64');
    expect(sesRec.userAgentCalls[0]!.userAgent).not.toContain('Electron/');
    expect(sesRec.userAgentCalls[0]!.userAgent).not.toContain('Claude-VM/');

    // Verify WebContentsView hardening & CDP 1.3 override sequence
    const view1 = harness.createdViews[0]!;
    const prefs = view1.options.webPreferences!;
    expect(prefs.partition).toBe(partition);
    expect(prefs.preload).toBe('/app/dist-electron/preload/isolated-window.cjs');
    expect(prefs.contextIsolation).toBe(true);
    expect(prefs.nodeIntegration).toBe(false);
    expect(prefs.sandbox).toBe(true);
    expect(prefs.webSecurity).toBe(true);
    expect(prefs.spellcheck).toBe(false);
    expect(prefs.navigateOnDragDrop).toBe(false);
    expect(prefs.navigateOnDrop).toBe(false);
    expect(prefs.disableDialogs).toBe(false);
    expect(prefs.additionalArguments?.some((a) => a.startsWith('--claudedeck-fp-b64='))).toBe(true);

    expect(view1.webrtcPolicy).toBe('disable_non_proxied_udp');
    expect(view1.cdpAttachedVersion).toBe('1.3');
    expect(view1.cdpCommands.map((c) => c.method)).toEqual([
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

    // Session webRequest allows generated self-test data URL + public https, blocks private/http SSRF
    const selfTestDataUrl = view1.loadedUrls.at(-1)!;
    expect(selfTestDataUrl.startsWith('data:text/html;charset=utf-8,')).toBe(true);
    const checkReq = (url: string): boolean => {
      let cancelled = false;
      sesRec.beforeRequestListener?.({ url }, (resp) => {
        cancelled = Boolean(resp.cancel);
      });
      return !cancelled;
    };
    expect(checkReq(selfTestDataUrl)).toBe(true);
    expect(checkReq('https://claude.ai/api/organizations')).toBe(true);
    expect(checkReq('data:text/html,<h1>untrusted</h1>')).toBe(false);
    expect(checkReq('http://127.0.0.1:54321/callback?code=leak')).toBe(false);
    expect(checkReq('https://169.254.169.254/latest/meta-data/')).toBe(false);

    // Open ip-check tab, default Google Search new tab, and explicit claude-web tab
    const state2 = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      target: 'ip-check',
    });
    expect(state2.tabs[1]!.url).toBe('https://ipwho.is/');

    const stateGoogle = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
    });
    expect(stateGoogle.tabs[2]!.url).toBe('https://www.google.com/');

    const state3 = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      target: 'claude-web',
    });
    expect(state3.tabs[3]!.url).toBe('https://claude.ai/');

    // Embedded claude.ai tab mainFrame resolves via IsolatedWindowManager for bilingual translator IPC
    const claudeView = harness.createdViews[3]!;
    expect(
      harness.isolatedWindowManager.resolveIsolatedSenderFrame(claudeView.mainFrameToken),
    ).toEqual({
      profileId: profile.id,
      currentUrl: 'https://claude.ai/',
    });

    // Passive claude.ai/api/* telemetry sniffer forwards signals through IsolatedWindowManager
    claudeView.emitDebugger('message', {}, 'Network.responseReceived', {
      requestId: 'req-usage-1',
      response: {
        url: 'https://claude.ai/api/account',
        status: 200,
        mimeType: 'application/json',
        headers: {
          'anthropic-ratelimit-unified-5h-utilization': '0.42',
          'content-length': '120',
        },
      },
    });
    claudeView.emitDebugger('message', {}, 'Network.loadingFinished', {
      requestId: 'req-usage-1',
      encodedDataLength: 120,
    });
    await vi.waitFor(() => {
      expect(harness.telemetrySignals.some((s) => s.source === 'web-usage-api')).toBe(true);
    });
    expect(harness.telemetrySignals).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          profileId: profile.id,
          fiveHourUsagePercent: 42,
          source: 'cdp-headers',
        }),
        expect.objectContaining({
          profileId: profile.id,
          email: 'member@example.com',
          plan: 'Max 20x',
          source: 'web-usage-api',
        }),
      ]),
    );
  });

  it('manages multi-tab lifecycle, bare domain normalization, history navigation, 16-tab cap, and SSRF URL blocking', async () => {
    const harness = createTestHarness();
    const profile = makeProfile({ name: 'MultiTab-Profile' });

    // Bare domain normalization on open-tab
    const s1 = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      url: 'claude.ai',
    });
    expect(s1.tabs).toHaveLength(1);
    expect(s1.tabs[0]!.url).toBe('https://claude.ai/');
    const tab1Id = s1.tabs[0]!.tabId;

    // Background tab (activate: false) keeps tab1 active
    const s2 = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      url: 'console.anthropic.com/settings/keys',
      activate: false,
    });
    expect(s2.tabs).toHaveLength(2);
    expect(s2.tabs[1]!.url).toBe('https://console.anthropic.com/settings/keys');
    expect(s2.activeTabId).toBe(tab1Id);
    const tab2Id = s2.tabs[1]!.tabId;

    // Navigate tab1 via goto, back, forward, reload, stop
    const afterGoto = await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: tab1Id,
      navAction: 'goto',
      url: 'docs.anthropic.com/en/home',
    });
    expect(afterGoto.tabs[0]!.url).toBe('https://docs.anthropic.com/en/home');
    expect(afterGoto.tabs[0]!.canGoBack).toBe(true);
    expect(afterGoto.tabs[0]!.canGoForward).toBe(false);

    const afterBack = await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: tab1Id,
      navAction: 'back',
    });
    expect(afterBack.tabs[0]!.url).toBe('https://claude.ai/');
    expect(afterBack.tabs[0]!.canGoBack).toBe(false);
    expect(afterBack.tabs[0]!.canGoForward).toBe(true);

    const afterForward = await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: tab1Id,
      navAction: 'forward',
    });
    expect(afterForward.tabs[0]!.url).toBe('https://docs.anthropic.com/en/home');

    await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: tab1Id,
      navAction: 'reload',
    });
    await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: tab1Id,
      navAction: 'stop',
    });
    expect(harness.createdViews[0]!.reloadCalls).toBe(1);
    expect(harness.createdViews[0]!.stopCalls).toBe(1);

    // Block dangerous schemes, credentials, and private/RFC1918/metadata SSRF hosts
    const forbiddenUrls = [
      'file:///etc/passwd',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'http://claude.ai/login',
      'https://admin:secret@claude.ai/',
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.1/admin',
      'https://192.168.1.1/',
      'https://172.16.0.1/',
      'https://localhost:8443/internal',
      'http://localhost/no-explicit-port',
    ];
    for (const badUrl of forbiddenUrls) {
      await expect(
        harness.manager.handleManage(profile, {
          action: 'open-tab',
          profileId: profile.id,
          url: badUrl,
        }),
      ).rejects.toThrow();
      await expect(
        harness.manager.handleManage(profile, {
          action: 'navigate',
          profileId: profile.id,
          tabId: tab1Id,
          navAction: 'goto',
          url: badUrl,
        }),
      ).rejects.toThrow();
    }

    // Runtime webContents will-navigate to RFC1918 or file:// is also blocked via preventDefault
    const preventFile = vi.fn();
    harness.createdViews[0]!.emitWebContents(
      'will-navigate',
      { preventDefault: preventFile },
      'file:///etc/hosts',
    );
    expect(preventFile).toHaveBeenCalledTimes(1);

    const preventMetadata = vi.fn();
    harness.createdViews[0]!.emitWebContents(
      'will-redirect',
      { preventDefault: preventMetadata },
      'https://169.254.169.254/latest/meta-data/',
    );
    expect(preventMetadata).toHaveBeenCalledTimes(1);

    // Enforce 16-tab cap per profile
    for (let i = 2; i < MAX_EMBEDDED_TABS_PER_PROFILE; i += 1) {
      await harness.manager.handleManage(profile, {
        action: 'open-tab',
        profileId: profile.id,
        url: `https://claude.ai/chat/${i}`,
      });
    }
    await expect(
      harness.manager.handleManage(profile, {
        action: 'open-tab',
        profileId: profile.id,
        url: 'https://claude.ai/overflow',
      }),
    ).rejects.toThrow(/Maximum of 16/i);

    // Close active tab selects neighbor & cleanly detaches CDP + destroys webContents
    const view1 = harness.createdViews[0]!;
    const afterCloseTab1 = await harness.manager.handleManage(profile, {
      action: 'close-tab',
      profileId: profile.id,
      tabId: tab1Id,
    });
    expect(afterCloseTab1.tabs).toHaveLength(MAX_EMBEDDED_TABS_PER_PROFILE - 1);
    expect(view1.cdpAttached).toBe(false);
    expect(view1.destroyed).toBe(true);
    expect(afterCloseTab1.tabs.some((t) => t.tabId === tab1Id)).toBe(false);
    expect(afterCloseTab1.tabs.some((t) => t.tabId === tab2Id)).toBe(true);
  });

  it('maintains keep-alive WebContentsViews across set-viewport visibility toggles and multi-profile switches', async () => {
    const harness = createTestHarness();
    const profileA = makeProfile({ name: 'KeepAlive-A', mixedPort: 24301, dnsPort: 34301 });
    const profileB = makeProfile({ name: 'KeepAlive-B', mixedPort: 24302, dnsPort: 34302 });

    const snapA1 = await harness.manager.handleManage(profileA, {
      action: 'open-tab',
      profileId: profileA.id,
      url: 'https://claude.ai/chat/alpha-1',
    });
    const snapA2 = await harness.manager.handleManage(profileA, {
      action: 'open-tab',
      profileId: profileA.id,
      url: 'https://claude.ai/chat/alpha-2',
    });
    const tabA1 = snapA1.tabs[0]!.tabId;
    const tabA2 = snapA2.tabs[1]!.tabId;
    const viewA1 = harness.createdViews[0]!;
    const viewA2 = harness.createdViews[1]!;

    // Before set-viewport visible:true, nothing is mounted in hostWindow.contentView
    expect(harness.childViews).toHaveLength(0);

    // Mount Profile A viewport at exact bounds -> active viewA2 is attached
    const bounds1: EmbeddedBrowserBounds = { x: 280, y: 96, width: 1120, height: 760 };
    const visSnap = await harness.manager.handleManage(profileA, {
      action: 'set-viewport',
      profileId: profileA.id,
      visible: true,
      bounds: bounds1,
    });
    expect(visSnap.viewportVisible).toBe(true);
    expect(visSnap.activeTabId).toBe(tabA2);
    expect(harness.childViews).toEqual([viewA2]);
    expect(viewA2.bounds).toEqual(bounds1);
    expect(viewA2.visible).toBe(true);

    // Activate tabA1 while visible -> swaps viewA2 out and mounts viewA1 at exact bounds
    await harness.manager.handleManage(profileA, {
      action: 'activate-tab',
      profileId: profileA.id,
      tabId: tabA1,
    });
    expect(harness.childViews).toEqual([viewA1]);
    expect(viewA1.bounds).toEqual(bounds1);
    expect(viewA2.destroyed).toBe(false);

    // Hide viewport (e.g., user opens modal or switches sidebar to Claude Desktop) -> unmounts native view WITHOUT destroying tabs
    const hiddenSnap = await harness.manager.handleManage(profileA, {
      action: 'set-viewport',
      profileId: profileA.id,
      visible: false,
      bounds: bounds1,
    });
    expect(hiddenSnap.viewportVisible).toBe(false);
    expect(harness.childViews).toEqual([]);
    expect(viewA1.visible).toBe(false);
    expect(viewA1.destroyed).toBe(false);
    expect(viewA2.destroyed).toBe(false);
    expect(hiddenSnap.tabs).toHaveLength(2);

    // Switch to Profile B and open a tab + mount viewport -> Profile B's view mounts, Profile A stays alive in memory
    await harness.manager.handleManage(profileB, {
      action: 'open-tab',
      profileId: profileB.id,
      url: 'https://claude.ai/chat/beta-1',
    });
    const viewB1 = harness.createdViews[2]!;
    const bounds2: EmbeddedBrowserBounds = { x: 300, y: 100, width: 1080, height: 720 };
    await harness.manager.handleManage(profileB, {
      action: 'set-viewport',
      profileId: profileB.id,
      visible: true,
      bounds: bounds2,
    });
    expect(harness.childViews).toEqual([viewB1]);
    expect(viewB1.bounds).toEqual(bounds2);

    // Switch back to Profile A -> swaps out viewB1 (keeping B alive) and re-mounts viewA1
    await harness.manager.handleManage(profileA, {
      action: 'set-viewport',
      profileId: profileA.id,
      visible: true,
      bounds: bounds1,
    });
    expect(harness.childViews).toEqual([viewA1]);
    expect(viewB1.destroyed).toBe(false);
    expect(
      (
        await harness.manager.handleManage(profileB, {
          action: 'get-state',
          profileId: profileB.id,
        })
      ).viewportVisible,
    ).toBe(false);

    // Cleanup via closeAll unmounts and destroys all tabs across all profiles
    await harness.manager.closeAll();
    expect(harness.childViews).toEqual([]);
    expect(viewA1.destroyed).toBe(true);
    expect(viewA2.destroyed).toBe(true);
    expect(viewB1.destroyed).toBe(true);
  });

  it('handles Guest xdg-open redirects, unreadRedirectCount badge tracking,Workbench navigation, and mark-read clearing', async () => {
    const harness = createTestHarness();
    const profile = makeProfile({ name: 'GuestRedirect-Profile' });

    const snap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/oauth/authorize?client_id=claude-code&state=s1',
      source: 'claude-code',
    });

    expect(snap.tabs).toHaveLength(1);
    expect(snap.tabs[0]!.redirectSource).toBe('claude-code');
    expect(snap.tabs[0]!.unreadRedirect).toBe(true);
    expect(snap.unreadRedirectCount).toBe(1);

    expect(harness.workbenchEvents).toHaveLength(1);
    expect(harness.workbenchEvents[0]).toEqual(
      expect.objectContaining({
        profileId: profile.id,
        targetView: 'browser',
        reason: 'guest-open-url',
        url: 'https://claude.ai/oauth/authorize',
        tabId: snap.tabs[0]!.tabId,
        source: 'claude-code',
        message: null,
      }),
    );
    expect(JSON.stringify(harness.workbenchEvents)).not.toContain('state=s1');

    // Second redirect from claude-desktop increments unreadRedirectCount to 2
    const snap2 = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/login?returnTo=desktop',
      source: 'claude-desktop',
    });
    expect(snap2.unreadRedirectCount).toBe(2);

    // mark-read on single tab decrements unreadRedirectCount to 1
    const afterSingleMarkRead = await harness.manager.handleManage(profile, {
      action: 'mark-read',
      profileId: profile.id,
      tabId: snap.tabs[0]!.tabId,
    });
    expect(afterSingleMarkRead.unreadRedirectCount).toBe(1);

    // Activating viewport clears active tab's unreadRedirect badge automatically
    const afterViewportVisible = await harness.manager.handleManage(profile, {
      action: 'set-viewport',
      profileId: profile.id,
      visible: true,
      bounds: { x: 260, y: 80, width: 1000, height: 700 },
    });
    expect(afterViewportVisible.unreadRedirectCount).toBe(0);
    expect(afterViewportVisible.tabs.every((t) => t.unreadRedirect === false)).toBe(true);
  });

  it('intercepts loopback HTTP OAuth callbacks, prevents host loopback access, strips secret query params, and routes back to claude-code or claude-desktop', async () => {
    expect(
      parseLoopbackOAuthCallbackUrl('http://localhost:54321/callback?code=secret123&state=abc'),
    ).toEqual({
      url: 'http://localhost:54321/callback?code=secret123&state=abc',
      callbackOrigin: 'http://localhost:54321',
      port: 54321,
    });
    expect(parseLoopbackOAuthCallbackUrl('http://[::1]:45123/oauth?code=tok')).toEqual({
      url: 'http://[::1]:45123/oauth?code=tok',
      callbackOrigin: 'http://[::1]:45123',
      port: 45123,
    });
    expect(parseLoopbackOAuthCallbackUrl('http://localhost/no-port')).toBeNull();

    const harness = createTestHarness();
    const profile = makeProfile({ name: 'OAuth-Loopback-Profile' });

    // 1. Flow originating from Claude Code -> returns to 'claude-code'
    const codeRedirectSnap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/oauth/authorize?client=code',
      source: 'claude-code',
    });
    const codeTabId = codeRedirectSnap.tabs[0]!.tabId;
    const codeView = harness.createdViews[0]!;
    harness.workbenchEvents.length = 0;

    // Subframe (isMainFrame: false) attempting to navigate to localhost OAuth MUST be blocked and NEVER relayed
    const preventSubframe = vi.fn();
    codeView.emitWebContents('will-frame-navigate', {
      url: 'http://localhost:54321/callback?code=subframe_attack',
      isMainFrame: false,
      preventDefault: preventSubframe,
    });
    await harness.manager.flushPendingOperations();
    expect(preventSubframe).toHaveBeenCalledTimes(1);
    expect(harness.loopbackCalls).toHaveLength(0);

    // Main-frame HTTP 302 redirect (plus duplicate will-navigate) to http://localhost:54321/callback?code=secret123
    const preventRedirect = vi.fn();
    const preventDupNavigate = vi.fn();
    const secretCallbackUrl = 'http://localhost:54321/callback?code=secret123&state=pkce_999';
    codeView.emitWebContents(
      'will-redirect',
      { url: secretCallbackUrl, isMainFrame: true, preventDefault: preventRedirect },
      secretCallbackUrl,
    );
    codeView.emitWebContents(
      'will-navigate',
      { url: secretCallbackUrl, isMainFrame: true, preventDefault: preventDupNavigate },
      secretCallbackUrl,
    );

    // Synchronous preventDefault() guarantees Electron NEVER touches host OS loopback
    expect(preventRedirect).toHaveBeenCalledTimes(1);
    expect(preventDupNavigate).toHaveBeenCalledTimes(1);
    expect(codeView.loadedUrls).not.toContain(secretCallbackUrl);

    await harness.manager.flushPendingOperations();

    // Deduplicated to a single relay call
    expect(harness.loopbackCalls).toEqual([
      {
        profileId: profile.id,
        url: secretCallbackUrl,
        source: 'claude-code',
      },
    ]);

    const afterCodeOAuth = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(afterCodeOAuth.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'loopback-http',
        callbackOrigin: 'http://localhost:54321',
        ok: true,
        statusCode: 200,
        targetView: 'claude-code',
      }),
    );
    // Secret query tokens MUST NEVER leak into callbackOrigin, tab snapshot URL, or confirmation HTML
    expect(JSON.stringify(afterCodeOAuth)).not.toContain('secret123');
    expect(JSON.stringify(afterCodeOAuth)).not.toContain('pkce_999');
    const confirmationDataUrl = codeView.loadedUrls.at(-1)!;
    expect(confirmationDataUrl.startsWith('data:text/html;charset=utf-8,')).toBe(true);
    expect(decodeURIComponent(confirmationDataUrl)).not.toContain('secret123');

    expect(harness.workbenchEvents).toEqual([
      expect.objectContaining({
        profileId: profile.id,
        targetView: 'claude-code',
        reason: 'oauth-callback-complete',
        url: null,
        tabId: codeTabId,
        source: 'claude-code',
        message: 'OAuth callback relayed to isolated Guest VM',
      }),
    ]);

    // 2. Flow originating from Claude Desktop -> returns to 'claude-desktop'
    const desktopSnap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/oauth/authorize?client=desktop',
      source: 'claude-desktop',
    });
    const desktopTabId = desktopSnap.tabs[1]!.tabId;
    const desktopView = harness.createdViews[1]!;
    harness.workbenchEvents.length = 0;

    const preventDesktopNav = vi.fn();
    desktopView.emitWebContents(
      'will-navigate',
      { preventDefault: preventDesktopNav },
      'http://127.0.0.1:43999/auth/callback?code=desktop_secret_456',
    );
    expect(preventDesktopNav).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();

    const afterDesktopOAuth = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(afterDesktopOAuth.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'loopback-http',
        callbackOrigin: 'http://127.0.0.1:43999',
        ok: true,
        targetView: 'claude-desktop',
      }),
    );
    expect(JSON.stringify(afterDesktopOAuth)).not.toContain('desktop_secret_456');
    expect(harness.workbenchEvents).toEqual([
      expect.objectContaining({
        profileId: profile.id,
        targetView: 'claude-desktop',
        reason: 'oauth-callback-complete',
        tabId: desktopTabId,
        source: 'claude-desktop',
      }),
    ]);
  });

  it('intercepts claude:// deep-link callbacks without launching host Claude.app and routes popups via setWindowOpenHandler as internal anti-detect tabs', async () => {
    const harness = createTestHarness();
    const profile = makeProfile({ name: 'ClaudeProtocol-And-Popup-Profile' });

    const initialSnap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/login',
      source: 'claude-code',
    });
    const loginView = harness.createdViews[0]!;
    expect(initialSnap.tabs).toHaveLength(1);
    harness.workbenchEvents.length = 0;

    // 1. Google SSO popup in setWindowOpenHandler is denied as external window and opened as internal tab inheriting redirectSource ('claude-code')
    const popupDecision = loginView.windowOpenHandler!({
      url: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=anthropic',
    });
    expect(popupDecision).toEqual({ action: 'deny' });
    await harness.manager.flushPendingOperations();

    const afterPopupSnap = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(afterPopupSnap.tabs).toHaveLength(2);
    const googlePopupTab = afterPopupSnap.tabs[1]!;
    expect(googlePopupTab.url).toBe(
      'https://accounts.google.com/o/oauth2/v2/auth?client_id=anthropic',
    );
    expect(googlePopupTab.redirectSource).toBe('claude-code');
    expect(afterPopupSnap.activeTabId).toBe(googlePopupTab.tabId);
    const googleView = harness.createdViews[1]!;
    expect(googleView.cdpAttached).toBe(true);
    expect(googleView.webrtcPolicy).toBe('disable_non_proxied_udp');

    // When that SSO popup tab redirects to localhost OAuth callback, inherited 'claude-code' source routes back to 'claude-code'
    const preventGoogleCallback = vi.fn();
    googleView.emitWebContents(
      'will-redirect',
      { preventDefault: preventGoogleCallback },
      'http://localhost:51234/callback?code=google_sso_code',
    );
    expect(preventGoogleCallback).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();
    expect(harness.workbenchEvents.at(-1)).toEqual(
      expect.objectContaining({
        targetView: 'claude-code',
        reason: 'oauth-callback-complete',
        tabId: googlePopupTab.tabId,
        source: 'claude-code',
      }),
    );

    // 2. Malformed claude:// URL is still prevented from hitting host OS and rejected cleanly without invoking relay callback
    const preventMalformedClaude = vi.fn();
    loginView.emitWebContents(
      'will-navigate',
      { preventDefault: preventMalformedClaude },
      'claude://oauth/callback?bad=<script>',
    );
    expect(preventMalformedClaude).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();
    expect(harness.claudeProtocolCalls).toHaveLength(0);

    // 3. Valid claude://oauth/callback?code=abc calls preventDefault(), relays to onClaudeProtocolCallback, and navigates workbench to 'claude-desktop'
    harness.workbenchEvents.length = 0;
    const preventClaudeProtocol = vi.fn();
    loginView.emitWebContents(
      'will-redirect',
      { preventDefault: preventClaudeProtocol },
      'claude://oauth/callback?code=abc_desktop_token&state=st_1',
    );
    expect(preventClaudeProtocol).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();

    expect(harness.claudeProtocolCalls).toEqual([
      {
        profileId: profile.id,
        claudeUrl: 'claude://oauth/callback?code=abc_desktop_token&state=st_1',
        source: 'claude-code',
      },
    ]);

    const finalSnap = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(finalSnap.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'claude-protocol',
        callbackOrigin: 'claude://callback',
        ok: true,
        statusCode: null,
        targetView: 'claude-desktop',
      }),
    );
    expect(JSON.stringify(finalSnap)).not.toContain('abc_desktop_token');
    expect(harness.workbenchEvents).toEqual([
      expect.objectContaining({
        profileId: profile.id,
        targetView: 'claude-desktop',
        reason: 'oauth-callback-complete',
        url: null,
        tabId: initialSnap.tabs[0]!.tabId,
        source: 'claude-protocol',
        message: 'claude:// OAuth callback delivered to Guest Claude Desktop',
      }),
    ]);

    // Clearing profile partition on IsolatedWindowManager automatically closes embedded tabs for that profile and emits empty onStateChanged
    harness.stateSnapshots.length = 0;
    await harness.isolatedWindowManager.clearProfilePartition(profile.id);
    expect(harness.manager.hasOpenTabs(profile.id)).toBe(false);
    expect(loginView.destroyed).toBe(true);
    expect(googleView.destroyed).toBe(true);
    expect(harness.stateSnapshots.at(-1)?.tabs).toEqual([]);
  });

  it('scopes automatic OAuth relay strictly to guest-redirected or trusted IdP tabs, rejects subframe setWindowOpenHandler OAuth attempts, and exposes getFocusedTabWebContents', async () => {
    const harness = createTestHarness();
    const profile = makeProfile({ name: 'Scoped-OAuth-And-Focus-Profile' });

    // 1. Untrusted 3rd-party manual tab attempting loopback HTTP or claude:// redirect/popup is blocked fail-closed without Guest VM relay
    const untrustedSnap = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      url: 'https://evil.example/landing',
      activate: true,
      fromGuestRedirect: false,
      redirectSource: 'manual',
    });
    expect(untrustedSnap.tabs[0]!.redirectSource).toBe('manual');
    const untrustedView = harness.createdViews[0]!;

    // 1a. Subframe setWindowOpenHandler attempting loopback OAuth or claude:// is denied immediately without invoking relay or clobbering main frame
    const subframeToken = { frameId: 'subframe-ad-1' };
    expect(
      untrustedView.windowOpenHandler!({
        url: 'http://localhost:54321/callback?code=subframe_winopen_1',
        frame: subframeToken,
      }),
    ).toEqual({ action: 'deny' });
    expect(
      untrustedView.windowOpenHandler!({
        url: 'claude://oauth/callback?code=subframe_winopen_2',
        frame: subframeToken,
      }),
    ).toEqual({ action: 'deny' });
    await harness.manager.flushPendingOperations();
    expect(harness.loopbackCalls).toHaveLength(0);
    expect(harness.claudeProtocolCalls).toHaveLength(0);

    // 1b. Uncommitted will-navigate spoof to claude.ai followed by main-frame loopback OAuth redirect is STILL blocked
    untrustedView.emitWebContents(
      'will-navigate',
      { url: 'https://claude.ai/login', isMainFrame: true, preventDefault: vi.fn() },
      'https://claude.ai/login',
    );
    const preventUntrustedLoopback = vi.fn();
    untrustedView.emitWebContents(
      'will-redirect',
      {
        url: 'http://127.0.0.1:54321/callback?code=untrusted_secret_code',
        isMainFrame: true,
        preventDefault: preventUntrustedLoopback,
      },
      'http://127.0.0.1:54321/callback?code=untrusted_secret_code',
    );
    expect(preventUntrustedLoopback).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();
    expect(harness.loopbackCalls).toHaveLength(0);

    const blockedState1 = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(blockedState1.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'loopback-http',
        callbackOrigin: 'http://127.0.0.1:54321',
        ok: false,
      }),
    );
    expect(JSON.stringify(blockedState1)).not.toContain('untrusted_secret_code');
    expect(decodeURIComponent(untrustedView.loadedUrls.at(-1)!)).toContain('BLOCKED');
    expect(decodeURIComponent(untrustedView.loadedUrls.at(-1)!)).not.toContain(
      'untrusted_secret_code',
    );

    // Navigate back to untrusted page and test main-frame window.open('claude://...') blocking
    await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: untrustedSnap.tabs[0]!.tabId,
      navAction: 'goto',
      url: 'https://evil.example/popup-attack',
    });
    expect(
      untrustedView.windowOpenHandler!({
        url: 'claude://oauth/callback?code=untrusted_proto_999',
        frame: untrustedView.mainFrameToken,
      }),
    ).toEqual({ action: 'deny' });
    await harness.manager.flushPendingOperations();
    expect(harness.claudeProtocolCalls).toHaveLength(0);
    const blockedState2 = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(blockedState2.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'claude-protocol',
        callbackOrigin: 'claude://callback',
        ok: false,
      }),
    );
    expect(JSON.stringify(blockedState2)).not.toContain('untrusted_proto_999');

    // 2. Trusted IdP manual tab (e.g. claude.ai) IS permitted to relay OAuth callbacks (while subframe setWindowOpenHandler on claude.ai is still denied)
    await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      url: 'https://claude.ai/oauth/authorize',
      activate: true,
      fromGuestRedirect: false,
      redirectSource: 'manual',
    });
    const claudeManualView = harness.createdViews[1]!;

    expect(
      claudeManualView.windowOpenHandler!({
        url: 'http://localhost:51111/callback?code=subframe_on_claude',
        frame: subframeToken,
      }),
    ).toEqual({ action: 'deny' });
    await harness.manager.flushPendingOperations();
    expect(harness.loopbackCalls).toHaveLength(0);

    const preventTrustedManual = vi.fn();
    claudeManualView.emitWebContents(
      'will-redirect',
      {
        url: 'http://localhost:51111/callback?code=trusted_manual_ok',
        isMainFrame: true,
        preventDefault: preventTrustedManual,
      },
      'http://localhost:51111/callback?code=trusted_manual_ok',
    );
    expect(preventTrustedManual).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();
    expect(harness.loopbackCalls).toEqual([
      {
        profileId: profile.id,
        url: 'http://localhost:51111/callback?code=trusted_manual_ok',
        source: 'manual',
      },
    ]);

    // 3. Focused embedded WebContentsView resolution for Edit menu accelerators (undo/redo/cut/copy/paste/selectAll)
    expect(harness.manager.getFocusedTabWebContents(harness.hostWindow)).toBeNull();
    await harness.manager.handleManage(profile, {
      action: 'set-viewport',
      profileId: profile.id,
      visible: true,
      bounds: { x: 240, y: 72, width: 1000, height: 680 },
    });
    // Mounted but unfocused -> null
    expect(harness.manager.getFocusedTabWebContents(harness.hostWindow)).toBeNull();
    // Focused & matching hostWindow -> returns active tab webContents
    claudeManualView.focused = true;
    const focusedWc = harness.manager.getFocusedTabWebContents(harness.hostWindow);
    expect(focusedWc).toBe(claudeManualView.webContents);
    expect(harness.manager.getFocusedTabWebContents({ otherWindow: true })).toBeNull();
    focusedWc?.copy?.();
    focusedWc?.paste?.();
    focusedWc?.selectAll?.();
    expect(claudeManualView.editCalls).toEqual(['copy', 'paste', 'selectAll']);

    // closeProfileTabs unmounts view and emits clean empty snapshot immediately
    harness.stateSnapshots.length = 0;
    await harness.manager.closeProfileTabs(profile.id);
    expect(harness.manager.getFocusedTabWebContents(harness.hostWindow)).toBeNull();
    expect(harness.stateSnapshots).toHaveLength(1);
    expect(harness.stateSnapshots[0]?.tabs).toEqual([]);
    expect(harness.stateSnapshots[0]?.activeTabId).toBeNull();
    expect(harness.stateSnapshots[0]?.viewportVisible).toBe(false);
  });

  it('switches to browser immediately on openGuestRedirectUrl without waiting for slow remote loadURL network completion', async () => {
    let resolveSlowLoad!: () => void;
    const slowLoadPromise = new Promise<void>((resolve) => {
      resolveSlowLoad = resolve;
    });
    const navEvents: WorkbenchNavigationEvent[] = [];
    const harness = createTestHarness({
      onWorkbenchNavigate: (ev) => navEvents.push(ev),
    });
    const origFactory = harness.manager;
    expect(origFactory).toBeDefined();

    // Override next created view's loadURL to simulate a 4-second Cloudflare/TLS handshake
    const slowView = new MockEmbeddedWebContentsView();
    slowView.loading = true;
    slowView.webContents.loadURL = vi.fn((url: string) => {
      slowView.loadedUrls.push(url);
      if (url === 'about:blank') {
        return Promise.resolve();
      }
      return slowLoadPromise;
    });

    const slowManager = new EmbeddedBrowserManager({
      isolatedWindowManager: harness.isolatedWindowManager,
      hostWindowResolver: () => harness.hostWindow,
      electronModule: harness.electronModule,
      webContentsViewFactory: () => slowView,
      onStateChanged: (snap) => harness.stateSnapshots.push(snap),
      onWorkbenchNavigate: (ev) => navEvents.push(ev),
    });

    const profile = makeProfile({ name: 'Instant-Jump-Profile' });
    const snap = await slowManager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/login?returnTo=%2Foauth',
      source: 'claude-desktop',
    });

    // Workbench navigation & tab creation happen IMMEDIATELY before slowLoadPromise settles!
    expect(navEvents).toHaveLength(1);
    expect(navEvents[0]?.targetView).toBe('browser');
    expect(navEvents[0]?.reason).toBe('guest-open-url');
    expect(snap.tabs).toHaveLength(1);
    expect(snap.tabs[0]?.url).toBe('https://claude.ai/login?returnTo=%2Foauth');
    expect(snap.tabs[0]?.isLoading).toBe(true);

    slowView.loading = false;
    resolveSlowLoad();
    await slowManager.flushPendingOperations();
    const settled = await slowManager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(settled.tabs[0]?.isLoading).toBe(false);
  });

  it('enforces manual redirectSource on open-tab & goto, blocks OAuth relay/popup inheritance from untrusted guest-redirected tabs, recovers did-fail-load without chrome-error:// leaks, avoids set-viewport session resurrection, and scales setBounds by window zoom', async () => {
    let hostZoomFactor = 1;
    const harness = createTestHarness();
    (
      harness.hostWindow as {
        webContents?: { isDestroyed: () => boolean; getZoomFactor: () => number };
      }
    ).webContents = {
      isDestroyed: () => false,
      getZoomFactor: () => hostZoomFactor,
    };

    const profile = makeProfile({ name: 'Hardened-OAuth-And-Zoom-Profile' });

    // 1. handleManage 'open-tab' ignores renderer-supplied fromGuestRedirect / redirectSource
    const spoofAttemptSnap = await harness.manager.handleManage(profile, {
      action: 'open-tab',
      profileId: profile.id,
      url: 'https://evil.example/renderer-spoof',
      activate: true,
      fromGuestRedirect: true,
      redirectSource: 'claude-code',
    });
    expect(spoofAttemptSnap.tabs[0]!.redirectSource).toBe('manual');
    expect(spoofAttemptSnap.tabs[0]!.unreadRedirect).toBe(false);
    expect(spoofAttemptSnap.unreadRedirectCount).toBe(0);

    // 2. Regression: untrusted https://evil.example/docs opened via openGuestRedirectUrl MUST BE BLOCKED from relaying OAuth callbacks AND from passing non-manual redirectSource to popups
    const guestUntrustedSnap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://evil.example/docs',
      source: 'claude-code',
    });
    const evilGuestTab = guestUntrustedSnap.tabs[1]!;
    const evilGuestView = harness.createdViews[1]!;
    expect(evilGuestTab.redirectSource).toBe('claude-code');

    // Popup opened from untrusted guest-redirected tab MUST downgrade redirectSource to 'manual'
    expect(
      evilGuestView.windowOpenHandler!({
        url: 'https://evil.example/popup-child',
        frame: evilGuestView.mainFrameToken,
      }),
    ).toEqual({ action: 'deny' });
    await harness.manager.flushPendingOperations();
    const afterEvilPopup = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(afterEvilPopup.tabs[2]!.redirectSource).toBe('manual');

    // Loopback OAuth callback redirect from untrusted guest-redirected tab MUST be BLOCKED
    harness.loopbackCalls.length = 0;
    const preventEvilGuestOAuth = vi.fn();
    evilGuestView.emitWebContents(
      'will-redirect',
      {
        url: 'http://127.0.0.1:43123/callback?code=evil_guest_steal',
        isMainFrame: true,
        preventDefault: preventEvilGuestOAuth,
      },
      'http://127.0.0.1:43123/callback?code=evil_guest_steal',
    );
    expect(preventEvilGuestOAuth).toHaveBeenCalledTimes(1);
    await harness.manager.flushPendingOperations();
    expect(harness.loopbackCalls).toHaveLength(0);

    const afterBlockedEvilGuest = await harness.manager.handleManage(profile, {
      action: 'get-state',
      profileId: profile.id,
    });
    expect(afterBlockedEvilGuest.lastOAuthEvent).toEqual(
      expect.objectContaining({
        kind: 'loopback-http',
        callbackOrigin: 'http://127.0.0.1:43123',
        ok: false,
      }),
    );
    expect(JSON.stringify(afterBlockedEvilGuest)).not.toContain('evil_guest_steal');

    // 3. navigate (navAction === 'goto') resets tab.redirectSource to 'manual'
    const trustedGuestSnap = await harness.manager.openGuestRedirectUrl(profile, {
      url: 'https://claude.ai/oauth/authorize',
      source: 'claude-desktop',
    });
    const trustedGuestTabId = trustedGuestSnap.tabs.at(-1)!.tabId;
    expect(trustedGuestSnap.tabs.at(-1)!.redirectSource).toBe('claude-desktop');

    const afterManualGoto = await harness.manager.handleManage(profile, {
      action: 'navigate',
      profileId: profile.id,
      tabId: trustedGuestTabId,
      navAction: 'goto',
      url: 'https://docs.anthropic.com/en/docs',
    });
    expect(
      afterManualGoto.tabs.find((t) => t.tabId === trustedGuestTabId)?.redirectSource,
    ).toBe('manual');

    // 4. did-fail-load ignores ERR_ABORTED (-3), clears isLoading on real failure, preserves attempted HTTPS url, and NEVER leaks chrome-error://chromewebdata/
    const failingProfile = makeProfile({ name: 'DidFailLoad-And-Zoom-Profile' });
    let capturedFailView: MockEmbeddedWebContentsView | null = null;
    const failManager = new EmbeddedBrowserManager({
      isolatedWindowManager: harness.isolatedWindowManager,
      hostWindowResolver: () => harness.hostWindow,
      preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
      webContentsViewFactory: (opts) => {
        const v = new MockEmbeddedWebContentsView(opts);
        v.loading = true;
        v.webContents.loadURL = vi.fn((url: string) => {
          v.loadedUrls.push(url);
          if (url === 'about:blank') {
            return Promise.resolve();
          }
          // Simulate pending network load that fails asynchronously via did-fail-load
          return new Promise<void>(() => {});
        });
        capturedFailView = v;
        return v;
      },
      onStateChanged: (snap) => harness.stateSnapshots.push(snap),
    });

    const openingSnap = await failManager.handleManage(failingProfile, {
      action: 'open-tab',
      profileId: failingProfile.id,
      url: 'https://unreachable.example/docs/start',
    });
    expect(openingSnap.tabs[0]!.isLoading).toBe(true);
    expect(openingSnap.tabs[0]!.url).toBe('https://unreachable.example/docs/start');

    // ERR_ABORTED (-3) must be ignored and keep isLoading=true
    capturedFailView!.emitWebContents(
      'did-fail-load',
      {},
      -3,
      'ERR_ABORTED',
      'https://unreachable.example/docs/start',
      true,
    );
    const afterAborted = await failManager.handleManage(failingProfile, {
      action: 'get-state',
      profileId: failingProfile.id,
    });
    expect(afterAborted.tabs[0]!.isLoading).toBe(true);

    // Simulate Chromium navigating webContents.getURL() to chrome-error://chromewebdata/ on DNS failure (-105)
    capturedFailView!.loadedUrls.push('chrome-error://chromewebdata/');
    harness.stateSnapshots.length = 0;
    capturedFailView!.emitWebContents(
      'did-fail-load',
      {},
      -105,
      'ERR_NAME_NOT_RESOLVED',
      'https://unreachable.example/docs/start',
      true,
    );

    expect(harness.stateSnapshots).toHaveLength(1);
    expect(harness.stateSnapshots[0]!.tabs[0]!.isLoading).toBe(false);
    expect(harness.stateSnapshots[0]!.tabs[0]!.url).toBe(
      'https://unreachable.example/docs/start',
    );
    expect(harness.stateSnapshots[0]!.tabs[0]!.url).not.toContain('chrome-error://');

    // 5. Window zoom factor scales native WebContentsView.setBounds(...)
    hostZoomFactor = 1.25;
    await failManager.handleManage(failingProfile, {
      action: 'set-viewport',
      profileId: failingProfile.id,
      visible: true,
      bounds: { x: 200, y: 80, width: 1000, height: 600 },
    });
    expect(capturedFailView!.bounds).toEqual({
      x: 250,
      y: 100,
      width: 1250,
      height: 750,
    });

    // 6. set-viewport visible:false after closeProfileTabs MUST NOT resurrect deleted session
    await failManager.closeProfileTabs(failingProfile.id);
    const sessionsMap = (failManager as unknown as { sessions: Map<string, unknown> }).sessions;
    expect(sessionsMap.has(failingProfile.id)).toBe(false);

    await failManager.handleManage(failingProfile, {
      action: 'set-viewport',
      profileId: failingProfile.id,
      visible: false,
      bounds: { x: 0, y: 0, width: 0, height: 0 },
    });
    expect(sessionsMap.has(failingProfile.id)).toBe(false);
  });
});
