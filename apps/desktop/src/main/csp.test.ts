import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

vi.mock('electron', () => ({
  BrowserWindow: class {},
  WebContentsView: class {},
  Menu: { buildFromTemplate: () => ({}), setApplicationMenu: () => undefined },
  app: undefined,
  clipboard: {
    read: async () => [],
    readText: async () => '',
    writeText: async () => undefined,
    readImage: () => ({
      isEmpty: () => true,
      toPNG: () => Buffer.alloc(0),
      getSize: () => ({ width: 0, height: 0 }),
    }),
  },
  dialog: {
    showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
    showSaveDialog: async () => ({ canceled: true, filePath: undefined }),
  },
  ipcMain: { handle: () => undefined },
  nativeImage: { createFromPath: () => ({ isEmpty: () => true }) },
  nativeTheme: { shouldUseDarkColors: true, on: () => undefined, removeListener: () => undefined },
  net: { fetch: async () => new Response() },
  safeStorage: null,
  screen: undefined,
  session: { defaultSession: {} },
  shell: { showItemInFolder: () => undefined },
}));

import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  IPC_CHANNELS,
  ProfileSchema,
  RuntimeInstanceInfoSchema,
  type Profile,
  type RuntimeInstanceInfo,
} from '@claudedeck/shared';
import {
  CSP_META_TAG_REGEX,
  GUEST_CLIPBOARD_CROSS_PROFILE_TTL_MS,
  buildMainConsoleCsp,
  evaluateHostClipboardReadGuard,
  extractAllowedRemoteWssOrigins,
  hashClipboardTextSha256,
  isAllowedCompanionNavigationUrl,
  isAllowedMainConsoleRequestUrl,
  isAllowedPopoutNavigationUrl,
  redactProfileForPopout,
  redactRuntimeStatusForPopout,
} from './csp.js';
import {
  ISOLATED_TRANSLATOR_CHANNELS,
  isAllowedClaudeAiTranslatorOrigin,
  registerIsolatedTranslatorIpcHandlers,
  type IpcMainHandleLike,
} from './translator-ipc.js';
import {
  computeVncSplitWorkspaceBounds,
  sweepPendingProfilePartitionsBeforeSessionInit,
} from './index.js';
import {
  enqueuePendingPartitionDeleteSync,
  resolveProfilePartitionDirName,
} from './isolated-window-manager.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeRemoteVpsProfile(endpointUrl: string | null): Profile {
  const nowIso = new Date().toISOString();
  const base = ProfileSchema.parse({
    id: crypto.randomUUID(),
    name: 'Remote-VPS-Test',
    group: 'VPS',
    tags: [],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'remote-vps',
    fingerprint: generateFingerprint(),
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: '198.51.100.10',
      resolvedCountryCode: 'US',
      resolvedCity: 'New York',
      resolvedAsn: 'AS64500',
      resolvedTimezone: 'America/New_York',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: 'node-1',
      expectedCountryCode: 'US',
      dedicatedMixedPort: 24100,
      dedicatedDnsPort: 34100,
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

  if (endpointUrl === null) {
    return base;
  }

  // Construct directly without schema rejection so we can also test malformed/non-wss URLs defensively.
  return {
    ...base,
    remoteVps: {
      endpointUrl,
      pinnedCertSha256: 'a'.repeat(64),
      credentialSecretId: 'sec_test_1',
    },
  };
}

function extractConnectSrcDirective(csp: string): string {
  const directive = csp
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith('connect-src '));
  return directive ?? '';
}

describe('Dynamic Main-Console CSP Builder (buildMainConsoleCsp)', () => {
  it('never emits blanket wildcard wss: or ws://[::1]:* and preserves strict framing/form directives', () => {
    const csp = buildMainConsoleCsp([]);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:*",
    );
    expect(csp).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
    expect(csp).not.toContain('[::1]');
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self'");
    expect(csp).toContain("object-src 'none'");
  });

  it('dynamically authorizes exact deduplicated public wss:// remote VPS origins', () => {
    const profiles: Profile[] = [
      makeRemoteVpsProfile('wss://vps-us.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://vps-eu.example.com:443/ws'),
      makeRemoteVpsProfile('wss://VPS-US.EXAMPLE.COM:8443/secondary-path?token=ignored'),
      makeRemoteVpsProfile(null),
    ];

    const csp = buildMainConsoleCsp(profiles);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:* wss://vps-us.example.com:8443 wss://vps-eu.example.com",
    );
    expect(csp).not.toContain('/tunnel');
    expect(csp).not.toContain('/secondary-path');
    expect(csp).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
  });

  it('ignores malformed URLs, non-wss schemes, embedded credentials, and private/local/metadata hosts', () => {
    const hostileProfiles: Profile[] = [
      makeRemoteVpsProfile('not a valid url'),
      makeRemoteVpsProfile('ws://insecure.example.com:8080/ws'),
      makeRemoteVpsProfile('https://web.example.com/api'),
      makeRemoteVpsProfile('javascript:alert(1)'),
      makeRemoteVpsProfile('wss://user:secret@vps.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://127.0.0.1:8443/tunnel'),
      makeRemoteVpsProfile('wss://localhost:8443/tunnel'),
      makeRemoteVpsProfile('wss://[::1]:8443/tunnel'),
      makeRemoteVpsProfile('wss://192.168.1.42:8443/tunnel'),
      makeRemoteVpsProfile('wss://10.0.0.5:8443/tunnel'),
      makeRemoteVpsProfile('wss://169.254.169.254/latest'),
      makeRemoteVpsProfile('wss://printer.local:8443/tunnel'),
      makeRemoteVpsProfile('wss://metadata.google.internal/computeMetadata'),
      makeRemoteVpsProfile('wss://*.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://evil$&.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://bad_underscore.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://legit-vps.example.org:9443/v1'),
    ];

    expect(
      Array.from(
        extractAllowedRemoteWssOrigins([
          makeRemoteVpsProfile('wss://evil$&.example.com:8443/tunnel'),
        ]),
      ),
    ).toEqual([]);

    const csp = buildMainConsoleCsp(hostileProfiles);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:* wss://legit-vps.example.org:9443",
    );
  });

  it('wires buildMainConsoleCsp, live onBeforeRequest filtering, 73 IPC channels, and remote-VPS-compatible static wss: in index.html', () => {
    expect(Object.keys(IPC_CHANNELS)).toHaveLength(73);

    const indexSource = fs.readFileSync(path.resolve(__dirname, 'index.ts'), 'utf8');
    expect(indexSource).toContain("app.setName('Claude-VM')");
    expect(indexSource).toContain("app.commandLine.appendSwitch('disable-quic')");
    expect(indexSource).toContain('app.configureHostResolver');
    expect(indexSource).toContain('enableDnsOverHttps: false');
    expect(indexSource).toContain('enableBuiltInDnsClient: false');
    expect(indexSource).toContain("accelerator: 'CmdOrCtrl+Shift+Y'");
    expect(indexSource).toContain('shell.showItemInFolder');
    expect(indexSource).not.toContain('shell.openPath');
    expect(indexSource).toContain("process.platform === 'darwin' ? null : safeStorage");
    expect(indexSource).toContain("'claude-vm-data'");
    expect(indexSource).toContain('buildMainConsoleCsp');
    expect(indexSource).toContain('CSP_META_TAG_REGEX');
    expect(indexSource).toContain('isAllowedMainConsoleRequestUrl');
    expect(indexSource).toContain('onBeforeRequest');
    expect(indexSource).toContain("key.toLowerCase() !== 'content-security-policy'");
    expect(indexSource).toContain('evaluateHostClipboardReadGuard');
    expect(indexSource).toContain('resolveClipboardOriginKey');
    expect(indexSource).toContain('getPopoutProfileIdForWebContentsId');
    expect(indexSource).toContain('getAuxiliaryProfileIdForFrame');
    expect(indexSource).toContain('translatorCompanionWindows');
    expect(indexSource).toContain('closeVncPopoutWindowForProfile');
    expect(indexSource).toContain('closeTranslatorCompanionWindowForProfile');
    expect(indexSource).toContain('pendingPopoutOpens');
    expect(indexSource).toContain('redactProfileForPopout');
    expect(indexSource).toContain('redactRuntimeStatusForPopout');
    expect(indexSource).toContain('isAllowedPopoutNavigationUrl');
    expect(indexSource).toContain('isAllowedCompanionNavigationUrl');
    expect(indexSource).toContain('registerIsolatedTranslatorIpcHandlers');
    expect(indexSource).toContain('broadcastStateChanged');
    expect(indexSource).toContain('vncPopoutCloser');
    expect(indexSource).toContain('onStateBroadcast');
    expect(indexSource).toContain('onWindowClosed');
    expect(indexSource).toContain('STORAGE_DIAGNOSTICS');
    expect(indexSource).toContain('STORAGE_PRUNE_CACHES');
    expect(indexSource).toContain('RUNTIME_OPEN_HOST_TERMINAL');
    expect(indexSource).toContain('RUNTIME_DROP_VNC_FILES');
    expect(indexSource).toContain('RUNTIME_PASTE_VNC_IMAGE');
    expect(indexSource).toContain('CLIPBOARD_READ_IMAGE_PNG');
    expect(indexSource).toContain('sweepPendingPartitionDeletesSync');
    expect(indexSource).toContain('sweepPendingProfilePartitionsBeforeSessionInit');
    expect(indexSource).toContain('pushHostFileToVm');
    expect(indexSource).toContain('RUNTIME_LIMA_INSTALL_INFO');
    expect(indexSource).toContain('RUNTIME_INSTALL_LIMA');
    expect(indexSource).toContain('RUNTIME_PREPARE_BASE_VM');
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_LIMA_INSTALL_INFO\b/,
    );
    expect(indexSource).toMatch(/\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_INSTALL_LIMA\b/);
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_PREPARE_BASE_VM\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.PROXIES_INSTALL_MIHOMO\b/,
    );
    expect(indexSource).toContain('TRANSLATION_GET_STATE');
    expect(indexSource).toContain('TRANSLATION_UPDATE_SETTINGS');
    expect(indexSource).toContain('TRANSLATION_TRANSLATE_TEXT');
    expect(indexSource).toContain('TRANSLATION_GET_STREAM');
    expect(indexSource).toContain('TRANSLATION_CLEAR_STREAM');
    expect(indexSource).toContain('TRANSLATION_CONTROL_VNC');
    expect(indexSource).toContain('TRANSLATION_EXPORT_HISTORY');
    expect(indexSource).toContain('PROXIES_UPDATE_SOURCE');
    expect(indexSource).toContain('ACCOUNTS_HANDOFF_SESSION');
    expect(indexSource).toContain('RUNTIME_LIST_GUEST_FILES');
    expect(indexSource).toContain('RUNTIME_PULL_GUEST_FILE');
    expect(indexSource).toContain('RUNTIME_GUEST_PACKAGE_INFO');
    expect(indexSource).toContain('RUNTIME_UPGRADE_GUEST_PACKAGES');
    expect(indexSource).toContain('RUNTIME_MANAGE_SNAPSHOTS');
    expect(indexSource).toContain('RUNTIME_PROVISION_REMOTE_VPS');
    expect(indexSource).toContain('SECURITY_WATCHDOG_STATUS');
    expect(indexSource).toContain('APP_CHECK_UPDATES');
    expect(indexSource).toContain('APP_INSTALL_UPDATE');
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.PROXIES_UPDATE_SOURCE\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.ACCOUNTS_HANDOFF_SESSION\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_GUEST_PACKAGE_INFO\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_UPGRADE_GUEST_PACKAGES\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_MANAGE_SNAPSHOTS\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.RUNTIME_PROVISION_REMOTE_VPS\b/,
    );
    expect(indexSource).toMatch(
      /\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.SECURITY_WATCHDOG_STATUS\b/,
    );
    expect(indexSource).toMatch(/\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.APP_CHECK_UPDATES\b/);
    expect(indexSource).toMatch(/\bhandleTrustedIpc\s*\(\s*IPC_CHANNELS\.APP_INSTALL_UPDATE\b/);
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.RUNTIME_LIST_GUEST_FILES\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.RUNTIME_PULL_GUEST_FILE\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.TRANSLATION_EXPORT_HISTORY\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.BROWSER_EMBEDDED_MANAGE\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.RUNTIME_PASTE_VNC_IMAGE\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.CLIPBOARD_READ_IMAGE_PNG\b/,
    );
    expect(indexSource).toMatch(
      /\bipcMain\.handle\s*\(\s*IPC_CHANNELS\.TERMINAL_GUEST_MANAGE\b/,
    );
    expect(indexSource).toContain('EmbeddedBrowserManager');
    expect(indexSource).toContain('setEmbeddedBrowserManager');
    expect(indexSource).toContain('broadcastEmbeddedBrowserState');
    expect(indexSource).toContain('broadcastWorkbenchNavigate');
    expect(indexSource).toContain('broadcastGuestTerminalEvent');
    expect(indexSource).toContain('computeVncSplitWorkspaceBounds');
    expect(indexSource).toContain('fullscreenable: false');
    expect(indexSource).not.toContain('clipboard-sanitized-write');

    // Count exact registered IPC invoke handlers in registerIpcHandlers (must stay at 73)
    const directHandleMatches = indexSource.match(/\bipcMain\.handle\s*\(/g) ?? [];
    const trustedHandleMatches = indexSource.match(/\bhandleTrustedIpc\s*\(/g) ?? [];
    // Subtract 1 from directHandleMatches for the definition inside handleTrustedIpc() itself
    expect(directHandleMatches.length - 1 + trustedHandleMatches.length).toBe(73);

    const preloadSource = fs.readFileSync(path.resolve(__dirname, '../preload/index.ts'), 'utf8');
    expect(preloadSource).toContain('claudedeck:event:state-changed');
    expect(preloadSource).toContain('claudedeck:event:vnc-control');
    expect(preloadSource).toContain('claudedeck:event:embedded-browser-state');
    expect(preloadSource).toContain('claudedeck:event:workbench-navigate');
    expect(preloadSource).toContain('claudedeck:event:guest-terminal');
    expect(preloadSource).toContain('onStateChanged');
    expect(preloadSource).toContain('onVncControlCommand');
    expect(preloadSource).toContain('onEmbeddedBrowserState');
    expect(preloadSource).toContain('onWorkbenchNavigate');
    expect(preloadSource).toContain('onGuestTerminalEvent');
    expect(preloadSource).toContain('manageEmbeddedBrowser');
    expect(preloadSource).toContain('manageGuestTerminal');
    expect(preloadSource).toContain('removeListener');
    expect(preloadSource).toContain('getStorageDiagnostics');
    expect(preloadSource).toContain('pruneCaches');
    expect(preloadSource).toContain('openHostTerminal');
    expect(preloadSource).toContain('dropFilesToVnc');
    expect(preloadSource).toContain('pasteImageToVnc');
    expect(preloadSource).toContain('readHostClipboardImagePng');
    expect(preloadSource).toContain('getLimaInstallInfo');
    expect(preloadSource).toContain('installLimaRuntime');
    expect(preloadSource).toContain('prepareLimaBaseVm');
    expect(preloadSource).toContain('getTranslationState');
    expect(preloadSource).toContain('updateTranslationSettings');
    expect(preloadSource).toContain('translateText');
    expect(preloadSource).toContain('getProfileTranslationStream');
    expect(preloadSource).toContain('clearProfileTranslationStream');
    expect(preloadSource).toContain('controlVncDesktop');
    expect(preloadSource).toContain('updateProxySource');
    expect(preloadSource).toContain('handoffAccountSession');
    expect(preloadSource).toContain('listGuestFiles');
    expect(preloadSource).toContain('pullGuestFile');
    expect(preloadSource).toContain('getGuestPackageInfo');
    expect(preloadSource).toContain('upgradeGuestPackages');
    expect(preloadSource).toContain('manageProfileSnapshots');
    expect(preloadSource).toContain('provisionRemoteVps');
    expect(preloadSource).toContain('manageEgressWatchdog');
    expect(preloadSource).toContain('exportTranslationHistory');
    expect(preloadSource).toContain('checkAppUpdates');
    expect(preloadSource).toContain('installAppUpdate');

    expect(indexSource).toContain("protocol.handle('file'");
    expect(indexSource).toContain('fs.realpathSync.native');
    expect(indexSource).toContain('isSenderBrowserWindowFocused');
    expect(indexSource).toContain('BrowserWindow.fromWebContents(event.sender)');
    expect(indexSource).toContain('session.defaultSession.setPermissionRequestHandler');
    expect(indexSource).toContain('session.defaultSession.setPermissionCheckHandler');
    expect(indexSource).toContain('filterLegacySecretsEnvelopeForDarwin');
    expect(indexSource).toContain(
      '() => `<meta http-equiv="Content-Security-Policy" content="${metaSafeCsp}" />`',
    );
    expect(indexSource).toContain('isPackagedBuild');
    expect(indexSource).toContain('!process.defaultApp');
    expect(indexSource).toContain('isInsideDistRenderer');
    expect(indexSource).toContain("status: 403");
    expect(indexSource).toContain('scheduleMainWindowMetaCspRefreshIfNeeded');

    const htmlSource = fs.readFileSync(path.resolve(__dirname, '../../index.html'), 'utf8');
    expect(htmlSource).toContain(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:*;",
    );
    expect(htmlSource).not.toMatch(/(?:^|\s)ws:(?:\s|;|$)/);
    expect(htmlSource).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
    expect(htmlSource).not.toContain('[::1]');
  });

  it('enforces fail-closed live main-console request filtering via isAllowedMainConsoleRequestUrl', () => {
    const configuredProfiles: Profile[] = [
      makeRemoteVpsProfile('wss://vps-us.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://vps-eu.example.com:443/ws'),
      makeRemoteVpsProfile('wss://169.254.169.254/latest'),
      makeRemoteVpsProfile('wss://10.0.0.5:8443/ws'),
    ];

    // Local renderer file:// assets always allowed; devtools:// only when trustedDevOrigin is set
    expect(isAllowedMainConsoleRequestUrl('file:///app/dist-renderer/index.html', [])).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('devtools://devtools/bundled/inspector.html', []),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'devtools://devtools/bundled/inspector.html',
        [],
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);

    // Loopback ws:/wss: on 127.0.0.1 & localhost allowed on any port; IPv6 [::1] and trailing dot rejected
    expect(isAllowedMainConsoleRequestUrl('ws://127.0.0.1:6080/vnc?token=abc', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('ws://localhost:6080/vnc', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('wss://127.0.0.1:8443/ws', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('wss://localhost:8443/ws', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('ws://[::1]:6080/vnc', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('wss://[::1]:8443/ws', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('ws://localhost.:6080/vnc', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('ws://127.0.0.2:6080/vnc', [])).toBe(false);

    // Configured public wss:// origins allowed; cleartext ws:, wrong port, unconfigured, private, and credentials rejected
    expect(
      isAllowedMainConsoleRequestUrl('wss://vps-us.example.com:8443/stream', configuredProfiles),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('wss://VPS-EU.EXAMPLE.COM/live', configuredProfiles),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('ws://vps-us.example.com:8443/stream', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://vps-us.example.com:9443/stream', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://evil.example/exfil', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://169.254.169.254/latest', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://10.0.0.5:8443/ws', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'wss://user:pass@vps-us.example.com:8443/stream',
        configuredProfiles,
      ),
    ).toBe(false);

    // HTTP/HTTPS: external origins always blocked; trustedDevOrigin allowed only in dev
    expect(isAllowedMainConsoleRequestUrl('https://example.com/api', configuredProfiles)).toBe(
      false,
    );
    expect(
      isAllowedMainConsoleRequestUrl(
        'https://example.com/api',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('http://127.0.0.1:5179/src/main.tsx', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://127.0.0.1:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://localhost:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://user:pass@127.0.0.1:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);

    // Vite HMR WebSocket on trustedDevOrigin host allowed in dev
    expect(
      isAllowedMainConsoleRequestUrl(
        'ws://dev-vite.example.test:5179/?token=hmr',
        configuredProfiles,
        'http://dev-vite.example.test:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl(
        'ws://dev-vite.example.test:5179/?token=hmr',
        configuredProfiles,
        null,
      ),
    ).toBe(false);

    // Malformed and non-allowlisted protocols fail closed
    expect(isAllowedMainConsoleRequestUrl('', configuredProfiles)).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('not-a-url', configuredProfiles)).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('javascript:alert(1)', configuredProfiles)).toBe(false);
  });

  it('enforces clipboard focus check and blocks cross-profile guest clipboard auto-relay within 120s unless userInitiated', () => {
    const baseNow = 1_700_000_000_000;
    const secretFromGuestA = 'sk-ant-api03-guest-a-token';
    const guestAWrite = {
      sha256: hashClipboardTextSha256(secretFromGuestA),
      senderId: 101,
      at: baseNow,
    };

    // 1. Background unfocused app cannot scrape macOS clipboard (unless smoke test)
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: 'host-password',
        senderId: 101,
        hasFocusedWindow: false,
        isSmokeTest: false,
        lastGuestClipWrite: null,
        nowMs: baseNow,
      }),
    ).toBe('');
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: 'smoke-clipboard',
        senderId: 101,
        hasFocusedWindow: false,
        isSmokeTest: true,
        lastGuestClipWrite: null,
        nowMs: baseNow,
      }),
    ).toBe('smoke-clipboard');

    // 2. Guest B (senderId 202 !== 101) auto-sync on focus switch within 120s is blocked
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        nowMs: baseNow + 30_000,
      }),
    ).toBe('');

    // 3. Explicit userInitiated paste in Guest B is allowed
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        rawOptions: { userInitiated: true },
        nowMs: baseNow + 30_000,
      }),
    ).toBe(secretFromGuestA);

    // 4. Same-sender read (senderId 101) is allowed
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        senderId: 101,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        nowMs: baseNow + 5_000,
      }),
    ).toBe(secretFromGuestA);

    // 5. Different host clipboard text (copied on macOS host) is allowed immediately
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: 'user-copied-on-macos-host',
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        nowMs: baseNow + 5_000,
      }),
    ).toBe('user-copied-on-macos-host');

    // 6. Even after 120s TTL elapses, non-userInitiated cross-profile auto-read remains blocked while SHA-256 matches
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        nowMs: baseNow + GUEST_CLIPBOARD_CROSS_PROFILE_TTL_MS + 1,
      }),
    ).toBe('');
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestAWrite,
        rawOptions: { userInitiated: true },
        nowMs: baseNow + GUEST_CLIPBOARD_CROSS_PROFILE_TTL_MS + 1,
      }),
    ).toBe(secretFromGuestA);

    // 7. Profile-scoped originKey blocks Guest A -> Guest B auto-relay even inside the SAME mainWindow senderId
    const profileAWrite = {
      sha256: hashClipboardTextSha256(secretFromGuestA),
      originKey: 'profile:prof-a',
      senderId: 101,
      at: baseNow,
    };
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        originKey: 'profile:prof-b',
        senderId: 101,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: profileAWrite,
        rawOptions: { userInitiated: false, profileId: 'prof-b' },
        nowMs: baseNow + 10_000,
      }),
    ).toBe('');
    // Explicit userInitiated paste into Profile B inside mainWindow succeeds
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        originKey: 'profile:prof-b',
        senderId: 101,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: profileAWrite,
        rawOptions: { userInitiated: true, profileId: 'prof-b' },
        nowMs: baseNow + 10_000,
      }),
    ).toBe(secretFromGuestA);
    // Same profile originKey auto-sync succeeds
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: secretFromGuestA,
        originKey: 'profile:prof-a',
        senderId: 303,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: profileAWrite,
        rawOptions: { userInitiated: false, profileId: 'prof-a' },
        nowMs: baseNow + 10_000,
      }),
    ).toBe(secretFromGuestA);
  });

  it('redacts sensitive host fields for popout PROFILES_LIST & RUNTIME_STATUS and pins popout will-navigate query params', () => {
    const rawProfile = makeRemoteVpsProfile('wss://vps-us.example.com:8443/tunnel');
    const sensitiveProfile: Profile = {
      ...rawProfile,
      notes: 'Private internal operator notes & recovery phrase',
      lastError: 'Internal host stack trace /Users/alice/.ssh/config',
      authorizedMounts: [
        {
          id: 'm1',
          hostPath: '/Users/alice/work/confidential-repo',
          guestAlias: 'repo',
          readOnly: false,
        },
      ],
      claudeAccount: {
        ...rawProfile.claudeAccount,
        email: 'operator@private.example.com',
        plan: 'Max 20x',
      },
    };

    const redactedProfile = redactProfileForPopout(sensitiveProfile);
    expect(() => ProfileSchema.parse(redactedProfile)).not.toThrow();
    expect(redactedProfile.id).toBe(sensitiveProfile.id);
    expect(redactedProfile.name).toBe(sensitiveProfile.name);
    expect(redactedProfile.authorizedMounts).toEqual([]);
    expect(redactedProfile.notes).toBe('');
    expect(redactedProfile.remoteVps).toBeNull();
    expect(redactedProfile.geo.resolvedExitIp).toBeNull();
    expect(redactedProfile.geo.resolvedAsn).toBeNull();
    expect(redactedProfile.proxy.targetId).toBeNull();
    expect(redactedProfile.lastError).toBeNull();
    expect(redactedProfile.claudeAccount.email).toBeNull();
    expect(redactedProfile.claudeAccount.plan).toBe('Max 20x');

    const fullStatus: RuntimeInstanceInfo = RuntimeInstanceInfoSchema.parse({
      profileId: sensitiveProfile.id,
      status: 'running',
      runtimeMode: 'local-container',
      activeSurfaces: ['claude-desktop'],
      vncEndpoint: 'vnc://127.0.0.1:5901',
      vncWsEndpoint: 'ws://127.0.0.1:6081/websockify',
      vncWsToken: 'ephemeral-ws-token-123',
      vncAuthPassword: 'vnc-pass-8ch',
      limaVmName: 'claudedeck-host-vm-1',
      claudeCodeLaunchCmd: 'limactl shell claudedeck-1 -- claude',
      codeSessionId: 'sess-1',
      tunnelConnected: true,
      appliedEnv: { HTTPS_PROXY: 'http://127.0.0.1:24100', SECRET_ENV: 'should-not-leak' },
      mountedPaths: [
        { guestPath: '/workspace/projects/repo', guestAlias: 'repo', readOnly: false },
      ],
      bundleDir: '/Users/alice/Library/Application Support/claudedeck-desktop/bundles/p1',
      startedAt: new Date().toISOString(),
    });

    expect(redactRuntimeStatusForPopout(null)).toBeNull();
    const redactedStatus = redactRuntimeStatusForPopout(fullStatus)!;
    expect(() => RuntimeInstanceInfoSchema.parse(redactedStatus)).not.toThrow();
    expect(redactedStatus.bundleDir).toBe('');
    expect(redactedStatus.limaVmName).toBeNull();
    expect(redactedStatus.claudeCodeLaunchCmd).toBeNull();
    expect(redactedStatus.codeSessionId).toBeNull();
    expect(redactedStatus.mountedPaths).toEqual([]);
    expect(redactedStatus.appliedEnv).toEqual({});
    expect(redactedStatus.vncEndpoint).toBe('vnc://127.0.0.1:5901');
    expect(redactedStatus.vncWsEndpoint).toBe('ws://127.0.0.1:6081/websockify');
    expect(redactedStatus.vncWsToken).toBe('ephemeral-ws-token-123');
    expect(redactedStatus.vncAuthPassword).toBe('vnc-pass-8ch');
    expect(redactedStatus.status).toBe('running');
    expect(redactedStatus.runtimeMode).toBe('local-container');
    expect(redactedStatus.profileId).toBe(sensitiveProfile.id);

    // Popout will-navigate query pinning (both file:// and dev http://127.0.0.1)
    const pid = sensitiveProfile.id;
    const indexPathname = '/Applications/Claude-VM.app/Contents/Resources/dist-renderer/index.html';
    expect(
      isAllowedPopoutNavigationUrl(
        `file://${indexPathname}?view=vnc-popout&profileId=${pid}`,
        pid,
        indexPathname,
        null,
      ),
    ).toBe(true);
    // Reject stripping query params to escape into main console view
    expect(
      isAllowedPopoutNavigationUrl(`file://${indexPathname}`, pid, indexPathname, null),
    ).toBe(false);
    // Reject switching to a different profileId
    expect(
      isAllowedPopoutNavigationUrl(
        `file://${indexPathname}?view=vnc-popout&profileId=${crypto.randomUUID()}`,
        pid,
        indexPathname,
        null,
      ),
    ).toBe(false);
    // Dev origin query pinning
    expect(
      isAllowedPopoutNavigationUrl(
        `http://127.0.0.1:5179/?view=vnc-popout&profileId=${pid}`,
        pid,
        indexPathname,
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedPopoutNavigationUrl(
        'http://127.0.0.1:5179/',
        pid,
        indexPathname,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);
    expect(
      isAllowedPopoutNavigationUrl(
        `https://evil.example/?view=vnc-popout&profileId=${pid}`,
        pid,
        indexPathname,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);

    // Windows case-insensitive full file:// pathname normalization (not just drive letter)
    const winAllowedPathname =
      '/C:/Users/Alice/AppData/Local/Programs/Claude-VM/resources/dist-renderer/index.html';
    expect(
      isAllowedPopoutNavigationUrl(
        `file:///c:/users/alice/appdata/local/programs/claude-vm/resources/dist-renderer/index.html?view=vnc-popout&profileId=${pid}`,
        pid,
        winAllowedPathname,
        null,
        'win32',
      ),
    ).toBe(true);
    expect(
      isAllowedPopoutNavigationUrl(
        `file:///c:/users/alice/appdata/local/programs/claude-vm/resources/dist-renderer/other.html?view=vnc-popout&profileId=${pid}`,
        pid,
        winAllowedPathname,
        null,
        'win32',
      ),
    ).toBe(false);
  });

  it('matches Content-Security-Policy meta tags regardless of attribute order or quote style via CSP_META_TAG_REGEX', () => {
    expect(
      CSP_META_TAG_REGEX.test(
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'" />',
      ),
    ).toBe(true);
    expect(
      CSP_META_TAG_REGEX.test(
        '<meta content="default-src \'self\'" http-equiv="Content-Security-Policy">',
      ),
    ).toBe(true);
    expect(
      CSP_META_TAG_REGEX.test(
        "<META id='csp-tag' content='default-src none' HTTP-EQUIV='content-security-policy'/>",
      ),
    ).toBe(true);
    expect(
      CSP_META_TAG_REGEX.test('<meta charset="utf-8" />'),
    ).toBe(false);
    expect(
      CSP_META_TAG_REGEX.test('<meta name="viewport" content="width=device-width" />'),
    ).toBe(false);
  });

  it('canonicalizes CRLF/CR/LF in hashClipboardTextSha256, pins translator-companion navigation URLs, and enforces translator-ipc sender isolation', async () => {
    const lfSecret = 'line-one\nline-two\nsecret-token';
    const crlfSecret = 'line-one\r\nline-two\r\nsecret-token';
    const crSecret = 'line-one\rline-two\rsecret-token';

    expect(hashClipboardTextSha256(crlfSecret)).toBe(hashClipboardTextSha256(lfSecret));
    expect(hashClipboardTextSha256(crSecret)).toBe(hashClipboardTextSha256(lfSecret));

    // Guest A writes LF text -> Guest B receives CRLF pasteboard text -> auto-relay MUST still be blocked!
    const guestALfWrite = {
      sha256: hashClipboardTextSha256(lfSecret),
      originKey: 'profile:prof-a',
      senderId: 101,
      at: 1_700_000_000_000,
    };
    expect(
      evaluateHostClipboardReadGuard({
        boundedText: crlfSecret,
        originKey: 'profile:prof-b',
        senderId: 202,
        hasFocusedWindow: true,
        isSmokeTest: false,
        lastGuestClipWrite: guestALfWrite,
        rawOptions: { userInitiated: false, profileId: 'prof-b' },
      }),
    ).toBe('');

    // Companion navigation URL pinning (?view=translator-companion&profileId=<id>)
    const pid = crypto.randomUUID();
    const indexPathname = '/Applications/Claude-VM.app/Contents/Resources/dist-renderer/index.html';
    expect(
      isAllowedCompanionNavigationUrl(
        `file://${indexPathname}?view=translator-companion&profileId=${pid}`,
        pid,
        indexPathname,
        null,
      ),
    ).toBe(true);
    expect(
      isAllowedCompanionNavigationUrl(
        `file://${indexPathname}?view=vnc-popout&profileId=${pid}`,
        pid,
        indexPathname,
        null,
      ),
    ).toBe(false);
    expect(
      isAllowedCompanionNavigationUrl(
        `file://${indexPathname}?view=translator-companion&profileId=${crypto.randomUUID()}`,
        pid,
        indexPathname,
        null,
      ),
    ).toBe(false);
    expect(
      isAllowedCompanionNavigationUrl(
        `http://127.0.0.1:5179/?view=translator-companion&profileId=${pid}`,
        pid,
        indexPathname,
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedCompanionNavigationUrl(
        `https://claude.ai/?view=translator-companion&profileId=${pid}`,
        pid,
        indexPathname,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);

    // translator-ipc sender isolation
    expect(isAllowedClaudeAiTranslatorOrigin('https://claude.ai/chats')).toBe(true);
    expect(isAllowedClaudeAiTranslatorOrigin('https://sub.claude.ai/chats')).toBe(true);
    expect(isAllowedClaudeAiTranslatorOrigin('https://notclaude.ai/chats')).toBe(false);

    const handlers = new Map<string, (...args: unknown[]) => unknown>();
    const fakeIpc: IpcMainHandleLike = {
      handle(channel, fn) {
        handlers.set(channel, fn as (...args: unknown[]) => unknown);
      },
    };
    const allowedFrame = { url: 'https://claude.ai/new' };
    let usedProfileId = '';
    registerIsolatedTranslatorIpcHandlers(
      {
        async getTranslationState() {
          throw new Error('not called in this check');
        },
        async translateText(input) {
          usedProfileId = input.profileId;
          return {
            text: 'hello',
            originalText: input.text,
            translated: true,
            skipped: false,
            protectedCount: 0,
            engine: 'google',
            direction: 'input',
            warnings: [],
          };
        },
        async pushIsolatedOutputStream(params) {
          return { profileId: params.profileId, blocks: [], updatedAt: new Date().toISOString() };
        },
      },
      {
        resolveIsolatedSenderFrame(frame) {
          return frame === allowedFrame ? { profileId: pid, currentUrl: 'https://claude.ai/new' } : null;
        },
      },
      fakeIpc,
    );

    const txHandler = handlers.get(ISOLATED_TRANSLATOR_CHANNELS.TRANSLATE_INPUT)!;
    await expect(txHandler({ senderFrame: {} }, { text: '你好' })).rejects.toThrow(
      /Rejected untrusted isolated translator/i,
    );
    const okRes = await txHandler(
      { senderFrame: allowedFrame },
      { profileId: crypto.randomUUID(), text: '你好' },
    );
    expect(usedProfileId).toBe(pid);
    expect(okRes).toEqual({ text: 'hello', translated: true, skipped: false });

    // Anti-detect focus preservation & externalCorePath redaction in index.ts
    const mainIndexSource = fs.readFileSync(path.resolve(__dirname, 'index.ts'), 'utf8');
    expect(mainIndexSource).toContain('companionWin.showInactive()');
    expect(mainIndexSource).toContain('existing.showInactive()');
    expect(mainIndexSource).not.toContain('existing.show()');
    expect(mainIndexSource).toContain('externalCorePath: null');
  });

  it('computes side-by-side VNC split workspace bounds within workArea for normal (1440x900) and maximizeWorkArea=true (1920x1055) screens', () => {
    const normalWorkArea = { x: 0, y: 0, width: 1440, height: 900 };
    const normalSplit = computeVncSplitWorkspaceBounds(normalWorkArea, false);

    expect(normalSplit.popoutBounds.x).toBe(8);
    expect(normalSplit.popoutBounds.y).toBe(8);
    expect(normalSplit.popoutBounds.width).toBeLessThan(normalWorkArea.width - 350);
    expect(normalSplit.companionBounds.width).toBeGreaterThanOrEqual(350);
    expect(normalSplit.companionBounds.width).toBeLessThanOrEqual(440);
    expect(normalSplit.companionBounds.x).toBe(
      normalSplit.popoutBounds.x + normalSplit.popoutBounds.width + 8,
    );
    expect(normalSplit.companionBounds.y).toBe(normalSplit.popoutBounds.y);
    expect(normalSplit.companionBounds.height).toBe(normalSplit.popoutBounds.height);
    expect(normalSplit.companionBounds.x + normalSplit.companionBounds.width).toBe(
      normalWorkArea.x + normalWorkArea.width - 8,
    );
    expect(normalSplit.companionBounds.x + normalSplit.companionBounds.width).toBeLessThanOrEqual(
      normalWorkArea.x + normalWorkArea.width,
    );

    const maxWorkArea = { x: 0, y: 25, width: 1920, height: 1055 };
    const maxSplit = computeVncSplitWorkspaceBounds(maxWorkArea, true);

    expect(maxSplit.popoutBounds.x).toBe(maxWorkArea.x);
    expect(maxSplit.popoutBounds.y).toBe(maxWorkArea.y);
    expect(maxSplit.popoutBounds.height).toBe(maxWorkArea.height);
    expect(maxSplit.companionBounds.height).toBe(maxWorkArea.height);
    expect(maxSplit.companionBounds.width).toBe(440);
    expect(maxSplit.popoutBounds.width).toBe(1920 - 440 - 8);
    expect(maxSplit.companionBounds.x).toBe(
      maxSplit.popoutBounds.x + maxSplit.popoutBounds.width + 8,
    );
    expect(maxSplit.companionBounds.x + maxSplit.companionBounds.width).toBe(
      maxWorkArea.x + maxWorkArea.width,
    );
  });

  it('sweeps pending superseded/deleted partition deletes before session init while preserving live profile epochs', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'claude-vm-csp-sweep-'));
    try {
      const userDataDir = path.join(tmpRoot, 'userData');
      const dataDir = path.join(userDataDir, 'claude-vm-data');
      const partitionsDir = path.join(userDataDir, 'Partitions');
      fs.mkdirSync(dataDir, { recursive: true });
      fs.mkdirSync(partitionsDir, { recursive: true });

      const liveProfileId = crypto.randomUUID();
      const deletedProfileId = crypto.randomUUID();

      const oldEpochDir = resolveProfilePartitionDirName(liveProfileId, 0);
      const liveEpochDir = resolveProfilePartitionDirName(liveProfileId, 2);
      const deletedDir = resolveProfilePartitionDirName(deletedProfileId, 0);

      for (const dirName of [oldEpochDir, liveEpochDir, deletedDir]) {
        fs.mkdirSync(path.join(partitionsDir, dirName), { recursive: true });
        fs.writeFileSync(path.join(partitionsDir, dirName, 'Cookies'), 'DATA', 'utf8');
      }

      fs.writeFileSync(
        path.join(dataDir, 'state.json'),
        JSON.stringify({
          version: 1,
          profiles: [{ id: liveProfileId, partitionEpoch: 2 }],
        }),
        'utf8',
      );

      enqueuePendingPartitionDeleteSync(userDataDir, oldEpochDir);
      enqueuePendingPartitionDeleteSync(userDataDir, liveEpochDir);
      enqueuePendingPartitionDeleteSync(userDataDir, deletedDir);

      const res = sweepPendingProfilePartitionsBeforeSessionInit(userDataDir, dataDir);
      expect(res.removed).toEqual([oldEpochDir, deletedDir]);
      expect(res.remaining).toEqual([liveEpochDir]);
      expect(fs.existsSync(path.join(partitionsDir, oldEpochDir))).toBe(false);
      expect(fs.existsSync(path.join(partitionsDir, deletedDir))).toBe(false);
      expect(fs.existsSync(path.join(partitionsDir, liveEpochDir))).toBe(true);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
