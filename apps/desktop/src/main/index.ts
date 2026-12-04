import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  BrowserWindow,
  app,
  dialog,
  ipcMain,
  safeStorage,
  session,
  type IpcMainInvokeEvent,
} from 'electron';
import {
  IPC_CHANNELS,
  type AddManualProxyInput,
  type CreateProfileInput,
  type ExportProfilesBackupInput,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type ListJailedMountDirInput,
  type OpenIsolatedWindowInput,
  type ReadJailedMountFileInput,
  type ResetIdentityMode,
  type SaveProxyChainInput,
  type UpdateProfileInput,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import { DeckService } from './deck-service.js';
import { IsolatedWindowManager } from './isolated-window-manager.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isSmokeTest = process.env.CLAUDEDECK_SMOKE_TEST === '1';

const rawEnvDataDir = process.env.CLAUDEDECK_DATA_DIR?.trim();
if (isSmokeTest && rawEnvDataDir) {
  app.setPath('userData', path.join(path.resolve(rawEnvDataDir), 'electron-user-data'));
}

let mainWindow: BrowserWindow | null = null;
let deckService: DeckService | null = null;
let shuttingDown = false;

function resolveTrustedDevRendererUrl(): { href: string; origin: string } | null {
  if (app.isPackaged || isSmokeTest) {
    return null;
  }
  const rawDevUrl = process.env.CLAUDEDECK_RENDERER_URL?.trim();
  if (!rawDevUrl) {
    return null;
  }
  try {
    const parsed = new URL(rawDevUrl);
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    ) {
      return { href: parsed.href, origin: parsed.origin };
    }
  } catch {
    // Fall back to local file:// bundle if malformed
  }
  return null;
}

function handleTrustedIpc<TArgs extends unknown[], TResult>(
  channel: string,
  handler: (event: IpcMainInvokeEvent, ...args: TArgs) => Promise<TResult> | TResult,
): void {
  ipcMain.handle(channel, (event: IpcMainInvokeEvent, ...rawArgs: unknown[]) => {
    if (
      !mainWindow ||
      mainWindow.isDestroyed() ||
      event.senderFrame !== mainWindow.webContents.mainFrame
    ) {
      throw new Error(`Rejected untrusted IPC invocation on channel "${channel}".`);
    }
    return handler(event, ...(rawArgs as TArgs));
  });
}

function registerIpcHandlers(service: DeckService): void {
  handleTrustedIpc(IPC_CHANNELS.PROFILES_LIST, () => service.listProfiles());
  handleTrustedIpc(IPC_CHANNELS.PROFILES_CREATE, (_e, input: CreateProfileInput) =>
    service.createProfile(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_UPDATE, (_e, input: UpdateProfileInput) =>
    service.updateProfile(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_DELETE, (_e, profileId: string) =>
    service.deleteProfile(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_CLONE, (_e, profileId: string, newName?: string) =>
    service.cloneProfile(profileId, newName),
  );
  handleTrustedIpc(
    IPC_CHANNELS.PROFILES_RESET_IDENTITY,
    (_e, profileId: string, mode: ResetIdentityMode) =>
      service.resetProfileIdentity(profileId, mode),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_PREVIEW_FINGERPRINT, () => service.previewFingerprint());
  handleTrustedIpc(
    IPC_CHANNELS.PROFILES_ADD_MOUNT,
    (_e, profileId: string, mount: { hostPath: string; guestAlias: string; readOnly?: boolean }) =>
      service.addAuthorizedMount(profileId, mount),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_REMOVE_MOUNT, (_e, profileId: string, mountId: string) =>
    service.removeAuthorizedMount(profileId, mountId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_PICK_DIRECTORY, () => service.pickProjectDirectory());

  handleTrustedIpc(IPC_CHANNELS.PROXIES_STATE, () => service.getProxiesState());
  handleTrustedIpc(IPC_CHANNELS.PROXIES_IMPORT_CONTENT, (_e, input: ImportProxyContentInput) =>
    service.importProxyContent(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_ADD_MANUAL, (_e, input: AddManualProxyInput) =>
    service.addManualProxy(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_DELETE_SOURCE, (_e, sourceId: string) =>
    service.deleteProxySource(sourceId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_SAVE_CHAIN, (_e, input: SaveProxyChainInput) =>
    service.saveProxyChain(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_DELETE_CHAIN, (_e, chainId: string) =>
    service.deleteProxyChain(chainId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_PROBE_LATENCY, (_e, nodeIds?: string[]) =>
    service.probeNodesLatency(nodeIds),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_VERIFY_PROFILE_EGRESS, (_e, profileId: string) =>
    service.verifyProfileEgress(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_DISCOVER_LOCAL, () =>
    service.discoverLocalProxyClients(),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_IMPORT_LOCAL_CLIENT, (_e, clientId: string) =>
    service.importLocalProxyClient(clientId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_MIHOMO_INSTALL_INFO, () =>
    service.getMihomoInstallInfo(),
  );

  handleTrustedIpc(IPC_CHANNELS.RUNTIME_START, (_e, profileId: string) =>
    service.startProfileRuntime(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_STOP, (_e, profileId: string) =>
    service.stopProfileRuntime(profileId),
  );
  handleTrustedIpc(
    IPC_CHANNELS.RUNTIME_OPEN_SURFACE,
    (_e, profileId: string, surface: WorkbenchSurface) =>
      service.openWorkbenchSurface(profileId, surface),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_STATUS, (_e, profileId: string) =>
    service.getRuntimeStatus(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_DIAGNOSTICS, (_e, profileId: string) =>
    service.getProfileDiagnostics(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_HOST_CAPABILITIES, () =>
    service.getHostRuntimeCapabilities(),
  );

  handleTrustedIpc(IPC_CHANNELS.WINDOW_OPEN_ISOLATED, (_e, input: OpenIsolatedWindowInput) =>
    service.openIsolatedWindow(input),
  );
  handleTrustedIpc(IPC_CHANNELS.WINDOW_CLOSE_ISOLATED, (_e, profileId: string) =>
    service.closeIsolatedWindow(profileId),
  );
  handleTrustedIpc(
    IPC_CHANNELS.WINDOW_TILE_SIDE_BY_SIDE,
    (_e, profileIds: [string, string]) => service.tileIsolatedWindows(profileIds),
  );
  handleTrustedIpc(IPC_CHANNELS.WINDOW_LIST_OPEN, () => service.listIsolatedWindows());

  handleTrustedIpc(IPC_CHANNELS.MOUNTS_LIST_DIR, (_e, input: ListJailedMountDirInput) =>
    service.listJailedMountDir(input),
  );
  handleTrustedIpc(IPC_CHANNELS.MOUNTS_READ_FILE, (_e, input: ReadJailedMountFileInput) =>
    service.readJailedMountFile(input),
  );

  handleTrustedIpc(IPC_CHANNELS.AUDIT_FLEET, () => service.runFleetIsolationAudit());
  handleTrustedIpc(IPC_CHANNELS.PROFILES_EXPORT_BACKUP, (_e, input: ExportProfilesBackupInput) =>
    service.exportProfilesBackup(input),
  );
  handleTrustedIpc(IPC_CHANNELS.PROFILES_IMPORT_BACKUP, (_e, input: ImportProfilesBackupInput) =>
    service.importProfilesBackup(input),
  );
}

function attachSmokeTestHarness(win: BrowserWindow, service: DeckService): void {
  let settled = false;

  const failSmoke = (reason: string): void => {
    if (settled) {
      return;
    }
    settled = true;
    process.stderr.write(`CLAUDEDECK_SMOKE_FAIL ${reason}\n`);
    void service
      .shutdown()
      .catch(() => undefined)
      .finally(() => {
        app.exit(1);
      });
  };

  win.webContents.on('console-message', (details, deprecatedLevel, deprecatedMessage) => {
    const isError =
      details.level === 'error' ||
      (typeof deprecatedLevel === 'number' && deprecatedLevel >= 3);
    if (isError) {
      const msg = details.message || deprecatedMessage || 'Unknown renderer console error';
      failSmoke(`Renderer console error: ${msg}`);
    }
  });

  win.webContents.on('render-process-gone', (_event, details) => {
    failSmoke(`Renderer process gone: reason=${details.reason} exitCode=${details.exitCode}`);
  });

  win.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL) => {
    failSmoke(
      `Renderer failed to load "${validatedURL}": (${errorCode}) ${errorDescription}`,
    );
  });

  win.webContents.once('did-finish-load', () => {
    if (settled || win.isDestroyed()) {
      return;
    }

    const smokeScript = `(async () => {
      const waitForRootReady = async (timeoutMs) => {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
          const text = document.getElementById('root')?.textContent ?? '';
          if (text.includes('ClaudeDeck')) {
            return true;
          }
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        return (document.getElementById('root')?.textContent ?? '').includes('ClaudeDeck');
      };

      const rootRendered = await waitForRootReady(5000);
      const bridge = window.claudedeck;
      const bridgeReady =
        typeof bridge === 'object' &&
        bridge !== null &&
        typeof bridge.runFleetIsolationAudit === 'function' &&
        typeof bridge.openIsolatedWindow === 'function' &&
        typeof bridge.discoverLocalProxyClients === 'function' &&
        typeof bridge.importLocalProxyClient === 'function' &&
        typeof bridge.getMihomoInstallInfo === 'function' &&
        typeof bridge.getHostRuntimeCapabilities === 'function' &&
        typeof bridge.closeIsolatedWindow === 'function' &&
        typeof bridge.tileIsolatedWindows === 'function' &&
        typeof bridge.listIsolatedWindows === 'function' &&
        typeof bridge.listJailedMountDir === 'function' &&
        typeof bridge.readJailedMountFile === 'function' &&
        typeof bridge.exportProfilesBackup === 'function' &&
        typeof bridge.importProfilesBackup === 'function';

      const sandboxIsolated =
        typeof window.require === 'undefined' && typeof window.process === 'undefined';

      const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
      const cspPresent = cspMeta !== null;

      if (!bridgeReady) {
        throw new Error('Smoke assertion failed: window.claudedeck bridge methods missing.');
      }
      if (!sandboxIsolated) {
        throw new Error('Smoke assertion failed: window.require or window.process is exposed.');
      }
      if (!cspPresent) {
        throw new Error('Smoke assertion failed: Content-Security-Policy meta tag missing.');
      }
      if (!rootRendered) {
        throw new Error('Smoke assertion failed: #root did not render "ClaudeDeck" within 5000ms.');
      }

      const [profiles, audit, capabilities, mihomoInfo] = await Promise.all([
        bridge.listProfiles(),
        bridge.runFleetIsolationAudit(),
        bridge.getHostRuntimeCapabilities(),
        bridge.getMihomoInstallInfo(),
      ]);

      if (!Array.isArray(profiles)) {
        throw new Error('Smoke assertion failed: listProfiles() did not return an array.');
      }
      if (typeof audit?.scorePercent !== 'number' || typeof audit?.totalProfiles !== 'number') {
        throw new Error('Smoke assertion failed: runFleetIsolationAudit() returned invalid report.');
      }
      if (typeof capabilities?.platform !== 'string' || typeof capabilities?.recommendedMode !== 'string') {
        throw new Error('Smoke assertion failed: getHostRuntimeCapabilities() returned invalid payload.');
      }
      if (typeof mihomoInfo?.recommendedAssetName !== 'string' || typeof mihomoInfo?.installed !== 'boolean') {
        throw new Error('Smoke assertion failed: getMihomoInstallInfo() returned invalid payload.');
      }

      return {
        ok: true,
        checks: {
          bridgeReady,
          sandboxIsolated,
          cspPresent,
          rootRendered,
        },
        bridgeMethodCount: Object.keys(bridge).length,
        profilesCount: profiles.length,
        fleetAudit: {
          totalProfiles: audit.totalProfiles,
          scorePercent: audit.scorePercent,
        },
        hostCapabilities: {
          platform: capabilities.platform,
          arch: capabilities.arch,
          recommendedMode: capabilities.recommendedMode,
          supportsNativeIsolatedWindow: capabilities.supportsNativeIsolatedWindow,
        },
        mihomoInstall: {
          installed: mihomoInfo.installed,
          platform: mihomoInfo.platform,
          arch: mihomoInfo.arch,
          recommendedAssetName: mihomoInfo.recommendedAssetName,
        },
      };
    })()`;

    void win.webContents
      .executeJavaScript(smokeScript, true)
      .then(async (result: unknown) => {
        if (settled) {
          return;
        }
        settled = true;
        await service.shutdown().catch(() => undefined);
        process.stdout.write(`CLAUDEDECK_SMOKE_OK ${JSON.stringify(result)}\n`);
        app.exit(0);
      })
      .catch((err: unknown) => {
        const message = err instanceof Error ? err.message : String(err);
        failSmoke(message);
      });
  });
}

function createMainWindow(options?: {
  show?: boolean;
  smokeService?: DeckService;
}): BrowserWindow {
  const preloadPath = path.resolve(__dirname, '..', 'preload', 'index.cjs');
  const indexHtmlPath = path.resolve(__dirname, '..', '..', 'dist-renderer', 'index.html');
  const allowedIndexFileHref = pathToFileURL(indexHtmlPath).href;
  const trustedDev = resolveTrustedDevRendererUrl();
  const allowedDevOrigin = trustedDev?.origin ?? null;

  const win = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    show: options?.show ?? true,
    backgroundColor: '#0b0f17',
    title: 'ClaudeDeck — Isolated Profile & Proxy Workbench',
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      spellcheck: false,
    },
  });

  // Block untrusted external window openings & top-level navigations
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (event, targetUrl) => {
    try {
      if (allowedDevOrigin) {
        if (new URL(targetUrl).origin === allowedDevOrigin) {
          return;
        }
      } else if (targetUrl === allowedIndexFileHref) {
        return;
      }
    } catch {
      // Malformed targetUrl -> block below
    }
    event.preventDefault();
  });

  if (options?.smokeService) {
    attachSmokeTestHarness(win, options.smokeService);
  }

  if (trustedDev) {
    void win.loadURL(trustedDev.href);
  } else {
    void win.loadFile(indexHtmlPath);
  }

  win.on('closed', () => {
    if (mainWindow === win) {
      mainWindow = null;
    }
  });

  return win;
}

void app.whenReady().then(() => {
  if (isSmokeTest && process.platform === 'darwin') {
    app.dock?.hide();
  }

  // Enforce strict Content-Security-Policy on non-dev renderer responses
  if (!resolveTrustedDevRendererUrl()) {
    session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
      callback({
        responseHeaders: {
          ...details.responseHeaders,
          'Content-Security-Policy': [
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws://127.0.0.1:* wss:; object-src 'none'; base-uri 'self';",
          ],
        },
      });
    });
  }

  const dataDir = rawEnvDataDir
    ? path.resolve(rawEnvDataDir)
    : path.join(app.getPath('userData'), 'claudedeck-data');

  const isolatedWindowManager = new IsolatedWindowManager({
    preloadPath: path.resolve(__dirname, '..', 'preload', 'isolated-window.cjs'),
  });

  deckService = new DeckService({
    dataDir,
    safeStorage: isSmokeTest ? null : safeStorage,
    isolatedWindowManager,
    directoryPicker: async () => {
      const result = mainWindow
        ? await dialog.showOpenDialog(mainWindow, {
            title: 'Select Authorized Project Folder (Mounted to /workspace/projects/<alias>)',
            properties: ['openDirectory', 'dontAddToRecent'],
          })
        : await dialog.showOpenDialog({
            title: 'Select Authorized Project Folder (Mounted to /workspace/projects/<alias>)',
            properties: ['openDirectory', 'dontAddToRecent'],
          });
      if (result.canceled || result.filePaths.length === 0) {
        return null;
      }
      return result.filePaths[0] ?? null;
    },
  });

  registerIpcHandlers(deckService);
  mainWindow = createMainWindow({
    show: !isSmokeTest,
    smokeService: isSmokeTest ? deckService : undefined,
  });

  app.on('activate', () => {
    if (!isSmokeTest && (!mainWindow || mainWindow.isDestroyed())) {
      mainWindow = createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('before-quit', (event) => {
  if (shuttingDown || !deckService) {
    return;
  }
  event.preventDefault();
  shuttingDown = true;
  void deckService
    .shutdown()
    .catch(() => undefined)
    .finally(() => {
      app.exit(0);
    });
});
