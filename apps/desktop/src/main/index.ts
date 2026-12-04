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
  type ImportProxyContentInput,
  type ResetIdentityMode,
  type SaveProxyChainInput,
  type UpdateProfileInput,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import { DeckService } from './deck-service.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

let mainWindow: BrowserWindow | null = null;
let deckService: DeckService | null = null;
let shuttingDown = false;

function resolveTrustedDevRendererUrl(): { href: string; origin: string } | null {
  if (app.isPackaged) {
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
}

function createMainWindow(): BrowserWindow {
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
  // Enforce strict Content-Security-Policy on non-dev renderer responses
  if (!resolveTrustedDevRendererUrl()) {
    session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
      callback({
        responseHeaders: {
          ...details.responseHeaders,
          'Content-Security-Policy': [
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self';",
          ],
        },
      });
    });
  }

  const dataDir = path.join(app.getPath('userData'), 'claudedeck-data');
  deckService = new DeckService({
    dataDir,
    safeStorage,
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
  mainWindow = createMainWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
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
  void deckService.shutdown().finally(() => {
    app.exit(0);
  });
});
