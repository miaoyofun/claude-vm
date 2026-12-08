import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  BrowserWindow,
  Menu,
  app,
  clipboard,
  dialog,
  ipcMain,
  nativeImage,
  nativeTheme,
  net as electronNet,
  safeStorage,
  screen,
  session,
  shell,
  type BaseWindow,
  type IpcMainInvokeEvent,
  type MenuItemConstructorOptions,
} from 'electron';
import {
  CheckAppUpdatesInputSchema,
  ExportTranslationHistoryInputSchema,
  GetGuestPackageInfoInputSchema,
  HandoffAccountSessionInputSchema,
  HostClipboardImageResultSchema,
  IPC_CHANNELS,
  InstallAppUpdateInputSchema,
  ListGuestFilesInputSchema,
  ManageEgressWatchdogInputSchema,
  ManageProfileSnapshotsInputSchema,
  PasteVncImageInputSchema,
  ProvisionRemoteVpsInputSchema,
  PullGuestFileInputSchema,
  RefreshProxySourceInputSchema,
  TranslateTextInputSchema,
  UpdateProxySourceInputSchema,
  UpgradeGuestPackagesInputSchema,
  VerifyAllProfilesEgressInputSchema,
  VncTranslatorControlCommandSchema,
  type AddManualProxyInput,
  type CreateProfileInput,
  type DispatchAccountInput,
  type DropVncFilesInput,
  type EmbeddedBrowserStateSnapshot,
  type ExportProfilesBackupInput,
  type GuestTerminalOutputEvent,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type InstallLimaInput,
  type InstallMihomoInput,
  type ListJailedMountDirInput,
  type ManageEmbeddedBrowserInput,
  type ManageGuestTerminalInput,
  type OpenIsolatedWindowInput,
  type PrepareBaseVmInput,
  type PruneCachesInput,
  type ReadJailedMountFileInput,
  type ResetIdentityMode,
  type SaveProxyChainInput,
  type UpdateClaudeAccountMetaInput,
  type UpdateProfileInput,
  type UpdateTranslationSettingsInput,
  type VncTranslatorControlCommand,
  type VncTranslatorControlResult,
  type WorkbenchNavigationEvent,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import {
  CSP_META_TAG_REGEX,
  buildMainConsoleCsp,
  evaluateHostClipboardReadGuard,
  extractAllowedRemoteWssOrigins,
  hashClipboardTextSha256,
  isAllowedCompanionNavigationUrl,
  isAllowedMainConsoleRequestUrl,
  isAllowedPopoutNavigationUrl,
  redactProfileForPopout,
  redactRuntimeStatusForPopout,
  type GuestClipboardWriteRecord,
} from './csp.js';
import { DeckService } from './deck-service.js';
import { EmbeddedBrowserManager } from './embedded-browser-manager.js';
import {
  IsolatedWindowManager,
  resolveProfilePartitionDirName,
  sweepPendingPartitionDeletesSync,
} from './isolated-window-manager.js';
import { filterLegacySecretsEnvelopeForDarwin } from './secret-vault.js';
import {
  registerIsolatedTranslatorIpcHandlers,
  toIsolatedTranslatorResolver,
  type CompanionWindowBounds,
  type CompanionWindowCreateParams,
  type IsolatedTranslatorWindowResolver,
} from './translator-ipc.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_DISPLAY_NAME = 'Claude-VM';
const WIN_ICON_PATH = path.resolve(__dirname, '..', '..', 'assets', 'icon.ico');
const PNG_ICON_PATH = path.resolve(__dirname, '..', '..', 'assets', 'icon.png');
const APP_ICON_PATH =
  process.platform === 'win32' && fs.existsSync(WIN_ICON_PATH) ? WIN_ICON_PATH : PNG_ICON_PATH;
// Pin Electron's internal app name & userData directory cleanly to `Claude-VM`.
// On macOS, SecretVault uses local `0o600` AES-256-GCM encryption instead of macOS Keychain
// `safeStorage` so distributed ad-hoc signed `.dmg` builds never trigger Keychain password prompts.
const isElectronRuntime =
  Boolean(process.versions.electron) && typeof app?.setName === 'function';
if (isElectronRuntime) {
  app.setName('Claude-VM');
  if (process.platform === 'win32') {
    app.setAppUserModelId('com.claudevm.desktop');
  }
  if (typeof app.commandLine?.appendSwitch === 'function') {
    app.commandLine.appendSwitch('disable-quic');
  }
}
const isPackagedBuild =
  Boolean(app?.isPackaged) || (Boolean(process.versions.electron) && !process.defaultApp);
const isSmokeTest = !isPackagedBuild && process.env.CLAUDEDECK_SMOKE_TEST === '1';

interface SmokeLocalProxyConfig {
  proxyPort: number;
  geoIpUrl: string;
}

function resolveSmokeLocalProxyConfig(): SmokeLocalProxyConfig | null {
  if (!isSmokeTest) {
    return null;
  }
  const rawPort = process.env.CLAUDEDECK_SMOKE_PROXY_PORT?.trim();
  const rawGeoIpUrl = process.env.CLAUDEDECK_SMOKE_GEOIP_URL?.trim();
  if (!rawPort || !rawGeoIpUrl) {
    return null;
  }
  const proxyPort = Number.parseInt(rawPort, 10);
  if (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) {
    throw new Error(`Invalid CLAUDEDECK_SMOKE_PROXY_PORT: "${rawPort}"`);
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawGeoIpUrl);
  } catch {
    throw new Error(`Invalid CLAUDEDECK_SMOKE_GEOIP_URL: "${rawGeoIpUrl}"`);
  }
  if (parsedUrl.protocol !== 'http:' || parsedUrl.hostname !== '127.0.0.1') {
    throw new Error(
      `CLAUDEDECK_SMOKE_GEOIP_URL must point to local http://127.0.0.1:<port>/..., got "${rawGeoIpUrl}".`,
    );
  }
  return { proxyPort, geoIpUrl: parsedUrl.href };
}

const rawEnvDataDir = !isPackagedBuild
  ? process.env.CLAUDE_VM_DATA_DIR?.trim() || process.env.CLAUDEDECK_DATA_DIR?.trim() || undefined
  : undefined;

if (isElectronRuntime) {
  if (isSmokeTest) {
    if (!rawEnvDataDir) {
      process.stderr.write(
        'CLAUDEDECK_SMOKE_FAIL CLAUDEDECK_DATA_DIR must be explicitly set when CLAUDEDECK_SMOKE_TEST=1.\n',
      );
      app.exit(1);
      throw new Error('CLAUDEDECK_DATA_DIR must be explicitly set when CLAUDEDECK_SMOKE_TEST=1.');
    }
    app.setPath('userData', path.join(path.resolve(rawEnvDataDir), 'electron-user-data'));
  } else {
    const canonicalUserData = path.join(app.getPath('appData'), 'Claude-VM');
    if (app.getPath('userData') !== canonicalUserData) {
      app.setPath('userData', canonicalUserData);
    }
  }
}

function migrateLegacyDesktopDataIfNeeded(targetDataDir: string): void {
  const targetStatePath = path.join(targetDataDir, 'state.json');
  if (fs.existsSync(targetStatePath)) {
    return;
  }
  const legacyDataDir = path.join(app.getPath('appData'), 'claudedeck-desktop', 'claudedeck-data');
  const legacyStatePath = path.join(legacyDataDir, 'state.json');
  if (!fs.existsSync(legacyStatePath)) {
    return;
  }
  try {
    fs.mkdirSync(targetDataDir, { recursive: true, mode: 0o700 });
    for (const fileName of ['state.json', 'state.json.bak', '.vault.key', 'secrets.enc.json']) {
      const src = path.join(legacyDataDir, fileName);
      const dst = path.join(targetDataDir, fileName);
      if (fs.existsSync(src) && !fs.existsSync(dst)) {
        const stat = fs.lstatSync(src);
        if (stat.isFile()) {
          if (fileName === 'secrets.enc.json' && process.platform === 'darwin') {
            try {
              const rawSecrets = fs.readFileSync(src, 'utf8');
              const filteredSecrets = filterLegacySecretsEnvelopeForDarwin(rawSecrets);
              fs.writeFileSync(dst, filteredSecrets, { encoding: 'utf8', mode: 0o600 });
              fs.chmodSync(dst, 0o600);
            } catch {
              // Skip unreadable or malformed legacy secrets envelope on darwin
            }
          } else {
            fs.copyFileSync(src, dst);
            fs.chmodSync(dst, 0o600);
          }
        }
      }
    }
    const legacyMihomoDir = path.join(legacyDataDir, 'mihomo');
    const targetMihomoDir = path.join(targetDataDir, 'mihomo');
    if (fs.existsSync(legacyMihomoDir) && !fs.existsSync(targetMihomoDir)) {
      fs.cpSync(legacyMihomoDir, targetMihomoDir, { recursive: true });
    }
  } catch {
    // Best-effort non-fatal migration from legacy claudedeck-desktop directory
  }
}

export function sweepPendingProfilePartitionsBeforeSessionInit(
  userDataDir: string,
  dataDir: string,
): { removed: string[]; remaining: string[] } {
  const candidates = [
    path.join(dataDir, 'state.json'),
    path.join(dataDir, 'state.json.bak'),
    path.join(dataDir, 'deck-state.json'),
  ];
  let sawAnyStateFile = false;
  let parsedState: { profiles?: unknown } | null = null;

  for (const candidatePath of candidates) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(candidatePath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      continue;
    }
    sawAnyStateFile = true;
    try {
      const raw = fs.readFileSync(candidatePath, 'utf8');
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        parsedState = parsed as { profiles?: unknown };
        break;
      }
    } catch {
      // Try next fallback state file
    }
  }

  // If state files exist on disk but none could be parsed safely, defer sweeping until state recovers.
  if (sawAnyStateFile && parsedState === null) {
    return { removed: [], remaining: [] };
  }

  const livePartitionNames = new Set<string>();
  if (parsedState && Array.isArray(parsedState.profiles)) {
    for (const rawProfile of parsedState.profiles) {
      if (!rawProfile || typeof rawProfile !== 'object' || Array.isArray(rawProfile)) {
        continue;
      }
      const id = (rawProfile as { id?: unknown }).id;
      const partitionEpoch = (rawProfile as { partitionEpoch?: unknown }).partitionEpoch;
      if (typeof id === 'string' && id.trim().length > 0) {
        livePartitionNames.add(
          resolveProfilePartitionDirName(
            id.trim(),
            typeof partitionEpoch === 'number' ? partitionEpoch : 0,
          ),
        );
      }
    }
  }

  try {
    return sweepPendingPartitionDeletesSync(userDataDir, livePartitionNames);
  } catch {
    return { removed: [], remaining: [] };
  }
}

const STATE_CHANGED_EVENT_CHANNEL = 'claudedeck:event:state-changed';
const VNC_CONTROL_EVENT_CHANNEL = 'claudedeck:event:vnc-control';
const EMBEDDED_BROWSER_STATE_EVENT_CHANNEL = 'claudedeck:event:embedded-browser-state';
const WORKBENCH_NAVIGATE_EVENT_CHANNEL = 'claudedeck:event:workbench-navigate';
const GUEST_TERMINAL_EVENT_CHANNEL = 'claudedeck:event:guest-terminal';

let mainWindow: BrowserWindow | null = null;
let mainWindowAllowedWssOrigins = new Set<string>();
const vncPopoutWindows = new Map<string, BrowserWindow>();
const translatorCompanionWindows = new Map<string, BrowserWindow>();
const syncingPopoutWindows = new WeakSet<BrowserWindow>();
const pendingPopoutOpens = new Map<string, Promise<{ opened: boolean }>>();
const cancelledPendingPopoutIds = new Set<string>();
let deckService: DeckService | null = null;
let activeIsolatedWindowManager: IsolatedWindowManager | null = null;
let activeEmbeddedBrowserManager: EmbeddedBrowserManager | null = null;
let shuttingDown = false;
let shutdownPromise: Promise<void> | null = null;

export async function awaitBoundedShutdownPromise(
  inFlight: Promise<void>,
  timeoutMs = 10_000,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    await Promise.race([
      inFlight.catch(() => undefined),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

export function computeVncSplitWorkspaceBounds(
  workArea: { x: number; y: number; width: number; height: number },
  maximizeWorkArea = false,
): { popoutBounds: CompanionWindowBounds; companionBounds: CompanionWindowBounds } {
  const gap = 8;
  const marginX = maximizeWorkArea ? 0 : workArea.width >= 1600 ? 16 : 8;
  const marginY = maximizeWorkArea ? 0 : workArea.height >= 960 ? 14 : 8;
  const usableW = Math.max(920, workArea.width - marginX * 2);
  const companionWidth = Math.min(440, Math.max(350, Math.round(usableW * 0.27)));
  const popoutWidth = Math.max(560, usableW - companionWidth - gap);
  const usableH = Math.max(520, workArea.height - marginY * 2);
  const sharedHeight = maximizeWorkArea ? usableH : Math.min(usableH, 1080);
  const x = workArea.x + marginX;
  const y = workArea.y + Math.max(0, Math.floor((workArea.height - sharedHeight) / 2));
  return {
    popoutBounds: { x, y, width: popoutWidth, height: sharedHeight },
    companionBounds: {
      x: x + popoutWidth + gap,
      y,
      width: companionWidth,
      height: sharedHeight,
    },
  };
}

function resolveCurrentAppBundlePath(): string {
  if (process.platform === 'darwin') {
    let cursor = path.resolve(process.execPath);
    for (let depth = 0; depth < 6; depth += 1) {
      if (cursor.toLowerCase().endsWith('.app')) {
        return cursor;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        break;
      }
      cursor = parent;
    }
  }
  if (isPackagedBuild && process.resourcesPath) {
    return path.dirname(path.resolve(process.resourcesPath));
  }
  return app.getAppPath();
}

function scheduleMainWindowMetaCspRefreshIfNeeded(): void {
  if (isSmokeTest || resolveTrustedDevRendererUrl() || !deckService) {
    return;
  }
  const latestOrigins = extractAllowedRemoteWssOrigins(deckService.store.getState().profiles);
  const addedNewRemoteOrigin = Array.from(latestOrigins).some(
    (origin) => !mainWindowAllowedWssOrigins.has(origin),
  );
  mainWindowAllowedWssOrigins = latestOrigins;
  if (!addedNewRemoteOrigin) {
    return;
  }
  setImmediate(() => {
    if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
      mainWindow.webContents.reload();
    }
  });
}

function broadcastStateChanged(reason: string): void {
  scheduleMainWindowMetaCspRefreshIfNeeded();
  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
    mainWindow.webContents.send(STATE_CHANGED_EVENT_CHANNEL, { reason });
  }
  for (const [, popoutWin] of vncPopoutWindows.entries()) {
    if (!popoutWin.isDestroyed() && !popoutWin.webContents.isDestroyed()) {
      popoutWin.webContents.send(STATE_CHANGED_EVENT_CHANNEL, { reason });
    }
  }
  for (const [, companionWin] of translatorCompanionWindows.entries()) {
    if (!companionWin.isDestroyed() && !companionWin.webContents.isDestroyed()) {
      companionWin.webContents.send(STATE_CHANGED_EVENT_CHANNEL, { reason });
    }
  }
}

function broadcastEmbeddedBrowserState(snapshot: EmbeddedBrowserStateSnapshot): void {
  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
    mainWindow.webContents.send(EMBEDDED_BROWSER_STATE_EVENT_CHANNEL, snapshot);
  }
}

function broadcastWorkbenchNavigate(event: WorkbenchNavigationEvent): void {
  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
    mainWindow.webContents.send(WORKBENCH_NAVIGATE_EVENT_CHANNEL, event);
  }
}

function broadcastGuestTerminalEvent(event: GuestTerminalOutputEvent): void {
  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
    mainWindow.webContents.send(GUEST_TERMINAL_EVENT_CHANNEL, event);
  }
}

function isSenderBrowserWindowFocused(event: IpcMainInvokeEvent): boolean {
  if (!event.sender || event.sender.isDestroyed()) {
    return false;
  }
  const senderWin = BrowserWindow.fromWebContents(event.sender);
  if (!senderWin || senderWin.isDestroyed()) {
    return false;
  }
  if (
    senderWin !== mainWindow &&
    !isVncPopoutWindow(senderWin) &&
    !isTranslatorCompanionWindow(senderWin)
  ) {
    return false;
  }
  return senderWin.isFocused();
}

function isVncPopoutWindow(win: BrowserWindow): boolean {
  for (const popout of vncPopoutWindows.values()) {
    if (popout === win && !popout.isDestroyed()) {
      return true;
    }
  }
  return false;
}

function isTranslatorCompanionWindow(win: BrowserWindow): boolean {
  for (const companion of translatorCompanionWindows.values()) {
    if (companion === win && !companion.isDestroyed()) {
      return true;
    }
  }
  return false;
}

function isTrustedConsoleOrPopoutFrame(frame: IpcMainInvokeEvent['senderFrame']): boolean {
  if (!frame) return false;
  if (mainWindow && !mainWindow.isDestroyed() && frame === mainWindow.webContents.mainFrame) {
    return true;
  }
  return getAuxiliaryProfileIdForFrame(frame) !== null;
}

function getPopoutProfileIdForFrame(
  frame: IpcMainInvokeEvent['senderFrame'],
): string | null {
  if (!frame) return null;
  for (const [profileId, win] of vncPopoutWindows.entries()) {
    if (!win.isDestroyed() && win.webContents.mainFrame === frame) {
      return profileId;
    }
  }
  return null;
}

function getAuxiliaryProfileIdForFrame(
  frame: IpcMainInvokeEvent['senderFrame'],
): string | null {
  const popoutProfileId = getPopoutProfileIdForFrame(frame);
  if (popoutProfileId) {
    return popoutProfileId;
  }
  if (!frame) return null;
  for (const [profileId, win] of translatorCompanionWindows.entries()) {
    if (!win.isDestroyed() && win.webContents.mainFrame === frame) {
      return profileId;
    }
  }
  return null;
}

function getPopoutProfileIdForWebContentsId(webContentsId?: number): string | null {
  if (typeof webContentsId !== 'number') return null;
  for (const [profileId, win] of vncPopoutWindows.entries()) {
    if (
      !win.isDestroyed() &&
      !win.webContents.isDestroyed() &&
      win.webContents.id === webContentsId
    ) {
      return profileId;
    }
  }
  return null;
}

function getAuxiliaryProfileIdForWebContentsId(webContentsId?: number): string | null {
  const popoutId = getPopoutProfileIdForWebContentsId(webContentsId);
  if (popoutId) {
    return popoutId;
  }
  if (typeof webContentsId !== 'number') return null;
  for (const [profileId, win] of translatorCompanionWindows.entries()) {
    if (
      !win.isDestroyed() &&
      !win.webContents.isDestroyed() &&
      win.webContents.id === webContentsId
    ) {
      return profileId;
    }
  }
  return null;
}

function resolveClipboardOriginKey(event: IpcMainInvokeEvent, rawOptions?: unknown): string {
  const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
  if (auxProfileId) {
    return `profile:${auxProfileId}`;
  }
  if (
    mainWindow &&
    !mainWindow.isDestroyed() &&
    event.senderFrame === mainWindow.webContents.mainFrame
  ) {
    const rawProfileId =
      typeof rawOptions === 'object' && rawOptions !== null && !Array.isArray(rawOptions)
        ? (rawOptions as { profileId?: unknown }).profileId
        : undefined;
    if (typeof rawProfileId === 'string') {
      const trimmed = rawProfileId.trim();
      if (trimmed.length > 0 && trimmed.length <= 128) {
        return `profile:${trimmed}`;
      }
    }
  }
  return `wc:${event.sender.id}`;
}

export function closeVncPopoutWindowForProfile(profileId: string): void {
  if (pendingPopoutOpens.has(profileId)) {
    cancelledPendingPopoutIds.add(profileId);
  }
  const existing = vncPopoutWindows.get(profileId);
  if (existing && !existing.isDestroyed()) {
    existing.close();
  }
  vncPopoutWindows.delete(profileId);
}

export function closeTranslatorCompanionWindowForProfile(profileId: string): void {
  const existing = translatorCompanionWindows.get(profileId);
  if (existing && !existing.isDestroyed()) {
    existing.close();
  }
  translatorCompanionWindows.delete(profileId);
}

function closeAllVncPopoutWindows(): void {
  for (const profileId of pendingPopoutOpens.keys()) {
    cancelledPendingPopoutIds.add(profileId);
  }
  for (const [, win] of vncPopoutWindows.entries()) {
    if (!win.isDestroyed()) {
      win.close();
    }
  }
  vncPopoutWindows.clear();
}

function closeAllTranslatorCompanionWindows(): void {
  for (const [, win] of translatorCompanionWindows.entries()) {
    if (!win.isDestroyed()) {
      win.close();
    }
  }
  translatorCompanionWindows.clear();
}

let hasSingleInstanceLock = isElectronRuntime;
if (isElectronRuntime && !isSmokeTest) {
  hasSingleInstanceLock = app.requestSingleInstanceLock();
  if (!hasSingleInstanceLock) {
    app.quit();
  } else {
    app.on('second-instance', () => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        if (mainWindow.isMinimized()) {
          mainWindow.restore();
        }
        mainWindow.focus();
      }
    });
  }
}

function resolveTrustedDevRendererUrl(): { href: string; origin: string } | null {
  if (isPackagedBuild || isSmokeTest) {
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

function registerIpcHandlers(
  service: DeckService,
  isolatedResolver?: IsolatedTranslatorWindowResolver,
): void {
  ipcMain.handle(IPC_CHANNELS.PROFILES_LIST, async (event: IpcMainInvokeEvent) => {
    if (
      mainWindow &&
      !mainWindow.isDestroyed() &&
      event.senderFrame === mainWindow.webContents.mainFrame
    ) {
      return service.listProfiles();
    }
    const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
    if (auxProfileId) {
      const all = await service.listProfiles();
      return all
        .filter((p) => p.id === auxProfileId)
        .map((p) => redactProfileForPopout(p));
    }
    throw new Error(`Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.PROFILES_LIST}".`);
  });
  handleTrustedIpc(IPC_CHANNELS.PROFILES_CREATE, async (_e, input: CreateProfileInput) => {
    const created = await service.createProfile(input);
    scheduleMainWindowMetaCspRefreshIfNeeded();
    return created;
  });
  handleTrustedIpc(IPC_CHANNELS.PROFILES_UPDATE, async (_e, input: UpdateProfileInput) => {
    const updated = await service.updateProfile(input);
    scheduleMainWindowMetaCspRefreshIfNeeded();
    return updated;
  });
  handleTrustedIpc(IPC_CHANNELS.PROFILES_DELETE, async (_e, profileId: string) => {
    closeVncPopoutWindowForProfile(profileId);
    closeTranslatorCompanionWindowForProfile(profileId);
    await service.deleteProfile(profileId);
    scheduleMainWindowMetaCspRefreshIfNeeded();
  });
  handleTrustedIpc(
    IPC_CHANNELS.PROFILES_CLONE,
    async (_e, profileId: string, newName?: string) => {
      const cloned = await service.cloneProfile(profileId, newName);
      scheduleMainWindowMetaCspRefreshIfNeeded();
      return cloned;
    },
  );
  handleTrustedIpc(
    IPC_CHANNELS.PROFILES_RESET_IDENTITY,
    async (_e, profileId: string, mode: ResetIdentityMode) => {
      closeVncPopoutWindowForProfile(profileId);
      closeTranslatorCompanionWindowForProfile(profileId);
      return service.resetProfileIdentity(profileId, mode);
    },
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
  handleTrustedIpc(IPC_CHANNELS.PROXIES_REFRESH_SOURCE, (_e, rawInput: unknown) => {
    const parsed = RefreshProxySourceInputSchema.parse(
      typeof rawInput === 'string' ? { sourceId: rawInput } : rawInput,
    );
    return service.refreshProxySource(parsed.sourceId);
  });
  handleTrustedIpc(IPC_CHANNELS.PROXIES_UPDATE_SOURCE, (_e, rawInput: unknown) => {
    const parsed = UpdateProxySourceInputSchema.parse(rawInput);
    return service.updateProxySource(parsed);
  });
  handleTrustedIpc(IPC_CHANNELS.PROXIES_VERIFY_ALL_EGRESS, (_e, rawInput?: unknown) => {
    const parsed = VerifyAllProfilesEgressInputSchema.parse(rawInput ?? {});
    return service.verifyAllProfilesEgress(parsed);
  });
  handleTrustedIpc(IPC_CHANNELS.PROXIES_DISCOVER_LOCAL, () =>
    service.discoverLocalProxyClients(),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_IMPORT_LOCAL_CLIENT, (_e, clientId: string) =>
    service.importLocalProxyClient(clientId),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_MIHOMO_INSTALL_INFO, () =>
    service.getMihomoInstallInfo(),
  );
  handleTrustedIpc(IPC_CHANNELS.PROXIES_INSTALL_MIHOMO, (_e, input?: InstallMihomoInput) =>
    service.installMihomoBinary(input),
  );

  handleTrustedIpc(
    IPC_CHANNELS.ACCOUNTS_UPDATE_META,
    (_e, input: UpdateClaudeAccountMetaInput) => service.updateClaudeAccountMeta(input),
  );
  handleTrustedIpc(
    IPC_CHANNELS.ACCOUNTS_DISPATCH_NEXT,
    (_e, input?: Partial<DispatchAccountInput>) => service.dispatchNextClaudeAccount(input),
  );
  handleTrustedIpc(IPC_CHANNELS.ACCOUNTS_HANDOFF_SESSION, async (_e, rawInput: unknown) => {
    const parsed = HandoffAccountSessionInputSchema.parse(rawInput);
    const res = await service.handoffAccountSession(parsed);
    broadcastStateChanged('account-session-handoff');
    return res;
  });

  handleTrustedIpc(IPC_CHANNELS.RUNTIME_START, async (_e, profileId: string) => {
    const info = await service.startProfileRuntime(profileId);
    broadcastStateChanged(`runtime-started:${profileId}`);
    return info;
  });
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_STOP, async (_e, profileId: string) => {
    closeVncPopoutWindowForProfile(profileId);
    return service.stopProfileRuntime(profileId);
  });
  handleTrustedIpc(
    IPC_CHANNELS.RUNTIME_OPEN_SURFACE,
    (_e, profileId: string, surface: WorkbenchSurface) =>
      service.openWorkbenchSurface(profileId, surface),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_OPEN_VNC_WINDOW, (_e, profileId: string) =>
    service.openVncPopoutWindow(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_OPEN_HOST_TERMINAL, (_e, profileId: string) =>
    service.openHostTerminal(profileId),
  );
  ipcMain.handle(
    IPC_CHANNELS.RUNTIME_DROP_VNC_FILES,
    async (event: IpcMainInvokeEvent, input: DropVncFilesInput) => {
      const isMain = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMain) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || !input || typeof input !== 'object' || auxProfileId !== input.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_DROP_VNC_FILES}".`,
          );
        }
      }
      return service.dropFilesToVnc(input);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.RUNTIME_PASTE_VNC_IMAGE,
    async (event: IpcMainInvokeEvent, rawInput: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_PASTE_VNC_IMAGE}".`,
        );
      }
      const parsed = PasteVncImageInputSchema.parse(rawInput);
      const isMain = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMain) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_PASTE_VNC_IMAGE}".`,
          );
        }
      }
      return service.pasteImageToVnc(parsed);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.RUNTIME_STATUS,
    async (event: IpcMainInvokeEvent, profileId: string) => {
      if (
        mainWindow &&
        !mainWindow.isDestroyed() &&
        event.senderFrame === mainWindow.webContents.mainFrame
      ) {
        return service.getRuntimeStatus(profileId);
      }
      const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
      if (auxProfileId && auxProfileId === profileId) {
        const status = await service.getRuntimeStatus(profileId);
        return redactRuntimeStatusForPopout(status);
      }
      throw new Error(
        `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_STATUS}".`,
      );
    },
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_DIAGNOSTICS, (_e, profileId: string) =>
    service.getProfileDiagnostics(profileId),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_HOST_CAPABILITIES, () =>
    service.getHostRuntimeCapabilities(),
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_LIMA_INSTALL_INFO, () =>
    service.getLimaInstallInfo(),
  );
  handleTrustedIpc(
    IPC_CHANNELS.RUNTIME_INSTALL_LIMA,
    async (_e, input?: InstallLimaInput) => {
      const res = await service.installLimaRuntime(input);
      broadcastStateChanged('lima-installed');
      return res;
    },
  );
  handleTrustedIpc(
    IPC_CHANNELS.RUNTIME_PREPARE_BASE_VM,
    async (_e, input?: Partial<PrepareBaseVmInput>) => {
      const res = await service.prepareLimaBaseVm(input);
      broadcastStateChanged('base-vm-prepared');
      return res;
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.RUNTIME_LIST_GUEST_FILES,
    async (event: IpcMainInvokeEvent, rawInput: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_LIST_GUEST_FILES}".`,
        );
      }
      const parsed = ListGuestFilesInputSchema.parse(rawInput);
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_LIST_GUEST_FILES}".`,
          );
        }
      }
      return service.listGuestFiles(parsed);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.RUNTIME_PULL_GUEST_FILE,
    async (event: IpcMainInvokeEvent, rawInput: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_PULL_GUEST_FILE}".`,
        );
      }
      const parsed = PullGuestFileInputSchema.parse(rawInput);
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.RUNTIME_PULL_GUEST_FILE}".`,
          );
        }
      }
      return service.pullGuestFile(parsed);
    },
  );
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_GUEST_PACKAGE_INFO, (_e, rawInput?: unknown) => {
    const parsed = GetGuestPackageInfoInputSchema.parse(rawInput ?? {});
    return service.getGuestPackageInfo(parsed);
  });
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_UPGRADE_GUEST_PACKAGES, async (_e, rawInput: unknown) => {
    const parsed = UpgradeGuestPackagesInputSchema.parse(rawInput);
    const res = await service.upgradeGuestPackages(parsed);
    broadcastStateChanged('guest-packages-upgraded');
    return res;
  });
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_MANAGE_SNAPSHOTS, async (_e, rawInput: unknown) => {
    const parsed = ManageProfileSnapshotsInputSchema.parse(rawInput);
    const res = await service.manageProfileSnapshots(parsed);
    if (parsed.action !== 'list') {
      broadcastStateChanged(`profile-snapshots:${parsed.action}`);
    }
    return res;
  });
  handleTrustedIpc(IPC_CHANNELS.RUNTIME_PROVISION_REMOTE_VPS, (_e, rawInput: unknown) => {
    const parsed = ProvisionRemoteVpsInputSchema.parse(rawInput);
    return service.provisionRemoteVps(parsed);
  });

  handleTrustedIpc(IPC_CHANNELS.WINDOW_OPEN_ISOLATED, (_e, input: OpenIsolatedWindowInput) =>
    service.openIsolatedWindow(input),
  );
  handleTrustedIpc(IPC_CHANNELS.WINDOW_CLOSE_ISOLATED, async (_e, profileId: string) => {
    closeTranslatorCompanionWindowForProfile(profileId);
    await service.closeIsolatedWindow(profileId);
  });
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
  handleTrustedIpc(IPC_CHANNELS.SECURITY_WATCHDOG_STATUS, (_e, rawInput?: unknown) => {
    const parsed = ManageEgressWatchdogInputSchema.parse(rawInput ?? {});
    return service.manageEgressWatchdog(parsed);
  });
  handleTrustedIpc(IPC_CHANNELS.PROFILES_EXPORT_BACKUP, (_e, input: ExportProfilesBackupInput) =>
    service.exportProfilesBackup(input),
  );
  handleTrustedIpc(
    IPC_CHANNELS.PROFILES_IMPORT_BACKUP,
    async (_e, input: ImportProfilesBackupInput) => {
      const imported = await service.importProfilesBackup(input);
      scheduleMainWindowMetaCspRefreshIfNeeded();
      return imported;
    },
  );

  handleTrustedIpc(IPC_CHANNELS.STORAGE_DIAGNOSTICS, () => service.getStorageDiagnostics());
  handleTrustedIpc(
    IPC_CHANNELS.STORAGE_PRUNE_CACHES,
    async (_e, input?: Partial<PruneCachesInput>) => {
      const result = await service.pruneCaches(input);
      broadcastStateChanged('storage-caches-pruned');
      return result;
    },
  );

  ipcMain.handle(IPC_CHANNELS.TRANSLATION_GET_STATE, async (event: IpcMainInvokeEvent) => {
    if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
      throw new Error(
        `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_GET_STATE}".`,
      );
    }
    const state = await service.getTranslationState();
    const isMainFrame = Boolean(
      mainWindow &&
        !mainWindow.isDestroyed() &&
        event.senderFrame === mainWindow.webContents.mainFrame,
    );
    if (isMainFrame) {
      return state;
    }
    return {
      ...state,
      settings: {
        ...state.settings,
        externalCorePath: null,
      },
      coreInfo: {
        ...state.coreInfo,
        displayPath: '',
      },
    };
  });
  handleTrustedIpc(
    IPC_CHANNELS.TRANSLATION_UPDATE_SETTINGS,
    async (_e, input: UpdateTranslationSettingsInput) => {
      const updated = await service.updateTranslationSettings(input);
      await Promise.resolve(
        isolatedResolver?.setCompanionPanelEnabled?.(updated.settings.isolatedSidePanelOpen),
      ).catch(() => undefined);
      return updated;
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TRANSLATION_TRANSLATE_TEXT,
    async (event: IpcMainInvokeEvent, rawInput: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_TRANSLATE_TEXT}".`,
        );
      }
      const parsed = TranslateTextInputSchema.parse(rawInput);
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_TRANSLATE_TEXT}".`,
          );
        }
      }
      return service.translateText(parsed);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TRANSLATION_GET_STREAM,
    async (event: IpcMainInvokeEvent, profileId: string) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_GET_STREAM}".`,
        );
      }
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_GET_STREAM}".`,
          );
        }
      }
      return service.getProfileTranslationStream(profileId);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TRANSLATION_CLEAR_STREAM,
    async (event: IpcMainInvokeEvent, profileId: string, clearCache?: boolean) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_CLEAR_STREAM}".`,
        );
      }
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_CLEAR_STREAM}".`,
          );
        }
      }
      return service.clearProfileTranslationStream(profileId, clearCache);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TRANSLATION_CONTROL_VNC,
    async (event: IpcMainInvokeEvent, rawInput: unknown): Promise<VncTranslatorControlResult> => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_CONTROL_VNC}".`,
        );
      }
      const parsed: VncTranslatorControlCommand = VncTranslatorControlCommandSchema.parse(rawInput);
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_CONTROL_VNC}".`,
          );
        }
      }

      if (parsed.action === 'dock-companion') {
        const popoutWin = vncPopoutWindows.get(parsed.profileId);
        if (popoutWin && !popoutWin.isDestroyed()) {
          if (popoutWin.isMinimized()) {
            popoutWin.restore();
          }
          applyVncSplitAndOpenCompanion(
            popoutWin,
            parsed.profileId,
            Boolean(parsed.maximizeWorkArea),
          );
          popoutWin.focus();
          return {
            ok: true,
            deliveredToPopout: true,
            companionOpened: true,
          };
        }
        const res = await openVncPopoutWindowForProfile(service, parsed.profileId);
        return {
          ok: res.opened,
          deliveredToPopout: res.opened,
          companionOpened: res.opened,
        };
      }

      const popoutWin = vncPopoutWindows.get(parsed.profileId);
      const alivePopout =
        popoutWin && !popoutWin.isDestroyed() && !popoutWin.webContents.isDestroyed()
          ? popoutWin
          : null;
      const aliveMain =
        mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()
          ? mainWindow
          : null;
      const targetWin = alivePopout ?? aliveMain;
      if (targetWin) {
        targetWin.webContents.send(VNC_CONTROL_EVENT_CHANNEL, parsed);
      }
      const companionWin = translatorCompanionWindows.get(parsed.profileId);
      return {
        ok: Boolean(targetWin),
        deliveredToPopout: Boolean(popoutWin && !popoutWin.isDestroyed()),
        companionOpened: Boolean(companionWin && !companionWin.isDestroyed()),
      };
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TRANSLATION_EXPORT_HISTORY,
    async (event: IpcMainInvokeEvent, rawInput: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_EXPORT_HISTORY}".`,
        );
      }
      const parsed = ExportTranslationHistoryInputSchema.parse(rawInput);
      const isMainFrame = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame,
      );
      if (!isMainFrame) {
        const auxProfileId = getAuxiliaryProfileIdForFrame(event.senderFrame);
        if (!auxProfileId || auxProfileId !== parsed.profileId) {
          throw new Error(
            `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TRANSLATION_EXPORT_HISTORY}".`,
          );
        }
      }
      return service.exportTranslationHistory(parsed);
    },
  );
  handleTrustedIpc(IPC_CHANNELS.APP_CHECK_UPDATES, (_e, rawInput?: unknown) => {
    const parsed = CheckAppUpdatesInputSchema.parse(rawInput ?? {});
    return service.checkAppUpdates(parsed);
  });
  handleTrustedIpc(IPC_CHANNELS.APP_INSTALL_UPDATE, async (_e, rawInput?: unknown) => {
    const input = InstallAppUpdateInputSchema.parse(rawInput ?? {});
    const result = await service.installAppUpdate(input);
    if (result.ok && input.relaunchAfterInstall) {
      setImmediate(() => {
        if (result.installMethod === 'windows-installer-launch') {
          app.quit();
        } else if (result.relaunchScheduled) {
          shuttingDown = true;
          shutdownPromise ??= service.shutdown().catch(() => undefined);
          void shutdownPromise.finally(() => {
            shutdownPromise = null;
            app.relaunch();
            app.exit(0);
          });
        }
      });
    }
    return result;
  });

  const MAX_HOST_CLIPBOARD_CHARS = 2 * 1024 * 1024;
  let lastGuestClipWrite: GuestClipboardWriteRecord | null = null;
  ipcMain.handle(
    IPC_CHANNELS.CLIPBOARD_READ_TEXT,
    async (event: IpcMainInvokeEvent, rawOptions?: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.CLIPBOARD_READ_TEXT}".`,
        );
      }
      const senderFocused = isSenderBrowserWindowFocused(event);
      if (!isSmokeTest && !senderFocused) {
        return '';
      }
      const originKey = resolveClipboardOriginKey(event, rawOptions);
      const raw = await clipboard.readText();
      const bounded =
        raw.length > MAX_HOST_CLIPBOARD_CHARS ? raw.slice(0, MAX_HOST_CLIPBOARD_CHARS) : raw;
      return evaluateHostClipboardReadGuard({
        boundedText: bounded,
        senderId: event.sender.id,
        originKey,
        hasFocusedWindow: senderFocused,
        isSmokeTest,
        lastGuestClipWrite,
        rawOptions,
      });
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.CLIPBOARD_WRITE_TEXT,
    async (event: IpcMainInvokeEvent, rawText: unknown, rawOptions?: unknown) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.CLIPBOARD_WRITE_TEXT}".`,
        );
      }
      if (typeof rawText !== 'string') {
        throw new Error('Clipboard write text payload must be a string.');
      }
      const hasExplicitProfileOrigin =
        getPopoutProfileIdForFrame(event.senderFrame) !== null ||
        (typeof rawOptions === 'object' &&
          rawOptions !== null &&
          !Array.isArray(rawOptions) &&
          typeof (rawOptions as { profileId?: unknown }).profileId === 'string' &&
          (rawOptions as { profileId: string }).profileId.trim().length > 0);
      const isMainConsoleDirectCopy = Boolean(
        mainWindow &&
          !mainWindow.isDestroyed() &&
          event.senderFrame === mainWindow.webContents.mainFrame &&
          !hasExplicitProfileOrigin,
      );
      const senderFocused = isSenderBrowserWindowFocused(event);
      if (!isSmokeTest && !isMainConsoleDirectCopy && !senderFocused) {
        return;
      }
      const originKey = resolveClipboardOriginKey(event, rawOptions);
      const bounded =
        rawText.length > MAX_HOST_CLIPBOARD_CHARS
          ? rawText.slice(0, MAX_HOST_CLIPBOARD_CHARS)
          : rawText;
      await clipboard.writeText(bounded);
      if (isMainConsoleDirectCopy) {
        lastGuestClipWrite = null;
      } else {
        lastGuestClipWrite = {
          sha256: hashClipboardTextSha256(bounded),
          senderId: event.sender.id,
          originKey,
          at: Date.now(),
        };
      }
    },
  );
  const MAX_HOST_CLIPBOARD_PNG_BYTES = 12 * 1024 * 1024;
  const MAX_HOST_CLIPBOARD_RAW_IMAGE_BYTES = 32 * 1024 * 1024;
  const hasValidPngSignature = (buf: Buffer): boolean =>
    buf.byteLength >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a;
  const parsePngIhdrDimensions = (buf: Buffer): { width: number; height: number } | null => {
    if (
      buf.byteLength >= 24 &&
      hasValidPngSignature(buf) &&
      buf.subarray(12, 16).toString('ascii') === 'IHDR'
    ) {
      return {
        width: buf.readUInt32BE(16),
        height: buf.readUInt32BE(20),
      };
    }
    return null;
  };
  ipcMain.handle(
    IPC_CHANNELS.CLIPBOARD_READ_IMAGE_PNG,
    async (event: IpcMainInvokeEvent) => {
      if (!isTrustedConsoleOrPopoutFrame(event.senderFrame)) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.CLIPBOARD_READ_IMAGE_PNG}".`,
        );
      }
      const emptyResult = () =>
        HostClipboardImageResultSchema.parse({
          hasImage: false,
          pngBase64: null,
          width: 0,
          height: 0,
          byteLength: 0,
        });
      const senderFocused = isSenderBrowserWindowFocused(event);
      if (!isSmokeTest && !senderFocused) {
        return emptyResult();
      }

      const formatPngResult = (
        pngBuf: Buffer,
        hintSize?: { width: number; height: number } | null,
      ) => {
        if (pngBuf.byteLength === 0) {
          return emptyResult();
        }
        if (pngBuf.byteLength > MAX_HOST_CLIPBOARD_PNG_BYTES) {
          throw new Error(
            `Host clipboard PNG exceeds 12 MiB safety limit (${pngBuf.byteLength} bytes).`,
          );
        }
        if (!hasValidPngSignature(pngBuf)) {
          return emptyResult();
        }
        const ihdr = parsePngIhdrDimensions(pngBuf);
        const resolvedSize =
          ihdr ??
          hintSize ??
          (() => {
            try {
              const decoded = nativeImage.createFromBuffer(pngBuf);
              return decoded.isEmpty() ? { width: 0, height: 0 } : decoded.getSize();
            } catch {
              return { width: 0, height: 0 };
            }
          })();
        return HostClipboardImageResultSchema.parse({
          hasImage: true,
          pngBase64: pngBuf.toString('base64'),
          width: Math.max(0, Math.trunc(resolvedSize.width)),
          height: Math.max(0, Math.trunc(resolvedSize.height)),
          byteLength: pngBuf.byteLength,
        });
      };

      if (typeof clipboard.read === 'function') {
        const items = await clipboard.read();
        for (const item of items) {
          const types = Array.isArray(item?.types) ? item.types : [];
          const pngType = types.find((t) => t.toLowerCase() === 'image/png');
          const fallbackImageType =
            pngType ?? types.find((t) => t.toLowerCase().startsWith('image/'));
          if (!fallbackImageType) {
            continue;
          }
          const payload = await item.getType(fallbackImageType);
          if (!payload || typeof (payload as Blob).arrayBuffer !== 'function') {
            continue;
          }
          const blob = payload as Blob;
          if (fallbackImageType.toLowerCase() === 'image/png') {
            if (blob.size > MAX_HOST_CLIPBOARD_PNG_BYTES) {
              throw new Error(
                `Host clipboard PNG exceeds 12 MiB safety limit (${blob.size} bytes).`,
              );
            }
            const pngBuf = Buffer.from(await blob.arrayBuffer());
            return formatPngResult(pngBuf);
          }
          if (blob.size > MAX_HOST_CLIPBOARD_RAW_IMAGE_BYTES) {
            throw new Error(
              `Host clipboard image exceeds safety size limit (${blob.size} bytes).`,
            );
          }
          const rawBuf = Buffer.from(await blob.arrayBuffer());
          const decoded = nativeImage.createFromBuffer(rawBuf);
          if (decoded.isEmpty()) {
            continue;
          }
          return formatPngResult(decoded.toPNG(), decoded.getSize());
        }
      }

      const legacyReadImage = (
        clipboard as unknown as {
          readImage?: () => Electron.NativeImage;
        }
      ).readImage;
      if (typeof legacyReadImage === 'function') {
        const img = legacyReadImage.call(clipboard);
        if (img && !img.isEmpty()) {
          return formatPngResult(img.toPNG(), img.getSize());
        }
      }

      return emptyResult();
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.BROWSER_EMBEDDED_MANAGE,
    (event: IpcMainInvokeEvent, input: ManageEmbeddedBrowserInput) => {
      if (
        !mainWindow ||
        mainWindow.isDestroyed() ||
        event.senderFrame !== mainWindow.webContents.mainFrame
      ) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.BROWSER_EMBEDDED_MANAGE}".`,
        );
      }
      return service.manageEmbeddedBrowser(input);
    },
  );
  ipcMain.handle(
    IPC_CHANNELS.TERMINAL_GUEST_MANAGE,
    (event: IpcMainInvokeEvent, input: ManageGuestTerminalInput) => {
      if (
        !mainWindow ||
        mainWindow.isDestroyed() ||
        event.senderFrame !== mainWindow.webContents.mainFrame
      ) {
        throw new Error(
          `Rejected untrusted IPC invocation on channel "${IPC_CHANNELS.TERMINAL_GUEST_MANAGE}".`,
        );
      }
      return service.manageGuestTerminal(input);
    },
  );
}

interface IsolatedWindowProofReport {
  egress: {
    ok: boolean;
    exitIp: string | null;
    countryCode: string | null;
    city: string | null;
    timezone: string | null;
    alignedLocale: string | null;
    alignedBrowserLang: string | null;
  };
  dispatch: {
    strategy: string;
    selectedProfileId: string | null;
    matchedProfile: boolean;
  };
  window: {
    partition: string;
    appliedTz: string;
    appliedLocale: string;
    cdpOverridesApplied: boolean;
    expectedScreenWidth: number;
    expectedScreenHeight: number;
    expectedHardwareConcurrency: number;
    expectedDeviceMemory: number;
    webglPolicy: string;
    canvasPolicy: string;
    observedTimeZone: string;
    observedTimezoneOffset: number;
    observedLanguage: string;
    observedUserAgent: string;
    observedUserAgentBrands: string[];
    observedWebdriver: boolean | null;
    observedHardwareConcurrency: number;
    observedDeviceMemory: number | null;
    observedWorkerTimeZone: string;
    observedWorkerLanguage: string;
    observedWorkerUserAgent: string;
    observedWorkerHardwareConcurrency: number;
    observedAudioDeterministic: boolean;
    observedBatteryLevel: number | null;
    observedBatteryCharging: boolean | null;
    hasClaudeDeckBridge: boolean;
    hasNodeRequire: boolean;
    observedScreenWidth: number;
    observedScreenHeight: number;
    selfTestStatuses: Record<string, string>;
  };
  fullResetPartitionCleared: boolean;
}

async function runLiveIsolatedWindowSmokeProof(
  service: DeckService,
  isolatedWindowManager: IsolatedWindowManager,
  smokeConfig: SmokeLocalProxyConfig,
): Promise<IsolatedWindowProofReport> {
  if (isPackagedBuild) {
    throw new Error('Live isolated window smoke proof is strictly disabled in packaged builds.');
  }
  // 1. Add manual HTTP proxy node pointing to 127.0.0.1:<smokeProxyPort>
  const proxiesState = await service.addManualProxy({
    name: 'Smoke Local HTTP Proxy',
    protocol: 'http',
    server: '127.0.0.1',
    port: smokeConfig.proxyPort,
    tls: false,
  });
  const smokeNode = proxiesState.nodes.find(
    (node) => node.server === '127.0.0.1' && node.port === smokeConfig.proxyPort,
  );
  if (!smokeNode) {
    throw new Error('Smoke assertion failed: manual HTTP proxy node was not persisted.');
  }

  // 2. Create Profile bound to that proxy node & enable autoDispatch + desktopAuthorized + strict WebGL/Canvas isolation
  const profile = await service.createProfile({
    name: 'Smoke-Isolated-LA',
    group: 'Smoke',
    tags: ['smoke', 'cdp-proof'],
    notes: 'Live Chromium isolated window CDP proof',
    accentColor: '#6366f1',
    runtimeMode: 'preview-sandbox',
    localeMode: 'en_US',
    proxyMode: 'node',
    proxyTargetId: smokeNode.id,
    expectedCountryCode: 'US',
    fingerprintOverrides: {
      webgl: 'disabled',
      canvas: 'block-readback',
    },
    initialMounts: [],
  });

  const updatedProfile = await service.updateClaudeAccountMeta({
    profileId: profile.id,
    email: 'smoke-la@example.com',
    plan: 'Max 20x',
    desktopAuthorized: true,
    autoDispatch: true,
    priority: 10,
  });
  if (
    updatedProfile.claudeAccount.autoDispatch !== true ||
    updatedProfile.claudeAccount.desktopAuthorized !== true
  ) {
    throw new Error(
      'Smoke assertion failed: updateClaudeAccountMeta did not persist autoDispatch/desktopAuthorized.',
    );
  }

  // 3. Verify live egress through dedicated listener -> local smoke proxy -> local GeoIP server
  const egress = await service.verifyProfileEgress(profile.id);
  if (
    egress.ok !== true ||
    egress.exitIp !== '198.51.100.77' ||
    egress.timezone !== 'America/Los_Angeles' ||
    egress.alignedLocale !== 'en_US.UTF-8'
  ) {
    throw new Error(
      `Smoke assertion failed: live egress check mismatch: ${JSON.stringify(egress)}`,
    );
  }

  // 4. Verify account dispatcher selects this verified profile
  const dispatch = await service.dispatchNextClaudeAccount({ strategy: 'balanced' });
  if (dispatch.selectedProfileId !== profile.id) {
    throw new Error(
      `Smoke assertion failed: dispatchNextClaudeAccount selected "${String(dispatch.selectedProfileId)}" instead of "${profile.id}" (${dispatch.reason}).`,
    );
  }

  // 5. Open a REAL hidden isolated Chromium BrowserWindow targeting self-test
  const windowInfo = await service.openIsolatedWindow({
    profileId: profile.id,
    target: 'self-test',
  });
  if (
    windowInfo.cdpOverridesApplied !== true ||
    windowInfo.appliedTz !== 'America/Los_Angeles' ||
    windowInfo.appliedLocale !== 'en-US'
  ) {
    throw new Error(
      `Smoke assertion failed: invalid IsolatedWindowInfo: ${JSON.stringify(windowInfo)}`,
    );
  }

  // 6. Inspect REAL Chromium renderer runtime state inside the isolated window
  const inspection = await isolatedWindowManager.inspectWindowForSmoke(profile.id);
  if (inspection.observedTimeZone !== 'America/Los_Angeles') {
    throw new Error(
      `Smoke assertion failed: observedTimeZone="${inspection.observedTimeZone}" !== "America/Los_Angeles"`,
    );
  }
  if (inspection.observedTimezoneOffset !== 420 && inspection.observedTimezoneOffset !== 480) {
    throw new Error(
      `Smoke assertion failed: observedTimezoneOffset=${String(inspection.observedTimezoneOffset)} not in [420, 480] for America/Los_Angeles`,
    );
  }
  if (inspection.observedAudioDeterministic !== true) {
    throw new Error(
      `Smoke assertion failed: observedAudioDeterministic=${String(inspection.observedAudioDeterministic)} !== true`,
    );
  }
  if (inspection.observedBatteryCharging !== true || inspection.observedBatteryLevel !== 1) {
    throw new Error(
      `Smoke assertion failed: observedBattery={charging:${String(inspection.observedBatteryCharging)}, level:${String(inspection.observedBatteryLevel)}} !== {charging:true, level:1}`,
    );
  }
  if (inspection.observedLanguage !== 'en-US') {
    throw new Error(
      `Smoke assertion failed: observedLanguage="${inspection.observedLanguage}" !== "en-US"`,
    );
  }
  if (
    !inspection.observedUserAgent ||
    !/Chrome\//i.test(inspection.observedUserAgent) ||
    /Electron\//i.test(inspection.observedUserAgent) ||
    /claudedeck-desktop\//i.test(inspection.observedUserAgent)
  ) {
    throw new Error(
      `Smoke assertion failed: observedUserAgent missing Chrome/ or leaked Electron/app identifier: "${inspection.observedUserAgent}"`,
    );
  }
  if (
    !inspection.observedUserAgentBrands.includes('Chromium') ||
    !inspection.observedUserAgentBrands.includes('Google Chrome') ||
    inspection.observedUserAgentBrands.some((brand) => /Electron|claudedeck/i.test(brand))
  ) {
    throw new Error(
      `Smoke assertion failed: observedUserAgentBrands invalid: ${JSON.stringify(inspection.observedUserAgentBrands)}`,
    );
  }
  if (inspection.observedWebdriver !== false) {
    throw new Error(
      `Smoke assertion failed: observedWebdriver=${String(inspection.observedWebdriver)} !== false`,
    );
  }
  if (inspection.observedHardwareConcurrency !== inspection.expectedHardwareConcurrency) {
    throw new Error(
      `Smoke assertion failed: observedHardwareConcurrency=${inspection.observedHardwareConcurrency} !== expected ${inspection.expectedHardwareConcurrency}`,
    );
  }
  if (inspection.observedDeviceMemory !== inspection.expectedDeviceMemory) {
    throw new Error(
      `Smoke assertion failed: observedDeviceMemory=${String(inspection.observedDeviceMemory)} !== expected ${inspection.expectedDeviceMemory}`,
    );
  }
  if (inspection.observedWorkerTimeZone !== 'America/Los_Angeles') {
    throw new Error(
      `Smoke assertion failed: observedWorkerTimeZone="${inspection.observedWorkerTimeZone}" !== "America/Los_Angeles"`,
    );
  }
  if (
    !/Chrome\//i.test(inspection.observedWorkerUserAgent) ||
    /Electron\//i.test(inspection.observedWorkerUserAgent) ||
    /claudedeck-desktop\//i.test(inspection.observedWorkerUserAgent)
  ) {
    throw new Error(
      `Smoke assertion failed: observedWorkerUserAgent missing Chrome/ or leaked Electron/app identifier: "${inspection.observedWorkerUserAgent}"`,
    );
  }
  if (inspection.observedWorkerHardwareConcurrency !== inspection.expectedHardwareConcurrency) {
    throw new Error(
      `Smoke assertion failed: observedWorkerHardwareConcurrency=${inspection.observedWorkerHardwareConcurrency} !== expected ${inspection.expectedHardwareConcurrency}`,
    );
  }
  if (inspection.hasClaudeDeckBridge !== false) {
    throw new Error(
      'Smoke assertion failed: window.claudedeck was exposed inside isolated BrowserWindow.',
    );
  }
  if (inspection.hasNodeRequire !== false) {
    throw new Error(
      'Smoke assertion failed: window.require was exposed inside isolated BrowserWindow.',
    );
  }
  if (inspection.observedScreenWidth !== profile.fingerprint.display.screenWidth) {
    throw new Error(
      `Smoke assertion failed: observedScreenWidth=${inspection.observedScreenWidth} !== expected ${profile.fingerprint.display.screenWidth}`,
    );
  }
  if (inspection.observedScreenHeight !== profile.fingerprint.display.screenHeight) {
    throw new Error(
      `Smoke assertion failed: observedScreenHeight=${inspection.observedScreenHeight} !== expected ${profile.fingerprint.display.screenHeight}`,
    );
  }
  const requiredProbes = [
    'tz',
    'tzOffset',
    'locale',
    'screen',
    'webgl',
    'canvas',
    'webrtc',
    'ipc',
    'webdriver',
    'audio',
    'battery',
  ];
  for (const probeKey of requiredProbes) {
    if (inspection.selfTestStatuses[probeKey] !== 'PASS') {
      throw new Error(
        `Smoke assertion failed: selfTestStatuses["${probeKey}"]="${String(inspection.selfTestStatuses[probeKey])}" !== "PASS" (${JSON.stringify(inspection.selfTestStatuses)})`,
      );
    }
  }

  // 7. Close isolated window & run full identity reset (verifying clearProfilePartition directly via resetProfileIdentity('full'))
  await service.closeIsolatedWindow(profile.id);
  let clearPartitionVerified = false;
  const originalClearPartition = isolatedWindowManager.clearProfilePartition.bind(isolatedWindowManager);
  isolatedWindowManager.clearProfilePartition = async (
    targetProfileId: string,
    optionsOrEpoch?: number | { partitionEpoch?: number; previousPartitionEpoch?: number },
  ): Promise<void> => {
    await originalClearPartition(targetProfileId, optionsOrEpoch);
    if (targetProfileId === profile.id) {
      clearPartitionVerified = true;
    }
  };
  let resetProfile;
  try {
    resetProfile = await service.resetProfileIdentity(profile.id, 'full');
  } finally {
    isolatedWindowManager.clearProfilePartition = originalClearPartition;
  }
  if (!clearPartitionVerified) {
    throw new Error(
      'Smoke assertion failed: resetProfileIdentity("full") did not invoke clearProfilePartition.',
    );
  }
  if (resetProfile.partitionEpoch !== (profile.partitionEpoch ?? 0) + 1) {
    throw new Error(
      `Smoke assertion failed: full identity reset did not increment partitionEpoch (expected ${(profile.partitionEpoch ?? 0) + 1}, got ${String(resetProfile.partitionEpoch)}).`,
    );
  }
  if (resetProfile.fingerprint.machineId === profile.fingerprint.machineId) {
    throw new Error('Smoke assertion failed: full identity reset did not rotate machineId.');
  }

  return {
    egress: {
      ok: egress.ok,
      exitIp: egress.exitIp,
      countryCode: egress.countryCode,
      city: egress.city,
      timezone: egress.timezone,
      alignedLocale: egress.alignedLocale,
      alignedBrowserLang: egress.alignedBrowserLang,
    },
    dispatch: {
      strategy: dispatch.strategy,
      selectedProfileId: dispatch.selectedProfileId,
      matchedProfile: dispatch.selectedProfileId === profile.id,
    },
    window: {
      partition: windowInfo.partition,
      appliedTz: windowInfo.appliedTz,
      appliedLocale: windowInfo.appliedLocale,
      cdpOverridesApplied: windowInfo.cdpOverridesApplied,
      expectedScreenWidth: profile.fingerprint.display.screenWidth,
      expectedScreenHeight: profile.fingerprint.display.screenHeight,
      expectedHardwareConcurrency: inspection.expectedHardwareConcurrency,
      expectedDeviceMemory: inspection.expectedDeviceMemory,
      webglPolicy: profile.fingerprint.browserPolicy.webgl,
      canvasPolicy: profile.fingerprint.browserPolicy.canvas,
      observedTimeZone: inspection.observedTimeZone,
      observedTimezoneOffset: inspection.observedTimezoneOffset,
      observedLanguage: inspection.observedLanguage,
      observedUserAgent: inspection.observedUserAgent,
      observedUserAgentBrands: inspection.observedUserAgentBrands,
      observedWebdriver: inspection.observedWebdriver,
      observedHardwareConcurrency: inspection.observedHardwareConcurrency,
      observedDeviceMemory: inspection.observedDeviceMemory,
      observedWorkerTimeZone: inspection.observedWorkerTimeZone,
      observedWorkerLanguage: inspection.observedWorkerLanguage,
      observedWorkerUserAgent: inspection.observedWorkerUserAgent,
      observedWorkerHardwareConcurrency: inspection.observedWorkerHardwareConcurrency,
      observedAudioDeterministic: inspection.observedAudioDeterministic,
      observedBatteryLevel: inspection.observedBatteryLevel,
      observedBatteryCharging: inspection.observedBatteryCharging,
      hasClaudeDeckBridge: inspection.hasClaudeDeckBridge,
      hasNodeRequire: inspection.hasNodeRequire,
      observedScreenWidth: inspection.observedScreenWidth,
      observedScreenHeight: inspection.observedScreenHeight,
      selfTestStatuses: inspection.selfTestStatuses,
    },
    fullResetPartitionCleared: clearPartitionVerified,
  };
}

function attachSmokeTestHarness(
  win: BrowserWindow,
  service: DeckService,
  isolatedWindowManager: IsolatedWindowManager,
  smokeLocalProxy: SmokeLocalProxyConfig | null,
): void {
  if (isPackagedBuild) {
    throw new Error('Smoke test harness is strictly disabled in packaged builds.');
  }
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

  win.webContents.on('console-message', (details) => {
    if (details.level === 'error') {
      const msg = details.message || 'Unknown renderer console error';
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
          if (text.includes('Claude-VM')) {
            return true;
          }
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        return (document.getElementById('root')?.textContent ?? '').includes('Claude-VM');
      };

      const rootRendered = await waitForRootReady(15_000);
      const bridge = window.claudedeck;
      const bridgeReady =
        typeof bridge === 'object' &&
        bridge !== null &&
        typeof bridge.runFleetIsolationAudit === 'function' &&
        typeof bridge.openIsolatedWindow === 'function' &&
        typeof bridge.refreshProxySource === 'function' &&
        typeof bridge.verifyAllProfilesEgress === 'function' &&
        typeof bridge.discoverLocalProxyClients === 'function' &&
        typeof bridge.importLocalProxyClient === 'function' &&
        typeof bridge.getMihomoInstallInfo === 'function' &&
        typeof bridge.installMihomoBinary === 'function' &&
        typeof bridge.updateClaudeAccountMeta === 'function' &&
        typeof bridge.dispatchNextClaudeAccount === 'function' &&
        typeof bridge.getHostRuntimeCapabilities === 'function' &&
        typeof bridge.getLimaInstallInfo === 'function' &&
        typeof bridge.installLimaRuntime === 'function' &&
        typeof bridge.prepareLimaBaseVm === 'function' &&
        typeof bridge.openVncPopoutWindow === 'function' &&
        typeof bridge.openHostTerminal === 'function' &&
        typeof bridge.dropFilesToVnc === 'function' &&
        typeof bridge.pasteImageToVnc === 'function' &&
        typeof bridge.readClipboardText === 'function' &&
        typeof bridge.writeClipboardText === 'function' &&
        typeof bridge.readHostClipboardImagePng === 'function' &&
        typeof bridge.closeIsolatedWindow === 'function' &&
        typeof bridge.tileIsolatedWindows === 'function' &&
        typeof bridge.listIsolatedWindows === 'function' &&
        typeof bridge.listJailedMountDir === 'function' &&
        typeof bridge.readJailedMountFile === 'function' &&
        typeof bridge.exportProfilesBackup === 'function' &&
        typeof bridge.importProfilesBackup === 'function' &&
        typeof bridge.getStorageDiagnostics === 'function' &&
        typeof bridge.pruneCaches === 'function' &&
        typeof bridge.getTranslationState === 'function' &&
        typeof bridge.updateTranslationSettings === 'function' &&
        typeof bridge.translateText === 'function' &&
        typeof bridge.getProfileTranslationStream === 'function' &&
        typeof bridge.clearProfileTranslationStream === 'function' &&
        typeof bridge.controlVncDesktop === 'function' &&
        typeof bridge.updateProxySource === 'function' &&
        typeof bridge.handoffAccountSession === 'function' &&
        typeof bridge.listGuestFiles === 'function' &&
        typeof bridge.pullGuestFile === 'function' &&
        typeof bridge.getGuestPackageInfo === 'function' &&
        typeof bridge.upgradeGuestPackages === 'function' &&
        typeof bridge.manageProfileSnapshots === 'function' &&
        typeof bridge.provisionRemoteVps === 'function' &&
        typeof bridge.manageEgressWatchdog === 'function' &&
        typeof bridge.exportTranslationHistory === 'function' &&
        typeof bridge.checkAppUpdates === 'function' &&
        typeof bridge.installAppUpdate === 'function' &&
        typeof bridge.manageEmbeddedBrowser === 'function' &&
        typeof bridge.manageGuestTerminal === 'function';

      const bridgeMethodCount =
        typeof bridge === 'object' && bridge !== null
          ? Object.keys(bridge).filter(
              (k) =>
                k !== 'onStateChanged' &&
                k !== 'onVncControlCommand' &&
                k !== 'onEmbeddedBrowserState' &&
                k !== 'onWorkbenchNavigate' &&
                k !== 'onGuestTerminalEvent',
            ).length
          : 0;

      const sandboxIsolated =
        typeof window.require === 'undefined' && typeof window.process === 'undefined';

      const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
      const cspContent = cspMeta ? (cspMeta.getAttribute('content') ?? '') : '';
      const cspPresent = cspMeta !== null && cspContent.length > 0;
      const cspNoWildcardWss =
        cspPresent &&
        !/(?:^|\\s)wss:(?:\\s|;|$)/.test(cspContent) &&
        !/(?:^|\\s)ws:(?:\\s|;|$)/.test(cspContent);

      if (!bridgeReady) {
        throw new Error('Smoke assertion failed: window.claudedeck bridge methods missing.');
      }
      if (bridgeMethodCount !== 73) {
        throw new Error('Smoke assertion failed: expected 73 bridge methods, got ' + bridgeMethodCount);
      }
      if (!sandboxIsolated) {
        throw new Error('Smoke assertion failed: window.require or window.process is exposed.');
      }
      if (!cspPresent) {
        throw new Error('Smoke assertion failed: Content-Security-Policy meta tag missing.');
      }
      if (!cspNoWildcardWss) {
        throw new Error('Smoke assertion failed: Content-Security-Policy contains standalone ws:/wss: wildcard token.');
      }
      if (!rootRendered) {
        throw new Error('Smoke assertion failed: #root did not render "Claude-VM" within 15000ms.');
      }

      const [profiles, audit, capabilities, mihomoInfo, limaInfo, emptyDispatch, watchdogStatus, appUpdates] = await Promise.all([
        bridge.listProfiles(),
        bridge.runFleetIsolationAudit(),
        bridge.getHostRuntimeCapabilities(),
        bridge.getMihomoInstallInfo(),
        bridge.getLimaInstallInfo(),
        bridge.dispatchNextClaudeAccount({ strategy: 'balanced' }),
        bridge.manageEgressWatchdog({ action: 'status' }),
        bridge.checkAppUpdates({ forceRefresh: false }),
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
      if (typeof limaInfo?.installed !== 'boolean') {
        throw new Error('Smoke assertion failed: getLimaInstallInfo() returned invalid payload.');
      }
      if (!emptyDispatch || emptyDispatch.selectedProfileId !== null) {
        throw new Error('Smoke assertion failed: empty dispatchNextClaudeAccount() returned unexpected payload.');
      }
      if (typeof watchdogStatus?.running !== 'boolean' || !Array.isArray(watchdogStatus?.alerts)) {
        throw new Error('Smoke assertion failed: manageEgressWatchdog() returned invalid payload.');
      }
      if (typeof appUpdates?.currentVersion !== 'string' || typeof appUpdates?.updateAvailable !== 'boolean') {
        throw new Error('Smoke assertion failed: checkAppUpdates() returned invalid payload.');
      }

      return {
        ok: true,
        checks: {
          bridgeReady,
          sandboxIsolated,
          cspPresent,
          cspNoWildcardWss,
          rootRendered,
        },
        cspContent,
        bridgeMethodCount,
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
        limaInstall: {
          installed: limaInfo.installed,
          managedInstallSupported: limaInfo.managedInstallSupported,
          pinnedVersion: limaInfo.pinnedVersion,
          baseVmStatus: limaInfo.baseVmStatus,
        },
        watchdogStatus: {
          running: watchdogStatus.running,
          monitoredCount: watchdogStatus.monitoredProfileIds.length,
          totalSweeps: watchdogStatus.totalSweeps,
        },
        appUpdates: {
          currentVersion: appUpdates.currentVersion,
          updateAvailable: appUpdates.updateAvailable,
        },
      };
    })()`;

    void win.webContents
      .executeJavaScript(smokeScript, true)
      .then(async (result: unknown) => {
        if (settled) {
          return;
        }
        const basePayload =
          typeof result === 'object' && result !== null && !Array.isArray(result)
            ? (result as Record<string, unknown>)
            : {};

        let isolatedWindowProof: IsolatedWindowProofReport | undefined;
        if (smokeLocalProxy) {
          isolatedWindowProof = await runLiveIsolatedWindowSmokeProof(
            service,
            isolatedWindowManager,
            smokeLocalProxy,
          );
        }

        if (settled) {
          return;
        }
        settled = true;
        await service.shutdown().catch(() => undefined);
        const finalPayload = isolatedWindowProof
          ? { ...basePayload, isolatedWindowProof }
          : basePayload;
        process.stdout.write(`CLAUDEDECK_SMOKE_OK ${JSON.stringify(finalPayload)}\n`);
        app.exit(0);
      })
      .catch((err: unknown) => {
        const message = err instanceof Error ? err.message : String(err);
        failSmoke(message);
      });
  });
}

function openOrFocusTranslationCompanionShortcut(): void {
  const focusCompanion = (comp: BrowserWindow): void => {
    if (comp.isDestroyed()) return;
    if (comp.isMinimized()) {
      comp.restore();
    }
    if (!isSmokeTest && !comp.isVisible()) {
      comp.showInactive();
    }
    comp.focus();
  };

  const focusedWin = BrowserWindow.getFocusedWindow();
  if (focusedWin && !focusedWin.isDestroyed()) {
    for (const [, comp] of translatorCompanionWindows.entries()) {
      if (comp === focusedWin && !comp.isDestroyed()) {
        focusCompanion(comp);
        return;
      }
    }
    for (const [profileId, popoutWin] of vncPopoutWindows.entries()) {
      if (popoutWin === focusedWin && !popoutWin.isDestroyed()) {
        applyVncSplitAndOpenCompanion(popoutWin, profileId, false);
        const comp = translatorCompanionWindows.get(profileId);
        if (comp && !comp.isDestroyed()) {
          focusCompanion(comp);
        }
        return;
      }
    }
    if (!focusedWin.webContents.isDestroyed()) {
      const isolatedMatch = activeIsolatedWindowManager?.resolveIsolatedSenderFrame(
        focusedWin.webContents.mainFrame,
      );
      if (isolatedMatch) {
        const comp = openOrReuseTranslatorCompanionWindow(
          isolatedMatch.profileId,
          focusedWin.getBounds(),
        );
        if (comp && !comp.isDestroyed()) {
          focusCompanion(comp);
        }
        return;
      }
    }
  }

  for (const [, comp] of translatorCompanionWindows.entries()) {
    if (!comp.isDestroyed()) {
      focusCompanion(comp);
      return;
    }
  }
  for (const [profileId, popoutWin] of vncPopoutWindows.entries()) {
    if (!popoutWin.isDestroyed()) {
      applyVncSplitAndOpenCompanion(popoutWin, profileId, false);
      const comp = translatorCompanionWindows.get(profileId);
      if (comp && !comp.isDestroyed()) {
        focusCompanion(comp);
      }
      return;
    }
  }
  const openIsolated = activeIsolatedWindowManager?.listOpen() ?? [];
  if (openIsolated.length > 0) {
    const comp = openOrReuseTranslatorCompanionWindow(openIsolated[0]!.profileId);
    if (comp && !comp.isDestroyed()) {
      focusCompanion(comp);
      return;
    }
  }

  if (mainWindow && !mainWindow.isDestroyed()) {
    if (mainWindow.isMinimized()) {
      mainWindow.restore();
    }
    mainWindow.focus();
    if (!mainWindow.webContents.isDestroyed()) {
      void mainWindow.webContents
        .executeJavaScript(
          `(function(){window.dispatchEvent(new CustomEvent('claudedeck-focus-translation-drawer'));const el=document.querySelector('[data-translation-drawer-trigger="true"], [data-tab="translation"]');if(el&&typeof el.focus==='function'){el.focus();}return true;})()`,
          true,
        )
        .catch(() => undefined);
    }
  }
}

function installApplicationMenu(): void {
  const isMac = process.platform === 'darwin';
  const dispatchEditAction = (
    action: 'undo' | 'redo' | 'cut' | 'copy' | 'paste' | 'selectAll',
    targetWin?: BaseWindow,
  ): void => {
    const bw = targetWin instanceof BrowserWindow ? targetWin : BrowserWindow.getFocusedWindow();
    if (!bw || bw.isDestroyed()) return;
    const focusedEmbeddedWc =
      bw === mainWindow ? activeEmbeddedBrowserManager?.getFocusedTabWebContents(bw) : null;
    if (focusedEmbeddedWc && typeof focusedEmbeddedWc[action] === 'function') {
      focusedEmbeddedWc[action]();
      return;
    }
    const wc = bw.webContents;
    // Never run executeJavaScript on untrusted isolated browser windows — only on trusted Claude-VM console/pop-out windows
    if (bw !== mainWindow && !isVncPopoutWindow(bw)) {
      wc[action]();
      return;
    }
    void wc
      .executeJavaScript(
        `(function(){const el=document.activeElement;if(el&&el.dataset&&el.dataset.vncSurface==='true'){el.dispatchEvent(new CustomEvent('claudedeck-vnc-edit',{detail:${JSON.stringify(action)},bubbles:true}));return true;}return false;})()`,
        true,
      )
      .then((handled: unknown) => {
        if (!handled && !wc.isDestroyed()) {
          wc[action]();
        }
      })
      .catch(() => {
        if (!wc.isDestroyed()) {
          wc[action]();
        }
      });
  };
  const template: MenuItemConstructorOptions[] = [
    ...(isMac
      ? [
          {
            label: APP_DISPLAY_NAME,
            submenu: [
              { role: 'about' as const, label: `About ${APP_DISPLAY_NAME}` },
              { type: 'separator' as const },
              { role: 'services' as const },
              { type: 'separator' as const },
              { role: 'hide' as const, label: `Hide ${APP_DISPLAY_NAME}` },
              { role: 'hideOthers' as const },
              { role: 'unhide' as const },
              { type: 'separator' as const },
              { role: 'quit' as const, label: `Quit ${APP_DISPLAY_NAME}` },
            ],
          },
        ]
      : []),
    {
      label: 'Edit',
      submenu: [
        {
          label: 'Undo',
          accelerator: 'CmdOrCtrl+Z',
          click: (_item, win) => dispatchEditAction('undo', win),
        },
        {
          label: 'Redo',
          accelerator: isMac ? 'Shift+Cmd+Z' : 'Ctrl+Y',
          click: (_item, win) => dispatchEditAction('redo', win),
        },
        { type: 'separator' },
        {
          label: 'Cut',
          accelerator: 'CmdOrCtrl+X',
          click: (_item, win) => dispatchEditAction('cut', win),
        },
        {
          label: 'Copy',
          accelerator: 'CmdOrCtrl+C',
          click: (_item, win) => dispatchEditAction('copy', win),
        },
        {
          label: 'Paste',
          accelerator: 'CmdOrCtrl+V',
          click: (_item, win) => dispatchEditAction('paste', win),
        },
        {
          label: 'Select All',
          accelerator: 'CmdOrCtrl+A',
          click: (_item, win) => dispatchEditAction('selectAll', win),
        },
      ],
    },
    {
      label: 'Window',
      submenu: [
        {
          label: 'Translation Companion',
          accelerator: 'CmdOrCtrl+Shift+Y',
          click: () => openOrFocusTranslationCompanionShortcut(),
        },
        { type: 'separator' },
        { role: 'minimize' },
        { role: 'zoom' },
        ...(isMac
          ? [{ type: 'separator' as const }, { role: 'front' as const }]
          : [{ role: 'close' as const }]),
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createMainWindow(options?: {
  show?: boolean;
  smokeService?: DeckService;
  smokeIsolatedWindowManager?: IsolatedWindowManager;
  smokeLocalProxy?: SmokeLocalProxyConfig | null;
}): BrowserWindow {
  const preloadPath = path.resolve(__dirname, '..', 'preload', 'index.cjs');
  const indexHtmlPath = path.resolve(__dirname, '..', '..', 'dist-renderer', 'index.html');
  const allowedIndexFileHref = pathToFileURL(indexHtmlPath).href;
  const trustedDev = resolveTrustedDevRendererUrl();
  const allowedDevOrigin = trustedDev?.origin ?? null;

  const isMac = process.platform === 'darwin';
  const appIcon = nativeImage.createFromPath(APP_ICON_PATH);
  const getAdaptiveWindowBg = (): string =>
    nativeTheme.shouldUseDarkColors ? '#1c1c1e' : '#f5f5f7';

  const win = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    show: options?.show ?? true,
    backgroundColor: getAdaptiveWindowBg(),
    title: 'Claude-VM',
    ...(!appIcon.isEmpty() ? { icon: appIcon } : {}),
    ...(isMac
      ? {
          titleBarStyle: 'hiddenInset' as const,
          trafficLightPosition: { x: 18, y: 18 },
        }
      : {}),
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      devTools: !isPackagedBuild,
      spellcheck: false,
      navigateOnDragDrop: false,
    },
  });

  const lockMainWindowZoomToDip = (): void => {
    if (win.isDestroyed() || win.webContents.isDestroyed()) {
      return;
    }
    win.webContents.setZoomFactor(1);
    void Promise.resolve(win.webContents.setVisualZoomLevelLimits?.(1, 1)).catch(() => undefined);
  };
  lockMainWindowZoomToDip();
  win.webContents.on('did-finish-load', lockMainWindowZoomToDip);

  const handleNativeThemeUpdated = (): void => {
    if (!win.isDestroyed()) {
      win.setBackgroundColor(getAdaptiveWindowBg());
    }
  };
  nativeTheme.on('updated', handleNativeThemeUpdated);

  // Block untrusted external window openings & top-level navigations
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (event, targetUrl) => {
    try {
      if (allowedDevOrigin) {
        if (new URL(targetUrl).origin === allowedDevOrigin) {
          return;
        }
      } else {
        const parsedTarget = new URL(targetUrl);
        if (parsedTarget.protocol === 'file:') {
          const normalizeHref = (href: string): string =>
            process.platform === 'win32' ? href.toLowerCase() : href;
          if (normalizeHref(parsedTarget.href) === normalizeHref(allowedIndexFileHref)) {
            return;
          }
        }
      }
    } catch {
      // Malformed targetUrl -> block below
    }
    event.preventDefault();
  });

  if (options?.smokeService && options.smokeIsolatedWindowManager) {
    attachSmokeTestHarness(
      win,
      options.smokeService,
      options.smokeIsolatedWindowManager,
      options.smokeLocalProxy ?? null,
    );
  }

  if (trustedDev) {
    void win.loadURL(trustedDev.href);
  } else {
    void win.loadFile(indexHtmlPath);
  }

  win.on('closed', () => {
    nativeTheme.removeListener('updated', handleNativeThemeUpdated);
    if (mainWindow === win) {
      closeAllVncPopoutWindows();
      closeAllTranslatorCompanionWindows();
      mainWindow = null;
    }
  });

  return win;
}

function resolveActiveWorkArea(anchorWin?: BrowserWindow | null): {
  x: number;
  y: number;
  width: number;
  height: number;
} {
  try {
    if (
      anchorWin &&
      !anchorWin.isDestroyed() &&
      typeof screen?.getDisplayMatching === 'function'
    ) {
      return screen.getDisplayMatching(anchorWin.getBounds()).workArea;
    }
    if (typeof screen?.getPrimaryDisplay === 'function') {
      return screen.getPrimaryDisplay().workArea;
    }
  } catch {
    // Fall back to default desktop bounds when screen API is unavailable
  }
  return { x: 0, y: 0, width: 1440, height: 900 };
}

function applyVncSplitAndOpenCompanion(
  popoutWin: BrowserWindow,
  targetProfileId: string,
  maximizeWorkArea: boolean,
): void {
  if (popoutWin.isDestroyed()) {
    return;
  }
  const split = computeVncSplitWorkspaceBounds(
    resolveActiveWorkArea(popoutWin),
    maximizeWorkArea,
  );
  syncingPopoutWindows.add(popoutWin);
  try {
    if (popoutWin.isMaximized()) {
      popoutWin.unmaximize();
    }
    popoutWin.setBounds(split.popoutBounds);
  } finally {
    syncingPopoutWindows.delete(popoutWin);
  }
  openOrReuseTranslatorCompanionWindow(
    targetProfileId,
    split.popoutBounds,
    split.companionBounds,
  );
}

async function openVncPopoutWindowForProfile(
  service: DeckService,
  profileId: string,
): Promise<{ opened: boolean }> {
  const existing = vncPopoutWindows.get(profileId);
  if (existing && !existing.isDestroyed()) {
    if (existing.isMinimized()) {
      existing.restore();
    }
    applyVncSplitAndOpenCompanion(existing, profileId, false);
    existing.focus();
    return { opened: true };
  }

  const existingPending = pendingPopoutOpens.get(profileId);
  if (existingPending) {
    return existingPending;
  }

  cancelledPendingPopoutIds.delete(profileId);

  const openTask = (async (): Promise<{ opened: boolean }> => {
    const profiles = await service.listProfiles();
    if (cancelledPendingPopoutIds.has(profileId)) {
      cancelledPendingPopoutIds.delete(profileId);
      return { opened: false };
    }
    const profile = profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    const liveExisting = vncPopoutWindows.get(profileId);
    if (liveExisting && !liveExisting.isDestroyed()) {
      if (liveExisting.isMinimized()) {
        liveExisting.restore();
      }
      applyVncSplitAndOpenCompanion(liveExisting, profileId, false);
      liveExisting.focus();
      return { opened: true };
    }

    const preloadPath = path.resolve(__dirname, '..', 'preload', 'index.cjs');
    const indexHtmlPath = path.resolve(__dirname, '..', '..', 'dist-renderer', 'index.html');
    const allowedIndexFileUrl = pathToFileURL(indexHtmlPath);
    const trustedDev = resolveTrustedDevRendererUrl();
    const allowedDevOrigin = trustedDev?.origin ?? null;

    const isMac = process.platform === 'darwin';
    const appIcon = nativeImage.createFromPath(APP_ICON_PATH);
    const getAdaptivePopoutBg = (): string =>
      nativeTheme.shouldUseDarkColors ? '#111113' : '#f5f5f7';

    const split = computeVncSplitWorkspaceBounds(resolveActiveWorkArea(mainWindow), false);

    const popoutWin = new BrowserWindow({
      x: split.popoutBounds.x,
      y: split.popoutBounds.y,
      width: split.popoutBounds.width,
      height: split.popoutBounds.height,
      minWidth: 620,
      minHeight: 500,
      show: !isSmokeTest,
      backgroundColor: getAdaptivePopoutBg(),
      title: `${APP_DISPLAY_NAME} · ${profile.name} — Claude Desktop`,
      ...(!appIcon.isEmpty() ? { icon: appIcon } : {}),
      ...(isMac
        ? {
            fullscreenable: false,
            titleBarStyle: 'hiddenInset' as const,
            trafficLightPosition: { x: 14, y: 14 },
          }
        : {}),
      webPreferences: {
        preload: preloadPath,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true,
        devTools: !isPackagedBuild,
        spellcheck: false,
        navigateOnDragDrop: false,
      },
    });

    const handlePopoutThemeUpdated = (): void => {
      if (!popoutWin.isDestroyed()) {
        popoutWin.setBackgroundColor(getAdaptivePopoutBg());
      }
    };
    nativeTheme.on('updated', handlePopoutThemeUpdated);

    popoutWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    popoutWin.webContents.on('will-navigate', (event, targetUrl) => {
      if (
        isAllowedPopoutNavigationUrl(
          targetUrl,
          profileId,
          allowedIndexFileUrl.pathname,
          allowedDevOrigin,
        )
      ) {
        return;
      }
      event.preventDefault();
    });

    vncPopoutWindows.set(profileId, popoutWin);
    openOrReuseTranslatorCompanionWindow(profileId, split.popoutBounds, split.companionBounds);

    const syncDockedCompanionOnMoveOrResize = (): void => {
      if (
        popoutWin.isDestroyed() ||
        syncingPopoutWindows.has(popoutWin) ||
        popoutWin.isMinimized() ||
        popoutWin.isFullScreen()
      ) {
        return;
      }
      const pBounds = popoutWin.getBounds();
      const workArea = resolveActiveWorkArea(popoutWin);
      // On macOS hiddenInset windows, clicking the green Zoom (+) button or double-clicking the titlebar
      // resizes the window to near-full workArea without always emitting 'maximize': shrink left & dock right!
      if (
        pBounds.width >= workArea.width - 32 &&
        pBounds.height >= workArea.height - 48 &&
        workArea.width >= 960
      ) {
        applyVncSplitAndOpenCompanion(popoutWin, profileId, true);
        return;
      }
      const companionWin = translatorCompanionWindows.get(profileId);
      if (!companionWin || companionWin.isDestroyed()) {
        return;
      }
      const cBounds = companionWin.getBounds();
      const gap = 8;
      const cWidth = Math.max(280, cBounds.width || 360);
      let nextX = pBounds.x + pBounds.width + gap;
      if (nextX + cWidth > workArea.x + workArea.width) {
        nextX = Math.max(workArea.x, workArea.x + workArea.width - cWidth);
      }
      if (
        cBounds.x !== nextX ||
        cBounds.y !== pBounds.y ||
        cBounds.width !== cWidth ||
        cBounds.height !== pBounds.height
      ) {
        companionWin.setBounds({
          x: nextX,
          y: pBounds.y,
          width: cWidth,
          height: pBounds.height,
        });
      }
    };

    popoutWin.on('maximize', () => {
      if (popoutWin.isDestroyed() || syncingPopoutWindows.has(popoutWin)) {
        return;
      }
      syncingPopoutWindows.add(popoutWin);
      try {
        if (popoutWin.isMaximized()) {
          popoutWin.unmaximize();
        }
      } finally {
        syncingPopoutWindows.delete(popoutWin);
      }
      applyVncSplitAndOpenCompanion(popoutWin, profileId, true);
    });
    popoutWin.on('move', syncDockedCompanionOnMoveOrResize);
    popoutWin.on('resize', syncDockedCompanionOnMoveOrResize);
    popoutWin.on('minimize', () => {
      const companionWin = translatorCompanionWindows.get(profileId);
      if (companionWin && !companionWin.isDestroyed()) {
        companionWin.hide();
      }
    });
    const showCompanionIfHidden = (): void => {
      const companionWin = translatorCompanionWindows.get(profileId);
      if (!isSmokeTest && companionWin && !companionWin.isDestroyed() && !companionWin.isVisible()) {
        companionWin.showInactive();
      }
    };
    popoutWin.on('restore', showCompanionIfHidden);
    popoutWin.on('focus', showCompanionIfHidden);

    popoutWin.on('closed', () => {
      nativeTheme.removeListener('updated', handlePopoutThemeUpdated);
      if (vncPopoutWindows.get(profileId) === popoutWin) {
        vncPopoutWindows.delete(profileId);
      }
      void service
        .listIsolatedWindows()
        .then((list) => {
          if (!list.some((w) => w.profileId === profileId)) {
            closeTranslatorCompanionWindowForProfile(profileId);
          }
        })
        .catch(() => {
          closeTranslatorCompanionWindowForProfile(profileId);
        });
    });

    try {
      if (trustedDev) {
        const devUrl = new URL(trustedDev.href);
        devUrl.searchParams.set('view', 'vnc-popout');
        devUrl.searchParams.set('profileId', profileId);
        await popoutWin.loadURL(devUrl.toString());
      } else {
        await popoutWin.loadFile(indexHtmlPath, {
          query: {
            view: 'vnc-popout',
            profileId,
          },
        });
      }
    } catch (err) {
      nativeTheme.removeListener('updated', handlePopoutThemeUpdated);
      if (vncPopoutWindows.get(profileId) === popoutWin) {
        vncPopoutWindows.delete(profileId);
      }
      if (!popoutWin.isDestroyed()) {
        popoutWin.destroy();
      }
      throw err;
    }

    if (cancelledPendingPopoutIds.has(profileId)) {
      cancelledPendingPopoutIds.delete(profileId);
      nativeTheme.removeListener('updated', handlePopoutThemeUpdated);
      if (vncPopoutWindows.get(profileId) === popoutWin) {
        vncPopoutWindows.delete(profileId);
      }
      if (!popoutWin.isDestroyed()) {
        popoutWin.destroy();
      }
      return { opened: false };
    }

    return { opened: true };
  })();

  pendingPopoutOpens.set(profileId, openTask);
  try {
    return await openTask;
  } finally {
    if (pendingPopoutOpens.get(profileId) === openTask) {
      pendingPopoutOpens.delete(profileId);
    }
    cancelledPendingPopoutIds.delete(profileId);
  }
}

function openOrReuseTranslatorCompanionWindow(
  paramsOrProfileId: CompanionWindowCreateParams | string,
  maybeParentBounds?: CompanionWindowBounds,
  exactCompanionBounds?: CompanionWindowBounds,
): BrowserWindow | null {
  const profileId =
    typeof paramsOrProfileId === 'string'
      ? paramsOrProfileId.trim()
      : paramsOrProfileId.profileId.trim();
  if (!profileId) {
    return null;
  }

  const parentBounds: CompanionWindowBounds =
    typeof paramsOrProfileId === 'string'
      ? (maybeParentBounds ?? { x: 80, y: 80, width: 1200, height: 820 })
      : (paramsOrProfileId.parentBounds ??
          paramsOrProfileId.bounds ?? { x: 80, y: 80, width: 1200, height: 820 });

  let targetBounds: CompanionWindowBounds;
  if (exactCompanionBounds) {
    targetBounds = { ...exactCompanionBounds };
  } else {
    targetBounds = {
      x: parentBounds.x + parentBounds.width + 8,
      y: parentBounds.y,
      width: 360,
      height: parentBounds.height,
    };
    if (typeof screen?.getDisplayMatching === 'function') {
      try {
        const workArea = screen.getDisplayMatching(parentBounds).workArea;
        if (targetBounds.x + targetBounds.width > workArea.x + workArea.width) {
          targetBounds.x = Math.max(
            workArea.x,
            workArea.x + workArea.width - targetBounds.width,
          );
        }
      } catch {
        // Fall back to unclamped bounds if display lookup fails
      }
    }
  }

  const existing = translatorCompanionWindows.get(profileId);
  if (existing && !existing.isDestroyed()) {
    existing.setBounds(targetBounds);
    if (!isSmokeTest && !existing.isVisible()) {
      existing.showInactive();
    }
    return existing;
  }

  const preloadIndexPath = path.resolve(__dirname, '..', 'preload', 'index.cjs');
  const indexHtmlPath = path.resolve(__dirname, '..', '..', 'dist-renderer', 'index.html');
  const allowedIndexFileUrl = pathToFileURL(indexHtmlPath);
  const trustedDev = resolveTrustedDevRendererUrl();
  const allowedDevOrigin = trustedDev?.origin ?? null;

  const appIcon = nativeImage.createFromPath(APP_ICON_PATH);
  const getAdaptiveCompanionBg = (): string =>
    nativeTheme.shouldUseDarkColors ? '#18181b' : '#f5f5f7';

  const companionWin = new BrowserWindow({
    x: targetBounds.x,
    y: targetBounds.y,
    width: targetBounds.width,
    height: targetBounds.height,
    minWidth: 280,
    minHeight: 240,
    show: false,
    backgroundColor: getAdaptiveCompanionBg(),
    title: '对话译文 · Claude-VM',
    ...(process.platform === 'darwin' ? { fullscreenable: false } : {}),
    ...(!appIcon.isEmpty() ? { icon: appIcon } : {}),
    webPreferences: {
      session: session.defaultSession,
      preload: preloadIndexPath,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      devTools: false,
      spellcheck: false,
      navigateOnDragDrop: false,
    },
  });

  companionWin.once('ready-to-show', () => {
    if (!isSmokeTest && !companionWin.isDestroyed()) {
      companionWin.showInactive();
    }
  });

  const handleCompanionThemeUpdated = (): void => {
    if (!companionWin.isDestroyed()) {
      companionWin.setBackgroundColor(getAdaptiveCompanionBg());
    }
  };
  nativeTheme.on('updated', handleCompanionThemeUpdated);

  companionWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  companionWin.webContents.on('will-navigate', (event, targetUrl) => {
    if (
      isAllowedCompanionNavigationUrl(
        targetUrl,
        profileId,
        allowedIndexFileUrl.pathname,
        allowedDevOrigin,
      )
    ) {
      return;
    }
    event.preventDefault();
  });

  translatorCompanionWindows.set(profileId, companionWin);
  companionWin.on('closed', () => {
    nativeTheme.removeListener('updated', handleCompanionThemeUpdated);
    if (translatorCompanionWindows.get(profileId) === companionWin) {
      translatorCompanionWindows.delete(profileId);
    }
  });

  if (trustedDev) {
    const devUrl = new URL(trustedDev.href);
    devUrl.searchParams.set('view', 'translator-companion');
    devUrl.searchParams.set('profileId', profileId);
    void companionWin.loadURL(devUrl.toString());
  } else {
    void companionWin.loadFile(indexHtmlPath, {
      query: {
        view: 'translator-companion',
        profileId,
      },
    });
  }

  return companionWin;
}

function registerDefaultSessionNetworkGuards(
  trustedDev: { href: string; origin: string } | null,
): void {
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });
  session.defaultSession.setPermissionCheckHandler(() => false);

  // Enforce strict dynamic Content-Security-Policy and dist-renderer jail on non-dev file:// responses
  if (!trustedDev) {
    const distRendererDir = path.resolve(__dirname, '..', '..', 'dist-renderer');
    const indexHtmlPath = path.join(distRendererDir, 'index.html');
    const normalizeFsPath = (fsPath: string): string =>
      process.platform === 'win32' || process.platform === 'darwin'
        ? fsPath.toLowerCase()
        : fsPath;
    const distRendererRealDir = fs.realpathSync.native(distRendererDir);
    const indexHtmlRealPath = fs.realpathSync.native(indexHtmlPath);
    const normalizedIndexRealPath = normalizeFsPath(indexHtmlRealPath);
    const cspMetaRegex = CSP_META_TAG_REGEX;

    const isInsideDistRenderer = (candidateRealPath: string): boolean => {
      const rel = path.relative(
        normalizeFsPath(distRendererRealDir),
        normalizeFsPath(candidateRealPath),
      );
      return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
    };

    session.defaultSession.protocol.handle('file', async (request) => {
      let parsed: URL;
      let resolvedFilePath: string;
      try {
        parsed = new URL(request.url);
        resolvedFilePath = path.resolve(fileURLToPath(parsed));
      } catch {
        return new Response('Bad Request', {
          status: 400,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }

      let realFilePath: string;
      try {
        realFilePath = await fs.promises.realpath(resolvedFilePath);
      } catch {
        return new Response('Not Found', {
          status: 404,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }

      if (!isInsideDistRenderer(realFilePath)) {
        return new Response('Forbidden', {
          status: 403,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }

      if (normalizeFsPath(realFilePath) === normalizedIndexRealPath) {
        const rawHtml = await fs.promises.readFile(indexHtmlRealPath, 'utf8');
        if (!cspMetaRegex.test(rawHtml)) {
          return new Response('Missing Content-Security-Policy meta tag in renderer bundle', {
            status: 500,
            headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          });
        }
        const allProfiles = deckService ? deckService.store.getState().profiles : [];
        const requestedView = parsed.searchParams.get('view')?.trim() ?? '';
        const requestedProfileId = parsed.searchParams.get('profileId')?.trim() ?? '';
        const scopedProfiles =
          requestedView === 'translator-companion'
            ? []
            : requestedView === 'vnc-popout'
              ? allProfiles.filter((p) => p.id === requestedProfileId)
              : allProfiles;
        if (requestedView !== 'vnc-popout' && requestedView !== 'translator-companion') {
          mainWindowAllowedWssOrigins = extractAllowedRemoteWssOrigins(scopedProfiles);
        }
        const fullCsp = buildMainConsoleCsp(scopedProfiles);
        const metaSafeCsp = fullCsp
          .replace(/;\s*frame-ancestors\s+'none'/gi, '')
          .replace(/"/g, '&quot;');
        const rewrittenHtml = rawHtml.replace(
          cspMetaRegex,
          () => `<meta http-equiv="Content-Security-Policy" content="${metaSafeCsp}" />`,
        );
        return new Response(rewrittenHtml, {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy': fullCsp,
          },
        });
      }

      return electronNet.fetch(pathToFileURL(realFilePath).href, {
        bypassCustomProtocolHandlers: true,
      });
    });

    session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
      const allProfiles = deckService ? deckService.store.getState().profiles : [];
      const auxProfileId = getAuxiliaryProfileIdForWebContentsId(details.webContentsId);
      const scopedProfiles = auxProfileId
        ? allProfiles.filter((p) => p.id === auxProfileId)
        : allProfiles;
      const sanitizedHeaders: Record<string, string[]> = {};
      for (const [key, value] of Object.entries(details.responseHeaders ?? {})) {
        if (key.toLowerCase() !== 'content-security-policy') {
          sanitizedHeaders[key] = value;
        }
      }
      sanitizedHeaders['Content-Security-Policy'] = [buildMainConsoleCsp(scopedProfiles)];
      callback({
        responseHeaders: sanitizedHeaders,
      });
    });
  }

  // Live fail-closed outbound request filter for the main console session (active in both production file:// and dev)
  session.defaultSession.webRequest.onBeforeRequest(
    { urls: ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*'] },
    (details, callback) => {
      const allProfiles = deckService ? deckService.store.getState().profiles : [];
      const auxProfileId = getAuxiliaryProfileIdForWebContentsId(details.webContentsId);
      const scopedProfiles = auxProfileId
        ? allProfiles.filter((p) => p.id === auxProfileId)
        : allProfiles;
      const allowed = isAllowedMainConsoleRequestUrl(
        details.url,
        scopedProfiles,
        trustedDev?.origin ?? null,
      );
      callback({ cancel: !allowed });
    },
  );
}

if (hasSingleInstanceLock) {
  void app
    .whenReady()
    .then(() => {
      if (typeof app.configureHostResolver === 'function') {
        app.configureHostResolver({
          secureDnsMode: 'off',
          enableBuiltInResolver: false,
          enableDnsOverHttps: false,
          enableBuiltInDnsClient: false,
        } as Parameters<typeof app.configureHostResolver>[0]);
      }

      if (process.platform === 'darwin' && app.dock) {
        if (isSmokeTest) {
          app.dock.hide();
        } else {
          const dockIcon = nativeImage.createFromPath(APP_ICON_PATH);
          if (!dockIcon.isEmpty()) {
            app.dock.setIcon(dockIcon);
          }
        }
      }
      if (!isSmokeTest) {
        installApplicationMenu();
      }

      const trustedDev = resolveTrustedDevRendererUrl();
      registerDefaultSessionNetworkGuards(trustedDev);

      if (isSmokeTest && !rawEnvDataDir) {
        throw new Error('CLAUDEDECK_DATA_DIR must be explicitly set when CLAUDEDECK_SMOKE_TEST=1.');
      }

      const dataDir =
        !isPackagedBuild && rawEnvDataDir
          ? path.resolve(rawEnvDataDir)
          : path.join(app.getPath('userData'), 'claude-vm-data');

      if (!isSmokeTest && !rawEnvDataDir) {
        migrateLegacyDesktopDataIfNeeded(dataDir);
      }

      const smokeLocalProxy = resolveSmokeLocalProxyConfig();

      const userDataDir = app.getPath('userData');
      sweepPendingProfilePartitionsBeforeSessionInit(userDataDir, dataDir);
      const isolatedWindowManager = new IsolatedWindowManager({
        preloadPath: path.resolve(__dirname, '..', 'preload', 'isolated-window.cjs'),
        userDataDir,
        show: !isSmokeTest,
        onWindowClosed: (closedProfileId: string) => {
          closeTranslatorCompanionWindowForProfile(closedProfileId);
          broadcastStateChanged(`isolated-window-closed:${closedProfileId}`);
        },
        onAccountTelemetrySignal: (signal) => {
          deckService?.ingestAccountTelemetrySignal(signal);
        },
      });
      activeIsolatedWindowManager = isolatedWindowManager;
      const isolatedResolver = toIsolatedTranslatorResolver(isolatedWindowManager);
      isolatedResolver.setCompanionWindowFactory?.((paramsOrId, maybeBounds) =>
        openOrReuseTranslatorCompanionWindow(paramsOrId, maybeBounds),
      );
      const embeddedBrowserManager = new EmbeddedBrowserManager({
        isolatedWindowManager,
        hostWindowResolver: () => (mainWindow && !mainWindow.isDestroyed() ? mainWindow : null),
        ensureProfileEgressVerified: async (prof) =>
          deckService!.ensureProfileReadyForEmbeddedBrowser(prof.id),
        onStateChanged: broadcastEmbeddedBrowserState,
        onWorkbenchNavigate: broadcastWorkbenchNavigate,
        onLoopbackOAuthCallback: (p) => deckService!.relayLoopbackOAuthToGuest(p),
        onClaudeProtocolCallback: (p) => deckService!.deliverClaudeProtocolToGuest(p),
        pushHostFileToVm: (profileId, hostFilePath, fileName) =>
          deckService!.pushHostFileToVm(profileId, hostFilePath, fileName),
      });
      activeEmbeddedBrowserManager = embeddedBrowserManager;

      const guestScriptsCandidates = [
        path.join(process.resourcesPath, 'guest'),
        path.resolve(__dirname, '..', '..', '..', '..', 'guest'),
      ];
      const guestScriptsDir =
        guestScriptsCandidates.find((candidate) =>
          fs.existsSync(path.join(candidate, 'profile-netns-init.sh')),
        ) ?? guestScriptsCandidates[1]!;

      type ExtendedDeckServiceInit = ConstructorParameters<typeof DeckService>[0] & {
        vncPopoutCloser?: (profileId: string) => void;
        onStateBroadcast?: (reason: string) => void;
      };
      const deckServiceOptions: ExtendedDeckServiceInit = {
        dataDir,
        userDataDir,
        appBundlePath: resolveCurrentAppBundlePath(),
        appVersion: app.isPackaged ? app.getVersion() : undefined,
        downloadsDir: app.getPath('downloads'),
        // Avoid macOS Keychain prompts on ad-hoc signed distributed .dmg builds by using
        // SecretVault's local 0600 AES-256-GCM (AAD-bound v2) store on darwin; keep silent OS DPAPI on Windows.
        safeStorage: isSmokeTest || process.platform === 'darwin' ? null : safeStorage,
        isolatedWindowManager,
        embeddedBrowserManager,
        onEmbeddedBrowserState: broadcastEmbeddedBrowserState,
        onWorkbenchNavigate: broadcastWorkbenchNavigate,
        onGuestTerminalEvent: broadcastGuestTerminalEvent,
        autoExecLima: !isSmokeTest,
        enableSubscriptionAutoRefresh: !isSmokeTest,
        guestScriptsDir,
        revealItemInFolder: (targetPath: string) => {
          shell.showItemInFolder(targetPath);
        },
        saveFilePicker: async (opts) => {
          const result =
            mainWindow && !mainWindow.isDestroyed()
              ? await dialog.showSaveDialog(mainWindow, {
                  title: opts.title,
                  defaultPath: opts.defaultPath,
                  ...(opts.filters ? { filters: opts.filters } : {}),
                })
              : await dialog.showSaveDialog({
                  title: opts.title,
                  defaultPath: opts.defaultPath,
                  ...(opts.filters ? { filters: opts.filters } : {}),
                });
          if (result.canceled || !result.filePath) {
            return null;
          }
          return result.filePath;
        },
        appUpdaterOptions: isSmokeTest
          ? {
              fetchImpl: async () =>
                new Response(
                  JSON.stringify({
                    tag_name: `v${app.getVersion()}`,
                    published_at: '2026-01-01T00:00:00.000Z',
                    body: 'Offline smoke test release stub',
                    assets: [],
                  }),
                  {
                    status: 200,
                    headers: { 'content-type': 'application/json' },
                  },
                ),
            }
          : undefined,
        vncPopoutOpener: async (profileId: string) => {
          if (!deckService) {
            return { opened: false };
          }
          return openVncPopoutWindowForProfile(deckService, profileId);
        },
        vncPopoutCloser: (profileId: string) => {
          closeVncPopoutWindowForProfile(profileId);
        },
        onStateBroadcast: (reason: string) => {
          broadcastStateChanged(reason);
        },
        ...(isSmokeTest && smokeLocalProxy
          ? { egressEndpointUrls: [smokeLocalProxy.geoIpUrl] }
          : {}),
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
      };
      deckService = new DeckService(deckServiceOptions);
      deckService.setEmbeddedBrowserManager(embeddedBrowserManager);
      const initialSidePanelOpen =
        deckService.store.getState().translationSettings?.isolatedSidePanelOpen ?? true;
      void Promise.resolve(
        isolatedResolver.setCompanionPanelEnabled?.(initialSidePanelOpen),
      ).catch(() => undefined);

      registerIpcHandlers(deckService, isolatedResolver);
      registerIsolatedTranslatorIpcHandlers(deckService, isolatedResolver, ipcMain);
      mainWindow = createMainWindow({
        show: !isSmokeTest,
        smokeService: isSmokeTest ? deckService : undefined,
        smokeIsolatedWindowManager: isSmokeTest ? isolatedWindowManager : undefined,
        smokeLocalProxy: isSmokeTest ? smokeLocalProxy : null,
      });

      app.on('activate', () => {
        if (!isSmokeTest && (!mainWindow || mainWindow.isDestroyed())) {
          mainWindow = createMainWindow();
        }
      });
    })
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      if (isSmokeTest) {
        process.stderr.write(`CLAUDEDECK_SMOKE_FAIL Startup error: ${message}\n`);
      } else {
        process.stderr.write(`Claude-VM main startup error: ${message}\n`);
      }
      if (deckService) {
        void deckService
          .shutdown()
          .catch(() => undefined)
          .finally(() => {
            app.exit(1);
          });
      } else {
        app.exit(1);
      }
    });
}

if (isElectronRuntime) {
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
      app.quit();
    }
  });

  app.on('before-quit', (event) => {
    closeAllVncPopoutWindows();
    closeAllTranslatorCompanionWindows();
    if (!deckService) {
      return;
    }
    if (shuttingDown) {
      if (shutdownPromise) {
        event.preventDefault();
      }
      return;
    }
    event.preventDefault();
    shuttingDown = true;
    shutdownPromise = deckService.shutdown().catch(() => undefined);
    void shutdownPromise.finally(() => {
      shutdownPromise = null;
      app.exit(0);
    });
  });

  const handleTerminationSignal = (): void => {
    closeAllVncPopoutWindows();
    closeAllTranslatorCompanionWindows();
    if (!deckService) {
      app.exit(0);
      return;
    }
    if (shuttingDown) {
      if (shutdownPromise) {
        void awaitBoundedShutdownPromise(shutdownPromise, 10_000).finally(() => {
          app.exit(0);
        });
      } else {
        app.exit(0);
      }
      return;
    }
    shuttingDown = true;
    shutdownPromise = deckService.shutdown().catch(() => undefined);
    void shutdownPromise.finally(() => {
      shutdownPromise = null;
      app.exit(0);
    });
  };
  process.once('SIGTERM', handleTerminationSignal);
  process.once('SIGINT', handleTerminationSignal);
}
