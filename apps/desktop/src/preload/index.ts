import { contextBridge, ipcRenderer, webUtils, type IpcRendererEvent } from 'electron';
import {
  IPC_CHANNELS,
  type AccountDispatchDecision,
  type AddManualProxyInput,
  type AppUpdateStatus,
  type CheckAppUpdatesInput,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type DispatchAccountInput,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type EgressCheckResult,
  type EgressWatchdogState,
  type EmbeddedBrowserStateSnapshot,
  type ExportProfilesBackupInput,
  type ExportTranslationHistoryInput,
  type ExportTranslationHistoryResult,
  type FingerprintIdentity,
  type FleetAuditReport,
  type GetGuestPackageInfoInput,
  type GuestPackageInfoResult,
  type GuestTerminalOutputEvent,
  type GuestTerminalSessionSnapshot,
  type HandoffAccountSessionInput,
  type HandoffAccountSessionResult,
  type HostClipboardImageResult,
  type HostRuntimeCapabilities,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type InstallAppUpdateInput,
  type InstallAppUpdateResult,
  type InstallLimaInput,
  type InstallMihomoInput,
  type IsolatedWindowInfo,
  type JailedMountDirEntry,
  type JailedMountFilePreview,
  type LimaInstallInfo,
  type LimaInstallResult,
  type ListGuestFilesInput,
  type ListGuestFilesResult,
  type ListJailedMountDirInput,
  type LocalProxyClientDiscovery,
  type ManageEgressWatchdogInput,
  type ManageEmbeddedBrowserInput,
  type ManageGuestTerminalInput,
  type ManageProfileSnapshotsInput,
  type ManageProfileSnapshotsResult,
  type MihomoInstallInfo,
  type MihomoInstallResult,
  type OpenHostTerminalResult,
  type OpenIsolatedWindowInput,
  type PasteVncImageInput,
  type PasteVncImageResult,
  type PrepareBaseVmInput,
  type PrepareBaseVmResult,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProfileTranslationStreamSnapshot,
  type ProvisionRemoteVpsInput,
  type ProvisionRemoteVpsResult,
  type ProxiesStateSnapshot,
  type PruneCachesInput,
  type PruneCachesResult,
  type PullGuestFileInput,
  type PullGuestFileResult,
  type ReadJailedMountFileInput,
  type RefreshProxySourceResult,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type SaveProxyChainInput,
  type StorageDiagnosticsReport,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslationStateSnapshot,
  type UpdateClaudeAccountMetaInput,
  type UpdateProfileInput,
  type UpdateProxySourceInput,
  type UpdateTranslationSettingsInput,
  type UpgradeGuestPackagesInput,
  type UpgradeGuestPackagesResult,
  type VerifyAllProfilesEgressInput,
  type VerifyAllProfilesEgressResult,
  type VncTranslatorControlCommand,
  type VncTranslatorControlResult,
  type WorkbenchNavigationEvent,
  type WorkbenchSurface,
} from '@claudedeck/shared';

const STATE_CHANGED_EVENT_CHANNEL = 'claudedeck:event:state-changed';
const VNC_CONTROL_EVENT_CHANNEL = 'claudedeck:event:vnc-control';
const EMBEDDED_BROWSER_STATE_EVENT_CHANNEL = 'claudedeck:event:embedded-browser-state';
const WORKBENCH_NAVIGATE_EVENT_CHANNEL = 'claudedeck:event:workbench-navigate';
const GUEST_TERMINAL_EVENT_CHANNEL = 'claudedeck:event:guest-terminal';

type PreloadClaudeDeckBridgeApi = ClaudeDeckBridgeApi & {
  onStateChanged: (listener: () => void) => () => void;
  onVncControlCommand: (listener: (command: VncTranslatorControlCommand) => void) => () => void;
  onEmbeddedBrowserState: (listener: (state: EmbeddedBrowserStateSnapshot) => void) => () => void;
  onWorkbenchNavigate: (listener: (event: WorkbenchNavigationEvent) => void) => () => void;
  onGuestTerminalEvent: (listener: (event: GuestTerminalOutputEvent) => void) => () => void;
};

const bridgeApi: PreloadClaudeDeckBridgeApi = {
  listProfiles(): Promise<Profile[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_LIST);
  },
  createProfile(input: CreateProfileInput): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_CREATE, input);
  },
  updateProfile(input: UpdateProfileInput): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_UPDATE, input);
  },
  deleteProfile(profileId: string): Promise<void> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_DELETE, profileId);
  },
  cloneProfile(profileId: string, newName?: string): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_CLONE, profileId, newName);
  },
  resetProfileIdentity(profileId: string, mode: ResetIdentityMode): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_RESET_IDENTITY, profileId, mode);
  },
  previewFingerprint(): Promise<FingerprintIdentity> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_PREVIEW_FINGERPRINT);
  },
  addAuthorizedMount(
    profileId: string,
    mount: { hostPath: string; guestAlias: string; readOnly?: boolean },
  ): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_ADD_MOUNT, profileId, mount);
  },
  removeAuthorizedMount(profileId: string, mountId: string): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_REMOVE_MOUNT, profileId, mountId);
  },
  pickProjectDirectory(): Promise<string | null> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_PICK_DIRECTORY);
  },

  getProxiesState(): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_STATE);
  },
  importProxyContent(input: ImportProxyContentInput): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_IMPORT_CONTENT, input);
  },
  addManualProxy(input: AddManualProxyInput): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_ADD_MANUAL, input);
  },
  deleteProxySource(sourceId: string): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_DELETE_SOURCE, sourceId);
  },
  saveProxyChain(input: SaveProxyChainInput): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_SAVE_CHAIN, input);
  },
  deleteProxyChain(chainId: string): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_DELETE_CHAIN, chainId);
  },
  probeNodesLatency(nodeIds?: string[]): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_PROBE_LATENCY, nodeIds);
  },
  verifyProfileEgress(profileId: string): Promise<EgressCheckResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_VERIFY_PROFILE_EGRESS, profileId);
  },
  refreshProxySource(sourceId: string): Promise<RefreshProxySourceResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_REFRESH_SOURCE, { sourceId });
  },
  updateProxySource(input: UpdateProxySourceInput): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_UPDATE_SOURCE, input);
  },
  verifyAllProfilesEgress(
    input?: VerifyAllProfilesEgressInput,
  ): Promise<VerifyAllProfilesEgressResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_VERIFY_ALL_EGRESS, input);
  },
  discoverLocalProxyClients(): Promise<LocalProxyClientDiscovery[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_DISCOVER_LOCAL);
  },
  importLocalProxyClient(clientId: string): Promise<ProxiesStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_IMPORT_LOCAL_CLIENT, clientId);
  },
  getMihomoInstallInfo(): Promise<MihomoInstallInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_MIHOMO_INSTALL_INFO);
  },
  installMihomoBinary(input?: InstallMihomoInput): Promise<MihomoInstallResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_INSTALL_MIHOMO, input);
  },

  updateClaudeAccountMeta(input: UpdateClaudeAccountMetaInput): Promise<Profile> {
    return ipcRenderer.invoke(IPC_CHANNELS.ACCOUNTS_UPDATE_META, input);
  },
  dispatchNextClaudeAccount(
    input?: Partial<DispatchAccountInput>,
  ): Promise<AccountDispatchDecision> {
    return ipcRenderer.invoke(IPC_CHANNELS.ACCOUNTS_DISPATCH_NEXT, input);
  },
  handoffAccountSession(
    input: HandoffAccountSessionInput,
  ): Promise<HandoffAccountSessionResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.ACCOUNTS_HANDOFF_SESSION, input);
  },

  startProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_START, profileId);
  },
  stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_STOP, profileId);
  },
  openWorkbenchSurface(
    profileId: string,
    surface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_OPEN_SURFACE, profileId, surface);
  },
  openVncPopoutWindow(profileId: string): Promise<{ opened: boolean }> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_OPEN_VNC_WINDOW, profileId);
  },
  openHostTerminal(profileId: string): Promise<OpenHostTerminalResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_OPEN_HOST_TERMINAL, profileId);
  },
  dropFilesToVnc(
    input: DropVncFilesInput,
    rawDomFiles?: readonly unknown[],
  ): Promise<DropVncFilesResult> {
    const enrichedFiles = Array.isArray(input.files)
      ? input.files.map((item, idx) => {
          // Security (MEDIUM-3): Never trust raw string hostPath from renderer IPC;
          // derive hostPath exclusively from genuine DOM File handles via webUtils.getPathForFile.
          const { hostPath: _ignoredRendererPath, ...safeItem } = item;
          void _ignoredRendererPath;
          const rawFile = rawDomFiles?.[idx];
          if (rawFile && typeof webUtils?.getPathForFile === 'function') {
            try {
              const resolvedPath = webUtils.getPathForFile(rawFile as File);
              if (typeof resolvedPath === 'string' && resolvedPath.trim().length > 0) {
                return { ...safeItem, hostPath: resolvedPath };
              }
            } catch {
              // Fall back to base64Data if provided
            }
          }
          return safeItem;
        })
      : [];
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_DROP_VNC_FILES, {
      ...input,
      files: enrichedFiles,
    });
  },
  pasteImageToVnc(input: PasteVncImageInput): Promise<PasteVncImageResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_PASTE_VNC_IMAGE, input);
  },
  getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_STATUS, profileId);
  },
  getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_DIAGNOSTICS, profileId);
  },
  getHostRuntimeCapabilities(): Promise<HostRuntimeCapabilities> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_HOST_CAPABILITIES);
  },
  getLimaInstallInfo(): Promise<LimaInstallInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_LIMA_INSTALL_INFO);
  },
  installLimaRuntime(input?: InstallLimaInput): Promise<LimaInstallResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_INSTALL_LIMA, input);
  },
  prepareLimaBaseVm(input?: Partial<PrepareBaseVmInput>): Promise<PrepareBaseVmResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_PREPARE_BASE_VM, input);
  },
  listGuestFiles(
    input: Partial<ListGuestFilesInput> & { profileId: string },
  ): Promise<ListGuestFilesResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_LIST_GUEST_FILES, input);
  },
  pullGuestFile(
    input: Partial<PullGuestFileInput> & { profileId: string; relativePath: string },
  ): Promise<PullGuestFileResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_PULL_GUEST_FILE, input);
  },
  getGuestPackageInfo(input?: Partial<GetGuestPackageInfoInput>): Promise<GuestPackageInfoResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_GUEST_PACKAGE_INFO, input);
  },
  upgradeGuestPackages(input: UpgradeGuestPackagesInput): Promise<UpgradeGuestPackagesResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_UPGRADE_GUEST_PACKAGES, input);
  },
  manageProfileSnapshots(
    input: ManageProfileSnapshotsInput,
  ): Promise<ManageProfileSnapshotsResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_MANAGE_SNAPSHOTS, input);
  },
  provisionRemoteVps(input: ProvisionRemoteVpsInput): Promise<ProvisionRemoteVpsResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_PROVISION_REMOTE_VPS, input);
  },

  openIsolatedWindow(input: OpenIsolatedWindowInput): Promise<IsolatedWindowInfo> {
    return ipcRenderer.invoke(IPC_CHANNELS.WINDOW_OPEN_ISOLATED, input);
  },
  closeIsolatedWindow(profileId: string): Promise<void> {
    return ipcRenderer.invoke(IPC_CHANNELS.WINDOW_CLOSE_ISOLATED, profileId);
  },
  tileIsolatedWindows(profileIds: [string, string]): Promise<IsolatedWindowInfo[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.WINDOW_TILE_SIDE_BY_SIDE, profileIds);
  },
  listIsolatedWindows(): Promise<IsolatedWindowInfo[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.WINDOW_LIST_OPEN);
  },

  listJailedMountDir(input: ListJailedMountDirInput): Promise<JailedMountDirEntry[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.MOUNTS_LIST_DIR, input);
  },
  readJailedMountFile(input: ReadJailedMountFileInput): Promise<JailedMountFilePreview> {
    return ipcRenderer.invoke(IPC_CHANNELS.MOUNTS_READ_FILE, input);
  },

  runFleetIsolationAudit(): Promise<FleetAuditReport> {
    return ipcRenderer.invoke(IPC_CHANNELS.AUDIT_FLEET);
  },
  manageEgressWatchdog(
    input?: Partial<ManageEgressWatchdogInput>,
  ): Promise<EgressWatchdogState> {
    return ipcRenderer.invoke(IPC_CHANNELS.SECURITY_WATCHDOG_STATUS, input);
  },
  exportProfilesBackup(
    input: ExportProfilesBackupInput,
  ): Promise<{ payload: string; count: number }> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_EXPORT_BACKUP, input);
  },
  importProfilesBackup(input: ImportProfilesBackupInput): Promise<Profile[]> {
    return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_IMPORT_BACKUP, input);
  },

  getStorageDiagnostics(): Promise<StorageDiagnosticsReport> {
    return ipcRenderer.invoke(IPC_CHANNELS.STORAGE_DIAGNOSTICS);
  },
  pruneCaches(input?: Partial<PruneCachesInput>): Promise<PruneCachesResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.STORAGE_PRUNE_CACHES, input);
  },

  getTranslationState(): Promise<TranslationStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_GET_STATE);
  },
  updateTranslationSettings(
    input: UpdateTranslationSettingsInput,
  ): Promise<TranslationStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_UPDATE_SETTINGS, input);
  },
  translateText(input: TranslateTextInput): Promise<TranslateTextResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_TRANSLATE_TEXT, input);
  },
  getProfileTranslationStream(profileId: string): Promise<ProfileTranslationStreamSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_GET_STREAM, profileId);
  },
  clearProfileTranslationStream(profileId: string, clearCache?: boolean): Promise<void> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_CLEAR_STREAM, profileId, clearCache);
  },
  controlVncDesktop(input: VncTranslatorControlCommand): Promise<VncTranslatorControlResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_CONTROL_VNC, input);
  },
  exportTranslationHistory(
    input: Partial<ExportTranslationHistoryInput> & { profileId: string },
  ): Promise<ExportTranslationHistoryResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.TRANSLATION_EXPORT_HISTORY, input);
  },
  checkAppUpdates(input?: Partial<CheckAppUpdatesInput>): Promise<AppUpdateStatus> {
    return ipcRenderer.invoke(IPC_CHANNELS.APP_CHECK_UPDATES, input);
  },
  installAppUpdate(input?: Partial<InstallAppUpdateInput>): Promise<InstallAppUpdateResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.APP_INSTALL_UPDATE, input);
  },

  manageEmbeddedBrowser(input: ManageEmbeddedBrowserInput): Promise<EmbeddedBrowserStateSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.BROWSER_EMBEDDED_MANAGE, input);
  },
  manageGuestTerminal(input: ManageGuestTerminalInput): Promise<GuestTerminalSessionSnapshot> {
    return ipcRenderer.invoke(IPC_CHANNELS.TERMINAL_GUEST_MANAGE, input);
  },

  readClipboardText(options?: { userInitiated?: boolean; profileId?: string }): Promise<string> {
    return ipcRenderer.invoke(IPC_CHANNELS.CLIPBOARD_READ_TEXT, options);
  },
  writeClipboardText(text: string, options?: { profileId?: string }): Promise<void> {
    return ipcRenderer.invoke(IPC_CHANNELS.CLIPBOARD_WRITE_TEXT, text, options);
  },
  readHostClipboardImagePng(): Promise<HostClipboardImageResult> {
    return ipcRenderer.invoke(IPC_CHANNELS.CLIPBOARD_READ_IMAGE_PNG);
  },
  onStateChanged(listener: () => void): () => void {
    if (typeof listener !== 'function') {
      return () => undefined;
    }
    const wrapped = (): void => {
      listener();
    };
    ipcRenderer.on(STATE_CHANGED_EVENT_CHANNEL, wrapped);
    return () => {
      ipcRenderer.removeListener(STATE_CHANGED_EVENT_CHANNEL, wrapped);
    };
  },
  onVncControlCommand(listener: (command: VncTranslatorControlCommand) => void): () => void {
    if (typeof listener !== 'function') {
      return () => undefined;
    }
    const wrapped = (_event: IpcRendererEvent, payload: unknown): void => {
      if (
        payload &&
        typeof payload === 'object' &&
        typeof (payload as Record<string, unknown>).action === 'string' &&
        typeof (payload as Record<string, unknown>).profileId === 'string'
      ) {
        listener(payload as VncTranslatorControlCommand);
      }
    };
    ipcRenderer.on(VNC_CONTROL_EVENT_CHANNEL, wrapped);
    return () => {
      ipcRenderer.removeListener(VNC_CONTROL_EVENT_CHANNEL, wrapped);
    };
  },
  onEmbeddedBrowserState(listener: (state: EmbeddedBrowserStateSnapshot) => void): () => void {
    if (typeof listener !== 'function') {
      return () => undefined;
    }
    const wrapped = (_event: IpcRendererEvent, payload: unknown): void => {
      if (
        payload &&
        typeof payload === 'object' &&
        typeof (payload as Record<string, unknown>).profileId === 'string' &&
        typeof (payload as Record<string, unknown>).partition === 'string' &&
        typeof (payload as Record<string, unknown>).viewportVisible === 'boolean' &&
        typeof (payload as Record<string, unknown>).unreadRedirectCount === 'number' &&
        Array.isArray((payload as Record<string, unknown>).tabs)
      ) {
        listener(payload as EmbeddedBrowserStateSnapshot);
      }
    };
    ipcRenderer.on(EMBEDDED_BROWSER_STATE_EVENT_CHANNEL, wrapped);
    return () => {
      ipcRenderer.removeListener(EMBEDDED_BROWSER_STATE_EVENT_CHANNEL, wrapped);
    };
  },
  onWorkbenchNavigate(listener: (event: WorkbenchNavigationEvent) => void): () => void {
    if (typeof listener !== 'function') {
      return () => undefined;
    }
    const wrapped = (_event: IpcRendererEvent, payload: unknown): void => {
      if (
        payload &&
        typeof payload === 'object' &&
        typeof (payload as Record<string, unknown>).profileId === 'string' &&
        typeof (payload as Record<string, unknown>).targetView === 'string' &&
        typeof (payload as Record<string, unknown>).reason === 'string'
      ) {
        listener(payload as WorkbenchNavigationEvent);
      }
    };
    ipcRenderer.on(WORKBENCH_NAVIGATE_EVENT_CHANNEL, wrapped);
    return () => {
      ipcRenderer.removeListener(WORKBENCH_NAVIGATE_EVENT_CHANNEL, wrapped);
    };
  },
  onGuestTerminalEvent(listener: (event: GuestTerminalOutputEvent) => void): () => void {
    if (typeof listener !== 'function') {
      return () => undefined;
    }
    const wrapped = (_event: IpcRendererEvent, payload: unknown): void => {
      if (
        payload &&
        typeof payload === 'object' &&
        typeof (payload as Record<string, unknown>).profileId === 'string' &&
        typeof (payload as Record<string, unknown>).sessionId === 'string' &&
        ((payload as Record<string, unknown>).kind === 'data' ||
          (payload as Record<string, unknown>).kind === 'exit')
      ) {
        listener(payload as GuestTerminalOutputEvent);
      }
    };
    ipcRenderer.on(GUEST_TERMINAL_EVENT_CHANNEL, wrapped);
    return () => {
      ipcRenderer.removeListener(GUEST_TERMINAL_EVENT_CHANNEL, wrapped);
    };
  },
};

contextBridge.exposeInMainWorld('claudedeck', Object.freeze(bridgeApi));
