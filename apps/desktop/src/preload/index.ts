import { contextBridge, ipcRenderer } from 'electron';
import {
  IPC_CHANNELS,
  type AddManualProxyInput,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type EgressCheckResult,
  type FingerprintIdentity,
  type ImportProxyContentInput,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProxiesStateSnapshot,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type SaveProxyChainInput,
  type UpdateProfileInput,
  type WorkbenchSurface,
} from '@claudedeck/shared';

const bridgeApi: ClaudeDeckBridgeApi = {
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
  getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_STATUS, profileId);
  },
  getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport> {
    return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_DIAGNOSTICS, profileId);
  },
};

contextBridge.exposeInMainWorld('claudedeck', Object.freeze(bridgeApi));
