import { contextBridge, ipcRenderer } from 'electron';
import { IPC_CHANNELS, } from '@claudedeck/shared';
const bridgeApi = {
    listProfiles() {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_LIST);
    },
    createProfile(input) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_CREATE, input);
    },
    updateProfile(input) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_UPDATE, input);
    },
    deleteProfile(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_DELETE, profileId);
    },
    cloneProfile(profileId, newName) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_CLONE, profileId, newName);
    },
    resetProfileIdentity(profileId, mode) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_RESET_IDENTITY, profileId, mode);
    },
    previewFingerprint() {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_PREVIEW_FINGERPRINT);
    },
    addAuthorizedMount(profileId, mount) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_ADD_MOUNT, profileId, mount);
    },
    removeAuthorizedMount(profileId, mountId) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_REMOVE_MOUNT, profileId, mountId);
    },
    pickProjectDirectory() {
        return ipcRenderer.invoke(IPC_CHANNELS.PROFILES_PICK_DIRECTORY);
    },
    getProxiesState() {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_STATE);
    },
    importProxyContent(input) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_IMPORT_CONTENT, input);
    },
    addManualProxy(input) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_ADD_MANUAL, input);
    },
    deleteProxySource(sourceId) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_DELETE_SOURCE, sourceId);
    },
    saveProxyChain(input) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_SAVE_CHAIN, input);
    },
    deleteProxyChain(chainId) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_DELETE_CHAIN, chainId);
    },
    probeNodesLatency(nodeIds) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_PROBE_LATENCY, nodeIds);
    },
    verifyProfileEgress(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.PROXIES_VERIFY_PROFILE_EGRESS, profileId);
    },
    startProfileRuntime(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_START, profileId);
    },
    stopProfileRuntime(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_STOP, profileId);
    },
    openWorkbenchSurface(profileId, surface) {
        return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_OPEN_SURFACE, profileId, surface);
    },
    getRuntimeStatus(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_STATUS, profileId);
    },
    getProfileDiagnostics(profileId) {
        return ipcRenderer.invoke(IPC_CHANNELS.RUNTIME_DIAGNOSTICS, profileId);
    },
};
contextBridge.exposeInMainWorld('claudedeck', Object.freeze(bridgeApi));
//# sourceMappingURL=index.js.map