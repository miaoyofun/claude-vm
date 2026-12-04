import { probeNodeTcpLatency, verifyExitThroughProxy } from '@claudedeck/proxy-core';
import { type AddManualProxyInput, type ClaudeDeckBridgeApi, type CreateProfileInput, type EgressCheckResult, type FingerprintIdentity, type ImportProxyContentInput, type Profile, type ProfileDiagnosticsReport, type ProxiesStateSnapshot, type ProxyChain, type ProxyNode, type ResetIdentityMode, type RuntimeInstanceInfo, type SaveProxyChainInput, type UpdateProfileInput, type WorkbenchSurface } from '@claudedeck/shared';
import { SecretVault, type SafeStorageAdapter } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';
export declare const SENSITIVE_OUTBOUND_KEYS: readonly ["password", "uuid", "private-key", "privateKeyPem", "obfs-password", "auth", "auth-str", "token"];
export declare function extractAndStripNodeSecrets(outboundConfig: Record<string, unknown>): {
    sanitizedOutbound: Record<string, unknown>;
    secretPayload: Record<string, unknown>;
};
export declare function isForbiddenSubscriptionIp(rawIp: string): boolean;
export declare function isPrivateOrLoopbackHost(hostname: string): boolean;
export interface RuntimeDriverLike {
    start(profile: Profile, secretLookup?: (secretId: string) => string | null): Promise<RuntimeInstanceInfo>;
    stop(profileId: string): Promise<RuntimeInstanceInfo>;
    openSurface(profileId: string, surface: WorkbenchSurface): Promise<RuntimeInstanceInfo>;
    getStatus(profileId: string): RuntimeInstanceInfo | null;
    removeProfileArtifacts?(profileId: string): void;
}
export interface MihomoManagerLike {
    findBinaryPath(): string | null;
    isRunning(): boolean;
    applyConfig(params: {
        nodes: readonly ProxyNode[];
        chains: readonly ProxyChain[];
        profileBindings: ReadonlyArray<{
            profileId: string;
            binding: Profile['proxy'];
        }>;
    }): Promise<{
        running: boolean;
        binaryPath: string | null;
        configPath: string;
        fallbackBridgePorts: number[];
    }>;
    stop(): Promise<void>;
}
export interface DeckServiceOptions {
    dataDir: string;
    safeStorage?: SafeStorageAdapter | null;
    directoryPicker?: () => Promise<string | null>;
    httpsFetch?: (url: string) => Promise<string>;
    mihomoManager?: MihomoManagerLike;
    runtimeManager?: RuntimeDriverLike;
    verifyExitFn?: typeof verifyExitThroughProxy;
    probeLatencyFn?: typeof probeNodeTcpLatency;
}
export declare class DeckService implements ClaudeDeckBridgeApi {
    readonly dataDir: string;
    readonly vault: SecretVault;
    readonly store: DeckStateStore;
    private readonly directoryPicker?;
    private readonly httpsFetch;
    private readonly mihomo;
    private readonly runtimeManager;
    private readonly verifyExitFn;
    private readonly probeLatencyFn;
    private readonly lastEgressByProfile;
    constructor(options: DeckServiceOptions);
    listProfiles(): Promise<Profile[]>;
    previewFingerprint(): Promise<FingerprintIdentity>;
    createProfile(rawInput: CreateProfileInput): Promise<Profile>;
    updateProfile(rawInput: UpdateProfileInput): Promise<Profile>;
    deleteProfile(profileId: string): Promise<void>;
    cloneProfile(profileId: string, newName?: string): Promise<Profile>;
    resetProfileIdentity(profileId: string, rawMode: ResetIdentityMode): Promise<Profile>;
    addAuthorizedMount(profileId: string, mount: {
        hostPath: string;
        guestAlias: string;
        readOnly?: boolean;
    }): Promise<Profile>;
    removeAuthorizedMount(profileId: string, mountId: string): Promise<Profile>;
    pickProjectDirectory(): Promise<string | null>;
    getProxiesState(): Promise<ProxiesStateSnapshot>;
    importProxyContent(rawInput: ImportProxyContentInput): Promise<ProxiesStateSnapshot>;
    addManualProxy(rawInput: AddManualProxyInput): Promise<ProxiesStateSnapshot>;
    deleteProxySource(sourceId: string): Promise<ProxiesStateSnapshot>;
    saveProxyChain(rawInput: SaveProxyChainInput): Promise<ProxiesStateSnapshot>;
    deleteProxyChain(chainId: string): Promise<ProxiesStateSnapshot>;
    probeNodesLatency(nodeIds?: string[]): Promise<ProxiesStateSnapshot>;
    verifyProfileEgress(profileId: string): Promise<EgressCheckResult>;
    startProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
    stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
    openWorkbenchSurface(profileId: string, rawSurface: WorkbenchSurface): Promise<RuntimeInstanceInfo>;
    getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null>;
    getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport>;
    shutdown(): Promise<void>;
    private assertValidProxyTarget;
    private cleanupProfileRuntimeArtifacts;
    private migratePlaintextNodeSecretsIfNeeded;
    private rehydrateProxyNode;
    private syncMihomoSidecar;
    private syncMihomoSidecarSafe;
}
//# sourceMappingURL=deck-service.d.ts.map