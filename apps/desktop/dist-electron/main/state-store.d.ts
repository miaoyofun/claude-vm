import { type Profile, type ProxyChain, type ProxyNode, type ProxySource } from '@claudedeck/shared';
export interface DeckPersistedState {
    version: 1;
    profiles: Profile[];
    proxySources: ProxySource[];
    proxyNodes: ProxyNode[];
    proxyChains: ProxyChain[];
}
/**
 * Atomic JSON state persistence (`<dataDir>/state.json`) for profiles and proxy topology.
 * Automatically resets stale transient profile statuses (`running`, `provisioning`,
 * `verifying_egress`, `stopping`) to `stopped` on cold startup.
 */
export declare class DeckStateStore {
    private readonly dataDir;
    private readonly stateFilePath;
    private state;
    constructor(options: {
        dataDir: string;
    });
    getState(): DeckPersistedState;
    save(nextState: DeckPersistedState): void;
    mutate<T>(mutator: (draft: DeckPersistedState) => T): T;
    private loadAndSanitizeColdStart;
    private writeFileAtomically;
}
//# sourceMappingURL=state-store.d.ts.map