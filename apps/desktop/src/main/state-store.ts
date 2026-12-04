import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  ProfileSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
} from '@claudedeck/shared';

export interface DeckPersistedState {
  version: 1;
  profiles: Profile[];
  proxySources: ProxySource[];
  proxyNodes: ProxyNode[];
  proxyChains: ProxyChain[];
}

const TRANSIENT_STATUSES = new Set([
  'running',
  'provisioning',
  'verifying_egress',
  'stopping',
]);

function createEmptyState(): DeckPersistedState {
  return {
    version: 1,
    profiles: [],
    proxySources: [],
    proxyNodes: [],
    proxyChains: [],
  };
}

/**
 * Atomic JSON state persistence (`<dataDir>/state.json`) for profiles and proxy topology.
 * Automatically resets stale transient profile statuses (`running`, `provisioning`,
 * `verifying_egress`, `stopping`) to `stopped` on cold startup.
 */
export class DeckStateStore {
  private readonly dataDir: string;
  private readonly stateFilePath: string;
  private state: DeckPersistedState;

  constructor(options: { dataDir: string }) {
    this.dataDir = path.resolve(options.dataDir);
    this.stateFilePath = path.join(this.dataDir, 'state.json');
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    this.state = this.loadAndSanitizeColdStart();
  }

  public getState(): DeckPersistedState {
    return structuredClone(this.state);
  }

  public save(nextState: DeckPersistedState): void {
    const validated: DeckPersistedState = {
      version: 1,
      profiles: nextState.profiles.map((p) => ProfileSchema.parse(p)),
      proxySources: nextState.proxySources.map((s) => ProxySourceSchema.parse(s)),
      proxyNodes: nextState.proxyNodes.map((n) => ProxyNodeSchema.parse(n)),
      proxyChains: nextState.proxyChains.map((c) => ProxyChainSchema.parse(c)),
    };

    this.writeFileAtomically(validated);
    this.state = structuredClone(validated);
  }

  public mutate<T>(mutator: (draft: DeckPersistedState) => T): T {
    const draft = this.getState();
    const result = mutator(draft);
    this.save(draft);
    return result;
  }

  private loadAndSanitizeColdStart(): DeckPersistedState {
    if (!fs.existsSync(this.stateFilePath)) {
      const initial = createEmptyState();
      this.writeFileAtomically(initial);
      return initial;
    }

    const raw = fs.readFileSync(this.stateFilePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<DeckPersistedState>;

    let dirty = false;
    const rawProfiles = Array.isArray(parsed.profiles) ? parsed.profiles : [];
    const profiles: Profile[] = rawProfiles.map((item) => {
      const validated = ProfileSchema.parse(item);
      if (TRANSIENT_STATUSES.has(validated.status)) {
        dirty = true;
        return {
          ...validated,
          status: 'stopped',
          updatedAt: new Date().toISOString(),
        };
      }
      return validated;
    });

    const proxySources = (Array.isArray(parsed.proxySources) ? parsed.proxySources : []).map((s) =>
      ProxySourceSchema.parse(s),
    );
    const proxyNodes = (Array.isArray(parsed.proxyNodes) ? parsed.proxyNodes : []).map((n) =>
      ProxyNodeSchema.parse(n),
    );
    const proxyChains = (Array.isArray(parsed.proxyChains) ? parsed.proxyChains : []).map((c) =>
      ProxyChainSchema.parse(c),
    );

    const loaded: DeckPersistedState = {
      version: 1,
      profiles,
      proxySources,
      proxyNodes,
      proxyChains,
    };

    if (dirty) {
      this.writeFileAtomically(loaded);
    }

    return loaded;
  }

  private writeFileAtomically(payload: DeckPersistedState): void {
    const serialized = `${JSON.stringify(payload, null, 2)}\n`;
    const tmpPath = `${this.stateFilePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, this.stateFilePath);
  }
}
