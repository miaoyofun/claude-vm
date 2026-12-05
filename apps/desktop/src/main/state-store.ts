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
  private readonly backupFilePath: string;
  private state: DeckPersistedState;

  constructor(options: { dataDir: string }) {
    this.dataDir = path.resolve(options.dataDir);
    this.stateFilePath = path.join(this.dataDir, 'state.json');
    this.backupFilePath = path.join(this.dataDir, 'state.json.bak');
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

  private parseAndSanitizeRawState(raw: string): {
    loaded: DeckPersistedState;
    dirty: boolean;
  } {
    const parsedUnknown: unknown = JSON.parse(raw);
    if (
      typeof parsedUnknown !== 'object' ||
      parsedUnknown === null ||
      Array.isArray(parsedUnknown)
    ) {
      throw new Error('Invalid persisted state: expected root JSON object.');
    }
    const parsed = parsedUnknown as Partial<DeckPersistedState>;

    if (parsed.profiles !== undefined && !Array.isArray(parsed.profiles)) {
      throw new Error('Invalid persisted state: "profiles" must be an array.');
    }
    if (parsed.proxySources !== undefined && !Array.isArray(parsed.proxySources)) {
      throw new Error('Invalid persisted state: "proxySources" must be an array.');
    }
    if (parsed.proxyNodes !== undefined && !Array.isArray(parsed.proxyNodes)) {
      throw new Error('Invalid persisted state: "proxyNodes" must be an array.');
    }
    if (parsed.proxyChains !== undefined && !Array.isArray(parsed.proxyChains)) {
      throw new Error('Invalid persisted state: "proxyChains" must be an array.');
    }

    let dirty = false;
    const rawProfiles = Array.isArray(parsed.profiles) ? parsed.profiles : [];
    const profiles: Profile[] = rawProfiles.map((item) => {
      const validated = ProfileSchema.parse(item);
      const isTransient = TRANSIENT_STATUSES.has(validated.status);
      const hasStaleActiveSessions = validated.claudeAccount.activeSessionCount > 0;
      if (isTransient || hasStaleActiveSessions) {
        dirty = true;
        return {
          ...validated,
          status: isTransient ? 'stopped' : validated.status,
          claudeAccount: {
            ...validated.claudeAccount,
            activeSessionCount: 0,
          },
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

    return {
      loaded: {
        version: 1,
        profiles,
        proxySources,
        proxyNodes,
        proxyChains,
      },
      dirty,
    };
  }

  private tryReadValidBackup(): DeckPersistedState | null {
    if (!fs.existsSync(this.backupFilePath)) {
      return null;
    }
    try {
      const bakRaw = fs.readFileSync(this.backupFilePath, 'utf8');
      return this.parseAndSanitizeRawState(bakRaw).loaded;
    } catch {
      return null;
    }
  }

  private loadAndSanitizeColdStart(): DeckPersistedState {
    if (!fs.existsSync(this.stateFilePath)) {
      const recoveredFromBak = this.tryReadValidBackup();
      if (recoveredFromBak) {
        this.writeFileAtomically(recoveredFromBak);
        return recoveredFromBak;
      }
      const initial = createEmptyState();
      this.writeFileAtomically(initial);
      return initial;
    }

    let loadedResult: { loaded: DeckPersistedState; dirty: boolean };
    try {
      const raw = fs.readFileSync(this.stateFilePath, 'utf8');
      loadedResult = this.parseAndSanitizeRawState(raw);
    } catch (primaryErr) {
      const recoveredFromBak = this.tryReadValidBackup();
      if (recoveredFromBak) {
        this.writeFileAtomically(recoveredFromBak);
        return recoveredFromBak;
      }
      throw primaryErr;
    }

    if (loadedResult.dirty || !fs.existsSync(this.backupFilePath)) {
      this.writeFileAtomically(loadedResult.loaded);
    }

    return loadedResult.loaded;
  }

  private writeAtomicWithFsync(targetPath: string, serialized: string): void {
    const tmpPath = `${targetPath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let fd: number | null = null;
    try {
      fd = fs.openSync(tmpPath, 'w', 0o600);
      fs.writeFileSync(fd, serialized, 'utf8');
      fs.fchmodSync(fd, 0o600);
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, targetPath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error during cleanup
        }
      }
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore rm error during cleanup
      }
      throw err;
    }
  }

  private writeFileAtomically(payload: DeckPersistedState): void {
    const serialized = `${JSON.stringify(payload, null, 2)}\n`;

    if (fs.existsSync(this.stateFilePath)) {
      try {
        const existingRaw = fs.readFileSync(this.stateFilePath, 'utf8');
        this.parseAndSanitizeRawState(existingRaw);
        this.writeAtomicWithFsync(this.backupFilePath, existingRaw);
      } catch {
        // Never overwrite a valid .bak with an unreadable or corrupt state.json
      }
    }

    this.writeAtomicWithFsync(this.stateFilePath, serialized);
    this.writeAtomicWithFsync(this.backupFilePath, serialized);
  }
}
