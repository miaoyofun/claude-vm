import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  ProfileSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  TranslationSettingsSchema,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type TranslationSettings,
} from '@claudedeck/shared';

export interface DeckPersistedState {
  version: 1;
  profiles: Profile[];
  proxySources: ProxySource[];
  proxyNodes: ProxyNode[];
  proxyChains: ProxyChain[];
  translationSettings?: TranslationSettings;
}

const TRANSIENT_STATUSES = new Set([
  'running',
  'provisioning',
  'verifying_egress',
  'stopping',
]);

function getNoFollowFlag(): number {
  return process.platform !== 'win32' ? (fs.constants.O_NOFOLLOW ?? 0) : 0;
}

function assertSafeDataDirectory(dirPath: string): void {
  try {
    const lstat = fs.lstatSync(dirPath);
    if (lstat.isSymbolicLink()) {
      throw new Error(
        `Refusing symbolic link dataDir at "${dirPath}" (O_NOFOLLOW security policy).`,
      );
    }
    if (!lstat.isDirectory()) {
      throw new Error(`Invalid dataDir at "${dirPath}": expected directory.`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return;
    }
    throw err;
  }
}

function assertRegularFileOrMissing(filePath: string, label: string): boolean {
  try {
    const lstat = fs.lstatSync(filePath);
    if (lstat.isSymbolicLink()) {
      throw new Error(
        `Refusing symbolic link for ${label} at "${filePath}" (O_NOFOLLOW security policy).`,
      );
    }
    if (!lstat.isFile()) {
      throw new Error(`Invalid ${label} at "${filePath}": expected regular file.`);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

function readRegularUtf8FileSafe(filePath: string, label: string): string | null {
  if (!assertRegularFileOrMissing(filePath, label)) {
    return null;
  }

  let fd: number;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | getNoFollowFlag());
  } catch (err) {
    const errno = err as NodeJS.ErrnoException;
    if (errno?.code === 'ENOENT') {
      return null;
    }
    if (errno?.code === 'ELOOP') {
      throw new Error(
        `Refusing symbolic link for ${label} at "${filePath}" (O_NOFOLLOW security policy).`,
      );
    }
    throw err;
  }

  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`Invalid ${label} at "${filePath}": expected regular file.`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

function createEmptyState(): DeckPersistedState {
  return {
    version: 1,
    profiles: [],
    proxySources: [],
    proxyNodes: [],
    proxyChains: [],
    translationSettings: TranslationSettingsSchema.parse({}),
  };
}

/**
 * Atomic JSON state persistence (`<dataDir>/state.json`) for profiles, proxy topology,
 * and non-secret translation preferences.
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

    assertSafeDataDirectory(this.dataDir);
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    assertSafeDataDirectory(this.dataDir);
    try {
      fs.chmodSync(this.dataDir, 0o700);
    } catch {
      // Ignore on filesystems that do not support POSIX directory chmod
    }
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
      translationSettings: TranslationSettingsSchema.parse(nextState.translationSettings ?? {}),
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
    const parsed = parsedUnknown as Partial<DeckPersistedState> & {
      translationSettings?: unknown;
    };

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
    const translationSettings = TranslationSettingsSchema.parse(parsed.translationSettings ?? {});

    return {
      loaded: {
        version: 1,
        profiles,
        proxySources,
        proxyNodes,
        proxyChains,
        translationSettings,
      },
      dirty,
    };
  }

  private tryReadValidBackup(): DeckPersistedState | null {
    const bakRaw = readRegularUtf8FileSafe(this.backupFilePath, 'state.json.bak');
    if (bakRaw === null) {
      return null;
    }
    try {
      return this.parseAndSanitizeRawState(bakRaw).loaded;
    } catch {
      return null;
    }
  }

  private loadAndSanitizeColdStart(): DeckPersistedState {
    const primaryExists = assertRegularFileOrMissing(this.stateFilePath, 'state.json');
    const backupExists = assertRegularFileOrMissing(this.backupFilePath, 'state.json.bak');

    if (!primaryExists) {
      const recoveredFromBak = backupExists ? this.tryReadValidBackup() : null;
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
      const raw = readRegularUtf8FileSafe(this.stateFilePath, 'state.json');
      if (raw === null) {
        throw new Error('Persisted state.json disappeared during cold start.');
      }
      loadedResult = this.parseAndSanitizeRawState(raw);
    } catch (primaryErr) {
      const recoveredFromBak = this.tryReadValidBackup();
      if (recoveredFromBak) {
        this.writeFileAtomically(recoveredFromBak);
        return recoveredFromBak;
      }
      throw primaryErr;
    }

    if (loadedResult.dirty || !assertRegularFileOrMissing(this.backupFilePath, 'state.json.bak')) {
      this.writeFileAtomically(loadedResult.loaded);
    }

    return loadedResult.loaded;
  }

  private writeAtomicWithFsync(targetPath: string, label: string, serialized: string): void {
    assertSafeDataDirectory(this.dataDir);
    assertRegularFileOrMissing(targetPath, label);

    const tmpPath = `${targetPath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let fd: number | null = null;
    try {
      fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | getNoFollowFlag(),
        0o600,
      );
      fs.writeFileSync(fd, serialized, 'utf8');
      try {
        fs.fchmodSync(fd, 0o600);
      } catch {
        // Ignore on platforms where fchmodSync is unsupported
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
      assertRegularFileOrMissing(targetPath, label);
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
    assertSafeDataDirectory(this.dataDir);
    const primaryExists = assertRegularFileOrMissing(this.stateFilePath, 'state.json');
    assertRegularFileOrMissing(this.backupFilePath, 'state.json.bak');

    const serialized = `${JSON.stringify(payload, null, 2)}\n`;

    if (primaryExists) {
      const existingRaw = readRegularUtf8FileSafe(this.stateFilePath, 'state.json');
      if (existingRaw !== null) {
        try {
          this.parseAndSanitizeRawState(existingRaw);
          this.writeAtomicWithFsync(this.backupFilePath, 'state.json.bak', existingRaw);
        } catch (err) {
          if (err instanceof Error && /Refusing symbolic link|expected regular file/.test(err.message)) {
            throw err;
          }
          // Never overwrite a valid .bak with an unreadable or corrupt state.json
        }
      }
    }

    this.writeAtomicWithFsync(this.stateFilePath, 'state.json', serialized);
    this.writeAtomicWithFsync(this.backupFilePath, 'state.json.bak', serialized);
  }
}
