import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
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

export interface ResolveDataDirOptions {
  dataDir?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
}

export type ReadDeckStateOptions = ResolveDataDirOptions;

/**
 * Secret-free view of a ProxyNode: strips `outboundConfig` (passwords, UUIDs, private keys,
 * reality keys, tokens) and `secretRefId` so CLI commands can never print or serialize secrets.
 */
export interface SanitizedProxyNode {
  id: string;
  name: string;
  sourceId: string;
  protocol: ProxyNode['protocol'];
  server: string;
  port: number;
  tls: boolean;
  sni?: string;
  skipCertVerify: boolean;
  transport: ProxyNode['transport'];
  hasSecretRef: boolean;
  latencyMs: number | null;
  lastError: string | null;
}

/**
 * Secret-free view of a ProxySource: strips `secretRefId` (e.g. subscription URL secret reference).
 */
export interface SanitizedProxySource {
  id: string;
  name: string;
  kind: ProxySource['kind'];
  nodeCount: number;
  hasSecretRef: boolean;
  updatedAt: string;
}

export interface CliDeckState {
  version: 1;
  dataDir: string;
  stateFilePath: string;
  exists: boolean;
  profiles: Profile[];
  proxySources: SanitizedProxySource[];
  proxyNodes: SanitizedProxyNode[];
  proxyChains: ProxyChain[];
  translationSettings?: TranslationSettings;
}

export interface BoundProxySummary {
  bound: boolean;
  mode: Profile['proxy']['mode'];
  targetId: string | null;
  targetName: string | null;
  protocol: ProxyNode['protocol'] | null;
  hopCount: number | null;
  missingTarget: boolean;
  label: string;
}

const APP_DIR_NAME = 'Claude-VM';
const DATA_SUBDIR_NAME = 'claude-vm-data';
const LEGACY_APP_DIR_NAME = 'claudedeck-desktop';
const LEGACY_DATA_SUBDIR_NAME = 'claudedeck-data';

function resolvePlatformDataPath(
  appDirName: string,
  dataSubdirName: string,
  platform: NodeJS.Platform,
  homeDir: string,
  env: NodeJS.ProcessEnv,
): string {
  if (platform === 'darwin') {
    return path.join(homeDir, 'Library', 'Application Support', appDirName, dataSubdirName);
  }
  if (platform === 'win32') {
    const appData = env.APPDATA?.trim() || path.join(homeDir, 'AppData', 'Roaming');
    return path.join(appData, appDirName, dataSubdirName);
  }
  const xdgConfig = env.XDG_CONFIG_HOME?.trim() || path.join(homeDir, '.config');
  return path.join(xdgConfig, appDirName, dataSubdirName);
}

export function resolveDataDir(options: ResolveDataDirOptions = {}): string {
  const explicit = options.dataDir?.trim();
  if (explicit) {
    return path.resolve(explicit);
  }

  const env = options.env ?? process.env;
  const envDir = env.CLAUDE_VM_DATA_DIR?.trim() || env.CLAUDEDECK_DATA_DIR?.trim();
  if (envDir) {
    return path.resolve(envDir);
  }

  const platform = options.platform ?? process.platform;
  const homeDir = options.homeDir ?? os.homedir();

  const primaryPath = resolvePlatformDataPath(
    APP_DIR_NAME,
    DATA_SUBDIR_NAME,
    platform,
    homeDir,
    env,
  );
  if (!fs.existsSync(path.join(primaryPath, 'state.json'))) {
    const legacyPath = resolvePlatformDataPath(
      LEGACY_APP_DIR_NAME,
      LEGACY_DATA_SUBDIR_NAME,
      platform,
      homeDir,
      env,
    );
    if (fs.existsSync(path.join(legacyPath, 'state.json'))) {
      return legacyPath;
    }
  }
  return primaryPath;
}

function sanitizeProxyNode(node: ProxyNode): SanitizedProxyNode {
  return {
    id: node.id,
    name: node.name,
    sourceId: node.sourceId,
    protocol: node.protocol,
    server: node.server,
    port: node.port,
    tls: node.tls,
    ...(node.sni !== undefined ? { sni: node.sni } : {}),
    skipCertVerify: node.skipCertVerify,
    transport: node.transport,
    hasSecretRef: node.secretRefId !== null,
    latencyMs: node.latencyMs,
    lastError: node.lastError,
  };
}

function sanitizeProxySource(source: ProxySource): SanitizedProxySource {
  return {
    id: source.id,
    name: source.name,
    kind: source.kind,
    nodeCount: source.nodeCount,
    hasSecretRef: source.secretRefId !== null,
    updatedAt: source.updatedAt,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readOptionalTranslationSettingsSidecar(dataDir: string): TranslationSettings | undefined {
  const candidatePath = path.join(dataDir, 'translation-settings.json');
  try {
    const st = fs.lstatSync(candidatePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.size > 256 * 1024) {
      return undefined;
    }
    const raw = fs.readFileSync(candidatePath, 'utf8');
    const parsedJson: unknown = JSON.parse(raw);
    const validated = TranslationSettingsSchema.safeParse(parsedJson);
    return validated.success ? validated.data : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reads and validates `<dataDir>/state.json` cleanly, stripping all raw proxy secrets
 * (`outboundConfig`, `secretRefId`) immediately at load time.
 */
export function readDeckState(options: ReadDeckStateOptions = {}): CliDeckState {
  const dataDir = resolveDataDir(options);
  const stateFilePath = path.join(dataDir, 'state.json');

  if (!fs.existsSync(stateFilePath)) {
    const sidecarTranslationSettings = readOptionalTranslationSettingsSidecar(dataDir);
    return {
      version: 1,
      dataDir,
      stateFilePath,
      exists: false,
      profiles: [],
      proxySources: [],
      proxyNodes: [],
      proxyChains: [],
      ...(sidecarTranslationSettings !== undefined
        ? { translationSettings: sidecarTranslationSettings }
        : {}),
    };
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(stateFilePath, 'utf8');
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to read state file "${stateFilePath}": ${detail}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error(`State file "${stateFilePath}" does not contain valid JSON.`);
  }

  if (!isRecord(parsed)) {
    throw new Error(`State file "${stateFilePath}" must contain a top-level JSON object.`);
  }

  const rawProfiles = Array.isArray(parsed.profiles) ? parsed.profiles : [];
  const rawSources = Array.isArray(parsed.proxySources) ? parsed.proxySources : [];
  const rawNodes = Array.isArray(parsed.proxyNodes) ? parsed.proxyNodes : [];
  const rawChains = Array.isArray(parsed.proxyChains) ? parsed.proxyChains : [];

  const profiles: Profile[] = rawProfiles.map((entry, idx) => {
    const result = ProfileSchema.safeParse(entry);
    if (!result.success) {
      const issue = result.error.issues[0];
      const fieldPath = issue ? issue.path.join('.') : 'unknown';
      throw new Error(
        `Invalid profile entry at index ${idx} in "${stateFilePath}" (${fieldPath}: ${issue?.message ?? 'validation failed'}).`,
      );
    }
    return result.data;
  });

  const proxySources: SanitizedProxySource[] = rawSources.map((entry, idx) => {
    const result = ProxySourceSchema.safeParse(entry);
    if (!result.success) {
      const issue = result.error.issues[0];
      const fieldPath = issue ? issue.path.join('.') : 'unknown';
      throw new Error(
        `Invalid proxy source entry at index ${idx} in "${stateFilePath}" (${fieldPath}: ${issue?.message ?? 'validation failed'}).`,
      );
    }
    return sanitizeProxySource(result.data);
  });

  const proxyNodes: SanitizedProxyNode[] = rawNodes.map((entry, idx) => {
    const result = ProxyNodeSchema.safeParse(entry);
    if (!result.success) {
      const issue = result.error.issues[0];
      const fieldPath = issue ? issue.path.join('.') : 'unknown';
      throw new Error(
        `Invalid proxy node entry at index ${idx} in "${stateFilePath}" (${fieldPath}: ${issue?.message ?? 'validation failed'}).`,
      );
    }
    return sanitizeProxyNode(result.data);
  });

  const proxyChains: ProxyChain[] = rawChains.map((entry, idx) => {
    const result = ProxyChainSchema.safeParse(entry);
    if (!result.success) {
      const issue = result.error.issues[0];
      const fieldPath = issue ? issue.path.join('.') : 'unknown';
      throw new Error(
        `Invalid proxy chain entry at index ${idx} in "${stateFilePath}" (${fieldPath}: ${issue?.message ?? 'validation failed'}).`,
      );
    }
    return result.data;
  });

  let translationSettings: TranslationSettings | undefined;
  if (parsed.translationSettings !== undefined && parsed.translationSettings !== null) {
    const settingsResult = TranslationSettingsSchema.safeParse(parsed.translationSettings);
    if (!settingsResult.success) {
      const issue = settingsResult.error.issues[0];
      const fieldPath = issue ? issue.path.join('.') : 'unknown';
      throw new Error(
        `Invalid translationSettings in "${stateFilePath}" (${fieldPath}: ${issue?.message ?? 'validation failed'}).`,
      );
    }
    translationSettings = settingsResult.data;
  } else {
    translationSettings = readOptionalTranslationSettingsSidecar(dataDir);
  }

  return {
    version: 1,
    dataDir,
    stateFilePath,
    exists: true,
    profiles,
    proxySources,
    proxyNodes,
    proxyChains,
    ...(translationSettings !== undefined ? { translationSettings } : {}),
  };
}

/**
 * Resolves a profile by exact UUID, exact case-insensitive name, or unique UUID prefix.
 */
export function resolveProfileByIdOrName(
  profiles: readonly Profile[],
  idOrName: string,
): Profile {
  const needle = idOrName.trim();
  if (!needle) {
    throw new Error('Profile ID or name is required.');
  }
  const lower = needle.toLowerCase();

  const exactId = profiles.find((p) => p.id.toLowerCase() === lower);
  if (exactId) return exactId;

  const exactNameMatches = profiles.filter((p) => p.name.trim().toLowerCase() === lower);
  if (exactNameMatches.length === 1) {
    return exactNameMatches[0]!;
  }
  if (exactNameMatches.length > 1) {
    const candidates = exactNameMatches.map((p) => `${p.id.slice(0, 8)} (${p.name})`).join(', ');
    throw new Error(
      `Multiple profiles match name "${needle}": ${candidates}. Specify a profile UUID or prefix.`,
    );
  }

  const prefixMatches = profiles.filter((p) => p.id.toLowerCase().startsWith(lower));
  if (prefixMatches.length === 1) {
    return prefixMatches[0]!;
  }
  if (prefixMatches.length > 1) {
    const candidates = prefixMatches.map((p) => `${p.id.slice(0, 8)} (${p.name})`).join(', ');
    throw new Error(
      `Ambiguous profile ID prefix "${needle}" matches: ${candidates}. Provide a longer prefix.`,
    );
  }

  throw new Error(`Profile "${needle}" not found.`);
}

export function describeBoundProxy(
  profile: Profile,
  state: Pick<CliDeckState, 'proxyNodes' | 'proxyChains'>,
): BoundProxySummary {
  const targetId = profile.proxy.targetId;
  if (!targetId) {
    return {
      bound: false,
      mode: profile.proxy.mode,
      targetId: null,
      targetName: null,
      protocol: null,
      hopCount: null,
      missingTarget: false,
      label: 'UNBOUND',
    };
  }

  if (profile.proxy.mode === 'chain') {
    const chain = state.proxyChains.find((c) => c.id === targetId);
    if (!chain) {
      return {
        bound: true,
        mode: 'chain',
        targetId,
        targetName: null,
        protocol: null,
        hopCount: null,
        missingTarget: true,
        label: `chain:${targetId.slice(0, 8)} (missing)`,
      };
    }
    return {
      bound: true,
      mode: 'chain',
      targetId,
      targetName: chain.name,
      protocol: null,
      hopCount: chain.hopNodeIds.length,
      missingTarget: false,
      label: `${chain.name} (${chain.hopNodeIds.length}-hop chain)`,
    };
  }

  const node = state.proxyNodes.find((n) => n.id === targetId);
  if (!node) {
    return {
      bound: true,
      mode: 'node',
      targetId,
      targetName: null,
      protocol: null,
      hopCount: null,
      missingTarget: true,
      label: `node:${targetId.slice(0, 8)} (missing)`,
    };
  }

  return {
    bound: true,
    mode: 'node',
    targetId,
    targetName: node.name,
    protocol: node.protocol,
    hopCount: null,
    missingTarget: false,
    label: `${node.name} (${node.protocol})`,
  };
}
