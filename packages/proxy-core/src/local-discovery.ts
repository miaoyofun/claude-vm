import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  LocalProxyClientDiscoverySchema,
  type LocalProxyClientDiscovery,
} from '@claudedeck/shared';
import { parseProxyContent } from './parser.js';
import { isSurgeConfig } from './surge-parser.js';

export const MAX_LOCAL_DISCOVERY_FILE_BYTES = 4 * 1024 * 1024;

export interface DiscoverLocalProxyClientsOptions {
  homeDir?: string;
  platform?: NodeJS.Platform;
  appDataDir?: string;
}

export interface ReadDiscoveredProxyClientResult {
  content: string;
  format: 'clash-yaml' | 'surge-conf';
}

interface ClientSearchTarget {
  clientName: string;
  dirPath: string;
  expectedFormat: 'clash-yaml' | 'surge-conf';
  allowedExtensions: ReadonlySet<string>;
}

const CLASH_EXTENSIONS = new Set(['.yaml', '.yml']);
const FLCLASH_EXTENSIONS = new Set(['.yaml', '.yml', '.flen', '.age', '.enc']);
const SURGE_EXTENSIONS = new Set(['.conf']);

function buildDiscoveryId(configPath: string): string {
  const digest = createHash('sha256').update(configPath).digest('hex').slice(0, 16);
  return `local-${digest}`;
}

function isRelativePathEscaping(rel: string): boolean {
  return (
    rel === '..' ||
    rel.startsWith(`..${path.sep}`) ||
    rel.startsWith('../') ||
    rel.startsWith('..\\') ||
    path.isAbsolute(rel)
  );
}

function redactHomeDirInText(text: string): string {
  const rawHome = os.homedir();
  if (!rawHome || rawHome === '/') {
    return text;
  }
  const cleanHome = rawHome.replace(/[\\/]+$/, '');
  if (!cleanHome) {
    return text;
  }

  const variants = new Set<string>([cleanHome]);
  try {
    const realHome = (
      typeof fs.realpathSync.native === 'function'
        ? fs.realpathSync.native(cleanHome)
        : fs.realpathSync(cleanHome)
    ).replace(/[\\/]+$/, '');
    if (realHome && realHome !== '/') {
      variants.add(realHome);
    }
  } catch {
    // ignore if homedir cannot be canonicalized
  }

  const isCaseInsensitive = process.platform === 'darwin' || process.platform === 'win32';
  let redacted = text;
  for (const variant of variants) {
    const escaped = variant.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rx = new RegExp(escaped, isCaseInsensitive ? 'gi' : 'g');
    redacted = redacted.replace(rx, '<HOME>');
  }
  return redacted;
}

function detectEncryptedHeader(buffer: Buffer): string | null {
  if (buffer.length >= 4 && buffer.subarray(0, 4).toString('ascii') === 'FLEN') {
    return 'FLEN';
  }
  const headText = buffer.subarray(0, Math.min(buffer.length, 256)).toString('latin1');
  if (headText.includes('age-encryption.org')) {
    return 'age-encryption.org';
  }
  return null;
}

function resolveWindowsAppDataDirs(
  homeDir: string,
  options?: DiscoverLocalProxyClientsOptions,
): string[] {
  const dirs: string[] = [];
  if (options?.appDataDir) {
    dirs.push(path.resolve(options.appDataDir));
    return dirs;
  }

  const defaultRoaming = path.join(homeDir, 'AppData', 'Roaming');
  const envAppData = process.env.APPDATA?.trim();
  if (envAppData) {
    const resolvedEnv = path.resolve(envAppData);
    const resolvedHome = path.resolve(homeDir);
    // Only trust process.env.APPDATA if caller did not isolate homeDir, or if APPDATA lives inside homeDir
    if (
      options?.homeDir === undefined ||
      resolvedEnv === resolvedHome ||
      resolvedEnv.startsWith(`${resolvedHome}${path.sep}`)
    ) {
      dirs.push(resolvedEnv);
    }
  }

  if (!dirs.includes(defaultRoaming)) {
    dirs.push(defaultRoaming);
  }
  return dirs;
}

function buildSearchTargets(
  homeDir: string,
  platform: NodeJS.Platform,
  options?: DiscoverLocalProxyClientsOptions,
): ClientSearchTarget[] {
  const targets: ClientSearchTarget[] = [];

  if (platform === 'darwin') {
    const appSupport = path.join(homeDir, 'Library', 'Application Support');
    targets.push(
      {
        clientName: 'Clash Verge Rev',
        dirPath: path.join(appSupport, 'io.github.clash-verge-rev.clash-verge-rev', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'Mihomo Party',
        dirPath: path.join(appSupport, 'mihomo-party', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'Clash Nyanpasu',
        dirPath: path.join(appSupport, 'clash-nyanpasu', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'ClashX',
        dirPath: path.join(homeDir, '.config', 'clash'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'ClashX Meta',
        dirPath: path.join(homeDir, '.config', 'clash.meta'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'Surge',
        dirPath: path.join(appSupport, 'Surge', 'Profiles'),
        expectedFormat: 'surge-conf',
        allowedExtensions: SURGE_EXTENSIONS,
      },
      {
        clientName: 'Surge',
        dirPath: path.join(homeDir, 'Documents', 'Surge'),
        expectedFormat: 'surge-conf',
        allowedExtensions: SURGE_EXTENSIONS,
      },
      {
        clientName: 'FlClash',
        dirPath: path.join(appSupport, 'com.follow.clash', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: FLCLASH_EXTENSIONS,
      },
    );
  } else if (platform === 'linux') {
    const localShare = path.join(homeDir, '.local', 'share');
    const dotConfig = path.join(homeDir, '.config');
    targets.push(
      {
        clientName: 'Clash Verge Rev',
        dirPath: path.join(localShare, 'io.github.clash-verge-rev.clash-verge-rev', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'Mihomo Party',
        dirPath: path.join(dotConfig, 'mihomo-party', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'Clash Nyanpasu',
        dirPath: path.join(dotConfig, 'clash-nyanpasu', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'ClashX',
        dirPath: path.join(dotConfig, 'clash'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'ClashX Meta',
        dirPath: path.join(dotConfig, 'clash.meta'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'FlClash',
        dirPath: path.join(localShare, 'com.follow.clash', 'profiles'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: FLCLASH_EXTENSIONS,
      },
    );
  } else if (platform === 'win32') {
    const appDataDirs = resolveWindowsAppDataDirs(homeDir, options);
    for (const appData of appDataDirs) {
      targets.push(
        {
          clientName: 'Clash Verge Rev',
          dirPath: path.join(appData, 'io.github.clash-verge-rev.clash-verge-rev', 'profiles'),
          expectedFormat: 'clash-yaml',
          allowedExtensions: CLASH_EXTENSIONS,
        },
        {
          clientName: 'Mihomo Party',
          dirPath: path.join(appData, 'mihomo-party', 'profiles'),
          expectedFormat: 'clash-yaml',
          allowedExtensions: CLASH_EXTENSIONS,
        },
        {
          clientName: 'Clash Nyanpasu',
          dirPath: path.join(appData, 'clash-nyanpasu', 'profiles'),
          expectedFormat: 'clash-yaml',
          allowedExtensions: CLASH_EXTENSIONS,
        },
        {
          clientName: 'FlClash',
          dirPath: path.join(appData, 'com.follow.clash', 'profiles'),
          expectedFormat: 'clash-yaml',
          allowedExtensions: FLCLASH_EXTENSIONS,
        },
      );
    }
    targets.push(
      {
        clientName: 'ClashX',
        dirPath: path.join(homeDir, '.config', 'clash'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
      {
        clientName: 'ClashX Meta',
        dirPath: path.join(homeDir, '.config', 'clash.meta'),
        expectedFormat: 'clash-yaml',
        allowedExtensions: CLASH_EXTENSIONS,
      },
    );
  }

  return targets;
}

type BoundedFileReadResult =
  | { kind: 'ok'; buffer: Buffer }
  | { kind: 'too-large'; observedSize: number }
  | { kind: 'not-regular-file' }
  | { kind: 'symlink' }
  | { kind: 'error'; err: unknown };

function readRegularFileBoundedNoFollow(
  filePath: string,
  maxBytes: number,
): BoundedFileReadResult {
  // On platforms without O_NOFOLLOW (e.g. Windows), pre-check via lstatSync
  if (fs.constants.O_NOFOLLOW === undefined) {
    try {
      const lst = fs.lstatSync(filePath);
      if (lst.isSymbolicLink()) {
        return { kind: 'symlink' };
      }
    } catch (err) {
      return { kind: 'error', err };
    }
  }

  let fd: number;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ELOOP' || code === 'EMLINK' || code === 'EFTYPE') {
      return { kind: 'symlink' };
    }
    return { kind: 'error', err };
  }

  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      return { kind: 'not-regular-file' };
    }

    if (stat.size > maxBytes) {
      return { kind: 'too-large', observedSize: stat.size };
    }

    const limitPlusOne = maxBytes + 1;
    const chunks: Buffer[] = [];
    let totalRead = 0;
    const chunkSize = 64 * 1024;

    while (totalRead < limitPlusOne) {
      const toRead = Math.min(chunkSize, limitPlusOne - totalRead);
      const buf = Buffer.allocUnsafe(toRead);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
      totalRead += bytesRead;
    }

    if (totalRead > maxBytes) {
      return { kind: 'too-large', observedSize: totalRead };
    }

    return {
      kind: 'ok',
      buffer: chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, totalRead),
    };
  } catch (err) {
    return { kind: 'error', err };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

function inspectCandidateFile(
  filePath: string,
  target: ClientSearchTarget,
): LocalProxyClientDiscovery | null {
  const resolvedPath = path.resolve(filePath);
  const id = buildDiscoveryId(resolvedPath);
  const ext = path.extname(resolvedPath);
  const profileName = path.basename(resolvedPath, ext) || path.basename(resolvedPath);

  const readRes = readRegularFileBoundedNoFollow(resolvedPath, MAX_LOCAL_DISCOVERY_FILE_BYTES);
  if (readRes.kind === 'too-large') {
    return LocalProxyClientDiscoverySchema.parse({
      id,
      clientName: target.clientName,
      profileName,
      configPath: resolvedPath,
      format: target.expectedFormat,
      importable: false,
      estimatedNodeCount: 0,
      reason: `Configuration file exceeds 4 MiB safety limit (${readRes.observedSize} bytes).`,
    });
  }
  if (readRes.kind !== 'ok') {
    return null;
  }

  const rawBuffer = readRes.buffer;

  const encryptedFormat = detectEncryptedHeader(rawBuffer);
  if (encryptedFormat !== null) {
    return LocalProxyClientDiscoverySchema.parse({
      id,
      clientName: target.clientName,
      profileName,
      configPath: resolvedPath,
      format: 'encrypted-unsupported',
      importable: false,
      estimatedNodeCount: 0,
      reason: `Encrypted profile format (${encryptedFormat}) is unsupported. Export a plaintext Clash YAML or Surge config from ${target.clientName} instead.`,
    });
  }

  const content = rawBuffer.toString('utf8');
  const surgeDetected = isSurgeConfig(content);

  if (surgeDetected) {
    const parsed = parseProxyContent({
      sourceId: id,
      sourceName: profileName,
      content,
      baseDir: path.dirname(resolvedPath),
      entryFilePath: resolvedPath,
    });
    const importable = parsed.nodes.length > 0;
    return LocalProxyClientDiscoverySchema.parse({
      id,
      clientName: target.clientName,
      profileName,
      configPath: resolvedPath,
      format: 'surge-conf',
      importable,
      estimatedNodeCount: parsed.nodes.length,
      reason: importable ? null : 'No supported proxy nodes found in Surge configuration.',
    });
  }

  if (target.expectedFormat === 'surge-conf') {
    // Non-Surge .conf file inside Surge folder — ignore safely
    return null;
  }

  const looksLikeProxyYaml = /(?:^|\n)\s*(?:proxies|payload)\s*:/m.test(content);
  const parsed = parseProxyContent({
    sourceId: id,
    sourceName: profileName,
    content,
  });

  if (parsed.nodes.length === 0 && !looksLikeProxyYaml) {
    // Non-proxy metadata YAML (e.g., Clash Verge profiles.yaml or Merge.yaml)
    return null;
  }

  const importable = parsed.nodes.length > 0;
  return LocalProxyClientDiscoverySchema.parse({
    id,
    clientName: target.clientName,
    profileName,
    configPath: resolvedPath,
    format: 'clash-yaml',
    importable,
    estimatedNodeCount: parsed.nodes.length,
    reason: importable ? null : 'No supported proxy nodes found in Clash configuration.',
  });
}

export function discoverLocalProxyClients(
  options?: DiscoverLocalProxyClientsOptions,
): LocalProxyClientDiscovery[] {
  const homeDir = options?.homeDir ? path.resolve(options.homeDir) : os.homedir();
  const platform = options?.platform ?? process.platform;
  const targets = buildSearchTargets(homeDir, platform, options);

  const seenPaths = new Set<string>();
  const discovered: LocalProxyClientDiscovery[] = [];

  for (const target of targets) {
    let realTargetDir: string;
    let entries: fs.Dirent[];
    try {
      realTargetDir = fs.realpathSync(target.dirPath);
      entries = fs.readdirSync(target.dirPath, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.name.startsWith('.') || entry.isSymbolicLink()) {
        continue;
      }

      const ext = path.extname(entry.name).toLowerCase();
      if (!target.allowedExtensions.has(ext)) {
        continue;
      }

      const candidatePath = path.resolve(target.dirPath, entry.name);
      let realCandidate: string;
      try {
        realCandidate = fs.realpathSync(candidatePath);
      } catch {
        continue;
      }

      const rel = path.relative(realTargetDir, realCandidate);
      if (!rel || isRelativePathEscaping(rel)) {
        continue;
      }

      if (seenPaths.has(realCandidate)) {
        continue;
      }
      seenPaths.add(realCandidate);

      const item = inspectCandidateFile(candidatePath, target);
      if (item) {
        discovered.push(item);
      }
    }
  }

  discovered.sort((a, b) => {
    const byClient = a.clientName.localeCompare(b.clientName);
    if (byClient !== 0) return byClient;
    const byProfile = a.profileName.localeCompare(b.profileName);
    if (byProfile !== 0) return byProfile;
    return a.configPath.localeCompare(b.configPath);
  });

  return discovered;
}

export function readDiscoveredProxyClientContent(
  discovery: LocalProxyClientDiscovery,
): ReadDiscoveredProxyClientResult {
  if (!discovery.importable) {
    throw new Error(
      redactHomeDirInText(
        discovery.reason ??
          `Discovered proxy configuration "${discovery.profileName}" is not importable.`,
      ),
    );
  }

  if (discovery.format !== 'clash-yaml' && discovery.format !== 'surge-conf') {
    throw new Error(
      redactHomeDirInText(
        `Unsupported discovered proxy format "${discovery.format}" for "${discovery.profileName}".`,
      ),
    );
  }

  const readRes = readRegularFileBoundedNoFollow(
    discovery.configPath,
    MAX_LOCAL_DISCOVERY_FILE_BYTES,
  );
  const redactedPath = redactHomeDirInText(discovery.configPath);
  if (readRes.kind === 'symlink') {
    throw new Error(`Refusing to read symbolic link proxy configuration: ${redactedPath}`);
  }
  if (readRes.kind === 'not-regular-file') {
    throw new Error(`Discovered proxy path is not a regular file: ${redactedPath}`);
  }
  if (readRes.kind === 'too-large') {
    throw new Error(
      `Discovered proxy file exceeds 4 MiB limit (${readRes.observedSize} bytes): ${redactedPath}`,
    );
  }
  if (readRes.kind === 'error') {
    const rawDetail =
      readRes.err instanceof Error
        ? readRes.err.message
        : `Failed to read discovered proxy configuration: ${discovery.configPath}`;
    throw new Error(redactHomeDirInText(rawDetail));
  }

  const rawBuffer = readRes.buffer;
  const encryptedFormat = detectEncryptedHeader(rawBuffer);
  if (encryptedFormat !== null) {
    throw new Error(
      `Refusing to import encrypted proxy configuration (${encryptedFormat}): ${redactedPath}`,
    );
  }

  return {
    content: rawBuffer.toString('utf8'),
    format: discovery.format,
  };
}
