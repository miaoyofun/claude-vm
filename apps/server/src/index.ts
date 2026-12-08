import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  TunnelServer,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  type TunnelEndpointInfo,
  type TunnelHealthzPayload,
  type TunnelSessionMetric,
} from '@claudedeck/tunnel';

export {
  TunnelServer,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  type TunnelEndpointInfo,
  type TunnelHealthzPayload,
  type TunnelSessionMetric,
};

export interface RemoteServerOptions {
  host?: string;
  port?: number;
  publicHost?: string;
  publicPort?: number;
  token?: string;
  tokenFile?: string;
  certPath?: string;
  keyPath?: string;
  certPem?: string;
  keyPem?: string;
  dataDir?: string;
  tokenFileDerivedFromDataDir?: boolean;
  tlsPathsDerivedFromDataDir?: boolean;
  allowedPaths?: readonly string[];
}

const STRICT_PORT_REGEX = /^\d{1,5}$/;
const RFC1123_LABEL_REGEX = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const ALL_NUMERIC_DOT_LABELS_REGEX = /^\d+(?:\.\d+)*$/;
const DEFAULT_REMOTE_SERVER_ALLOWED_PATHS = ['/tunnel', '/'] as const;

function pickEnv(
  env: Readonly<Record<string, string | undefined>>,
  ...keys: string[]
): { value: string; key: string } | undefined {
  for (const key of keys) {
    const val = env[key]?.trim();
    if (val) {
      return { value: val, key };
    }
  }
  return undefined;
}

function parseStrictPort(raw: string | undefined, label: string, allowZero: boolean): number {
  const trimmed = (raw ?? '').trim();
  if (!STRICT_PORT_REGEX.test(trimmed)) {
    throw new Error(`Invalid ${label} value: "${raw ?? ''}"`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  const minPort = allowZero ? 0 : 1;
  if (!Number.isInteger(parsed) || parsed < minPort || parsed > 65535) {
    throw new Error(`Invalid ${label} value: "${raw ?? ''}"`);
  }
  return parsed;
}

export function validateServerBindHost(rawHost: string): string {
  if (!rawHost || /\s/.test(rawHost) || rawHost.includes('://') || /[/?#@\\]/.test(rawHost)) {
    throw new Error(
      `Invalid host value: "${rawHost}" (expected valid IPv4, IPv6, or localhost).`,
    );
  }
  if (rawHost.startsWith('[') || rawHost.endsWith(']')) {
    if (!rawHost.startsWith('[') || !rawHost.endsWith(']')) {
      throw new Error(
        `Invalid host value: "${rawHost}" (expected valid IPv4, IPv6, or localhost).`,
      );
    }
    const inner = rawHost.slice(1, -1);
    if (!net.isIPv6(inner)) {
      throw new Error(
        `Invalid host value: "${rawHost}" (expected valid IPv4, IPv6, or localhost).`,
      );
    }
    return inner;
  }
  if (net.isIPv4(rawHost) || net.isIPv6(rawHost)) {
    return rawHost;
  }
  if (rawHost.toLowerCase() === 'localhost') {
    return 'localhost';
  }
  throw new Error(
    `Invalid host value: "${rawHost}" (expected valid IPv4, IPv6, or localhost).`,
  );
}

export function validatePublicHost(rawPublicHost: string): string {
  if (
    !rawPublicHost ||
    /\s/.test(rawPublicHost) ||
    rawPublicHost.includes('://') ||
    /[/?#@\\]/.test(rawPublicHost)
  ) {
    throw new Error(
      `Invalid publicHost value: "${rawPublicHost}" (expected IPv4, IPv6, or RFC-1123 hostname without scheme, path, or port).`,
    );
  }
  if (rawPublicHost.startsWith('[') || rawPublicHost.endsWith(']')) {
    if (!rawPublicHost.startsWith('[') || !rawPublicHost.endsWith(']')) {
      throw new Error(
        `Invalid publicHost value: "${rawPublicHost}" (ports and malformed brackets are forbidden).`,
      );
    }
    const inner = rawPublicHost.slice(1, -1);
    if (!net.isIPv6(inner)) {
      throw new Error(`Invalid publicHost IPv6 value: "${rawPublicHost}".`);
    }
    return rawPublicHost;
  }
  if (rawPublicHost.includes(':')) {
    if (!net.isIPv6(rawPublicHost)) {
      throw new Error(
        `Invalid publicHost value: "${rawPublicHost}" (ports and schemes are forbidden; use --public-port for port mapping).`,
      );
    }
    return rawPublicHost;
  }
  if (net.isIPv4(rawPublicHost)) {
    return rawPublicHost;
  }
  if (
    rawPublicHost.length > 253 ||
    ALL_NUMERIC_DOT_LABELS_REGEX.test(rawPublicHost)
  ) {
    throw new Error(`Invalid publicHost value: "${rawPublicHost}".`);
  }
  const labels = rawPublicHost.split('.');
  if (labels.some((label) => !label || !RFC1123_LABEL_REGEX.test(label))) {
    throw new Error(`Invalid publicHost RFC-1123 hostname: "${rawPublicHost}".`);
  }
  return rawPublicHost;
}

function normalizeDirForCompare(dirPath: string): string {
  const resolved = path.resolve(dirPath);
  const stripped =
    resolved === path.parse(resolved).root ? resolved : resolved.replace(/[\\/]+$/, '');
  return process.platform === 'darwin' || process.platform === 'win32'
    ? stripped.toLowerCase()
    : stripped;
}

function canonicalizeDirForCompare(dirPath: string): string {
  try {
    return normalizeDirForCompare(fs.realpathSync(dirPath));
  } catch {
    return normalizeDirForCompare(dirPath);
  }
}

function isMacOsSystemRootAlias(candidateAbsPath: string): boolean {
  if (process.platform !== 'darwin') {
    return false;
  }
  if (
    candidateAbsPath !== '/var' &&
    candidateAbsPath !== '/tmp' &&
    candidateAbsPath !== '/etc'
  ) {
    return false;
  }
  try {
    return fs.realpathSync(candidateAbsPath) === `/private${candidateAbsPath}`;
  } catch {
    return false;
  }
}

function assertNoSymlinksAlongDataDir(resolved: string, rawDataDir: string): void {
  const parsed = path.parse(resolved);
  const relSegments = resolved
    .slice(parsed.root.length)
    .split(/[\\/]+/)
    .filter(Boolean);
  let current = parsed.root;

  for (const segment of relSegments) {
    current = path.join(current, segment);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        break;
      }
      throw err;
    }

    if (st.isSymbolicLink()) {
      if (current !== resolved && isMacOsSystemRootAlias(current)) {
        continue;
      }
      throw new Error(
        `Refusing to use symlinked dataDir or ancestor symlink ("${current}"): "${rawDataDir}".`,
      );
    }

    if (!st.isDirectory()) {
      if (current === resolved) {
        throw new Error(`dataDir "${rawDataDir}" exists and is not a directory.`);
      }
      throw new Error(
        `Ancestor component "${current}" of dataDir "${rawDataDir}" is not a directory.`,
      );
    }
  }
}

function assertNotBroadSharedDir(targetPath: string, rawDataDir: string): void {
  const normTarget = normalizeDirForCompare(targetPath);
  const canonTarget = canonicalizeDirForCompare(targetPath);

  const rawTmp = os.tmpdir();
  const rawHome = os.homedir();
  const forbiddenExact = new Set<string>([
    normalizeDirForCompare(rawTmp),
    canonicalizeDirForCompare(rawTmp),
    normalizeDirForCompare(rawHome),
    canonicalizeDirForCompare(rawHome),
  ]);

  if (process.platform !== 'win32') {
    for (const posixShared of ['/tmp', '/private/tmp', '/var/tmp', '/private/var/tmp', '/Users', '/home']) {
      forbiddenExact.add(normalizeDirForCompare(posixShared));
      forbiddenExact.add(canonicalizeDirForCompare(posixShared));
    }
  }

  if (forbiddenExact.has(normTarget) || forbiddenExact.has(canonTarget)) {
    throw new Error(
      `Refusing to use raw os.tmpdir() or os.homedir() directly as dataDir: "${rawDataDir}". Use a dedicated subdirectory instead.`,
    );
  }
}

async function ensureSafeDataDir(rawDataDir: string): Promise<string> {
  if (rawDataDir.includes('\0')) {
    throw new Error('Invalid dataDir path (contains null byte).');
  }
  const trimmed = rawDataDir.trim();
  if (!trimmed || trimmed === '/' || trimmed === '\\') {
    throw new Error(`Invalid dataDir path: "${rawDataDir}".`);
  }
  if (trimmed.startsWith('\\\\') || trimmed.startsWith('//')) {
    throw new Error(
      `Refusing to use Windows UNC or device path as dataDir: "${rawDataDir}".`,
    );
  }

  const resolved = path.resolve(trimmed);
  if (resolved.startsWith('\\\\')) {
    throw new Error(
      `Refusing to use Windows UNC or device path as dataDir: "${rawDataDir}".`,
    );
  }
  if (resolved === path.parse(resolved).root) {
    throw new Error(`Refusing to use filesystem root as dataDir: "${rawDataDir}".`);
  }

  assertNotBroadSharedDir(resolved, rawDataDir);
  assertNoSymlinksAlongDataDir(resolved, rawDataDir);

  await fs.promises.mkdir(resolved, { recursive: true, mode: 0o700 });

  assertNoSymlinksAlongDataDir(resolved, rawDataDir);
  const postStat = await fs.promises.lstat(resolved);
  if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
    throw new Error(`Refusing to use symlinked or non-directory dataDir: "${rawDataDir}".`);
  }
  assertNotBroadSharedDir(resolved, rawDataDir);

  if (process.platform !== 'win32') {
    await fs.promises.chmod(resolved, 0o700);
  }
  return resolved;
}

async function lstatRegularOrMissingInDataDir(filePath: string): Promise<boolean> {
  try {
    const st = await fs.promises.lstat(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to access symbolic link inside dataDir: "${filePath}".`);
    }
    if (!st.isFile()) {
      throw new Error(`Expected regular file inside dataDir: "${filePath}".`);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

async function writeDataDirFileAtomic(
  targetPath: string,
  content: string,
  mode: number,
): Promise<void> {
  const parentDir = path.dirname(targetPath);
  const leaf = path.basename(targetPath);
  const tempPath = path.join(
    parentDir,
    `.${leaf}.tmp-${crypto.randomBytes(12).toString('hex')}`,
  );
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  let fh: fs.promises.FileHandle | null = null;
  let tempCreated = false;
  try {
    fh = await fs.promises.open(tempPath, openFlags, mode);
    tempCreated = true;
    await fh.writeFile(content, 'utf8');
    if (process.platform !== 'win32') {
      await fh.chmod(mode);
    }
    await fh.sync();
    await fh.close();
    fh = null;

    await lstatRegularOrMissingInDataDir(targetPath);
    await fs.promises.rename(tempPath, targetPath);
    tempCreated = false;
  } finally {
    if (fh !== null) {
      await fh.close().catch(() => undefined);
    }
    if (tempCreated) {
      await fs.promises.unlink(tempPath).catch(() => undefined);
    }
  }
}

function formatAdvertisedHost(rawHost: string): string {
  const stripped = rawHost.trim().replace(/^\[|\]$/g, '');
  return stripped.includes(':') ? `[${stripped}]` : stripped;
}

export interface RemoteServerInstance {
  server: TunnelServer;
  host: string;
  port: number;
  endpointUrl: string;
  fingerprintSha256: string;
  token: string;
  stop: () => Promise<void>;
}

export function generateServerToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export async function resolveServerTokenFromFile(tokenFilePath: string): Promise<string> {
  let raw: string;
  try {
    raw = await fs.promises.readFile(tokenFilePath, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to read tunnel token file "${tokenFilePath}": ${msg}`);
  }
  const trimmed = raw.trim();
  if (trimmed.length < 8) {
    throw new Error(
      `Tunnel token in "${tokenFilePath}" must be at least 8 characters after trimming.`,
    );
  }
  return trimmed;
}

export function formatConnectionBanner(info: {
  endpointUrl: string;
  fingerprintSha256: string;
  token: string;
}): string {
  return [
    '========================================================================',
    ' Claude-VM Remote VPS Tunnel Daemon Ready',
    '========================================================================',
    ` Endpoint URL      : ${info.endpointUrl}`,
    ` Pinned SHA-256    : ${info.fingerprintSha256}`,
    ` Auth Bearer Token : ${info.token}`,
    '========================================================================',
    ' Paste the Endpoint URL, Pinned SHA-256, and Token into your Claude-VM',
    ' profile under Runtime Mode -> Remote VPS (WSS + TLS Cert Pin).',
    '========================================================================',
  ].join('\n');
}

export async function startRemoteServer(
  options: RemoteServerOptions = {},
): Promise<RemoteServerInstance> {
  const host = validateServerBindHost(options.host ?? '0.0.0.0');
  const envPort = pickEnv(process.env, 'CLAUDE_VM_PORT', 'CLAUDEDECK_PORT');
  const port =
    options.port !== undefined
      ? options.port
      : envPort
        ? parseStrictPort(envPort.value, envPort.key, true)
        : 8443;

  const envDataDir = pickEnv(process.env, 'CLAUDE_VM_DATA_DIR', 'CLAUDEDECK_DATA_DIR');
  const rawDataDir =
    options.dataDir !== undefined ? options.dataDir : envDataDir?.value;
  const effectiveDataDir =
    rawDataDir !== undefined ? await ensureSafeDataDir(rawDataDir) : undefined;

  const envPublicHost = pickEnv(process.env, 'CLAUDE_VM_PUBLIC_HOST', 'CLAUDEDECK_PUBLIC_HOST');
  const rawPublicHost =
    options.publicHost !== undefined ? options.publicHost : envPublicHost?.value;
  const effectivePublicHost =
    rawPublicHost !== undefined ? validatePublicHost(rawPublicHost) : undefined;

  const envToken = pickEnv(
    process.env,
    'CLAUDE_VM_TUNNEL_TOKEN',
    'CLAUDEDECK_TUNNEL_TOKEN',
    'CLAUDE_VM_TOKEN',
  );
  const envTokenFile = pickEnv(
    process.env,
    'CLAUDE_VM_TUNNEL_TOKEN_FILE',
    'CLAUDEDECK_TUNNEL_TOKEN_FILE',
  );
  const explicitTokenOption = options.token;
  const explicitTokenFileOption =
    options.tokenFile !== undefined && !options.tokenFileDerivedFromDataDir
      ? options.tokenFile.trim()
      : undefined;

  let effectiveTokenFile: string | undefined;
  let isTokenDerivedFromDataDir = false;
  if (explicitTokenOption === undefined) {
    if (explicitTokenFileOption) {
      effectiveTokenFile = explicitTokenFileOption;
    } else if (options.tokenFileDerivedFromDataDir && options.tokenFile?.trim()) {
      effectiveTokenFile = options.tokenFile.trim();
      isTokenDerivedFromDataDir = true;
    } else if (envTokenFile?.value) {
      effectiveTokenFile = envTokenFile.value;
    } else if (!envToken?.value && effectiveDataDir) {
      effectiveTokenFile = path.join(effectiveDataDir, 'tunnel.token');
      isTokenDerivedFromDataDir = true;
    }
  }

  let token: string;
  if (explicitTokenOption !== undefined) {
    const trimmed = explicitTokenOption.trim();
    if (trimmed.length < 8) {
      throw new Error('Tunnel server token must be at least 8 characters.');
    }
    token = trimmed;
  } else if (envToken?.value && !effectiveTokenFile) {
    if (envToken.value.length < 8) {
      throw new Error(`Tunnel server token from ${envToken.key} must be at least 8 characters.`);
    }
    token = envToken.value;
  } else if (effectiveTokenFile) {
    if (isTokenDerivedFromDataDir) {
      const exists = await lstatRegularOrMissingInDataDir(effectiveTokenFile);
      if (exists) {
        token = await resolveServerTokenFromFile(effectiveTokenFile);
      } else {
        token = generateServerToken();
        await writeDataDirFileAtomic(effectiveTokenFile, `${token}\n`, 0o600);
      }
    } else {
      token = await resolveServerTokenFromFile(effectiveTokenFile);
    }
  } else {
    token = generateServerToken();
  }

  const hasCertPem = Boolean(options.certPem && options.certPem.trim().length > 0);
  const hasKeyPem = Boolean(options.keyPem && options.keyPem.trim().length > 0);
  if (hasCertPem !== hasKeyPem) {
    throw new Error(
      'Fail-closed: both certPem and keyPem must be provided together (partial TLS keypair configuration is forbidden).',
    );
  }

  const envCertPath = pickEnv(
    process.env,
    'CLAUDE_VM_CERT_PATH',
    'CLAUDEDECK_CERT_PATH',
    'CLAUDE_VM_TLS_CERT',
  );
  const envKeyPath = pickEnv(
    process.env,
    'CLAUDE_VM_KEY_PATH',
    'CLAUDEDECK_KEY_PATH',
    'CLAUDE_VM_TLS_KEY',
  );
  const explicitCertPath =
    options.certPath !== undefined && !options.tlsPathsDerivedFromDataDir
      ? options.certPath.trim()
      : undefined;
  const explicitKeyPath =
    options.keyPath !== undefined && !options.tlsPathsDerivedFromDataDir
      ? options.keyPath.trim()
      : undefined;

  let effectiveCertPath =
    explicitCertPath ||
    (options.tlsPathsDerivedFromDataDir ? options.certPath?.trim() : undefined) ||
    envCertPath?.value;
  let effectiveKeyPath =
    explicitKeyPath ||
    (options.tlsPathsDerivedFromDataDir ? options.keyPath?.trim() : undefined) ||
    envKeyPath?.value;
  if (Boolean(effectiveCertPath) !== Boolean(effectiveKeyPath)) {
    throw new Error(
      'Fail-closed: both certPath (--cert) and keyPath (--key) must be provided together (partial TLS keypair configuration is forbidden).',
    );
  }
  let isTlsDerivedFromDataDir = Boolean(
    options.tlsPathsDerivedFromDataDir &&
      effectiveCertPath &&
      effectiveKeyPath &&
      !explicitCertPath &&
      !explicitKeyPath,
  );
  if (!hasCertPem && !hasKeyPem && !effectiveCertPath && !effectiveKeyPath && effectiveDataDir) {
    effectiveCertPath = path.join(effectiveDataDir, 'server.cert.pem');
    effectiveKeyPath = path.join(effectiveDataDir, 'server.key.pem');
    isTlsDerivedFromDataDir = true;
  }

  const envPublicPort = pickEnv(process.env, 'CLAUDE_VM_PUBLIC_PORT', 'CLAUDEDECK_PUBLIC_PORT');
  let explicitPublicPort: number | undefined;
  if (options.publicPort !== undefined) {
    if (
      !Number.isInteger(options.publicPort) ||
      options.publicPort < 1 ||
      options.publicPort > 65535
    ) {
      throw new Error(`Invalid publicPort value: "${String(options.publicPort)}"`);
    }
    explicitPublicPort = options.publicPort;
  } else if (envPublicPort) {
    explicitPublicPort = parseStrictPort(envPublicPort.value, envPublicPort.key, false);
  }

  const generateSelfSignedForHost = async () => {
    const rawPublicSan =
      effectivePublicHost ?? (host !== '0.0.0.0' && host !== '::' ? host : 'localhost');
    const strippedPublicSan = rawPublicSan.trim().replace(/^\[|\]$/g, '');
    const isIp = net.isIP(strippedPublicSan) !== 0;
    const sanIps =
      isIp && strippedPublicSan !== '127.0.0.1'
        ? ['127.0.0.1', strippedPublicSan]
        : ['127.0.0.1'];
    const sanDns =
      !isIp && strippedPublicSan !== 'localhost'
        ? ['localhost', strippedPublicSan]
        : ['localhost'];
    return await generateSelfSignedTlsCert({
      commonName: 'claude-vm-vps',
      sanDns,
      sanIps,
    });
  };

  let certPem = options.certPem;
  let keyPem = options.keyPem;

  if ((!certPem || !keyPem) && effectiveCertPath && effectiveKeyPath) {
    if (isTlsDerivedFromDataDir) {
      const [certExists, keyExists] = await Promise.all([
        lstatRegularOrMissingInDataDir(effectiveCertPath),
        lstatRegularOrMissingInDataDir(effectiveKeyPath),
      ]);
      if (certExists !== keyExists) {
        throw new Error(
          `Fail-closed: partial TLS keypair in dataDir ("${effectiveCertPath}", "${effectiveKeyPath}"); both files must exist or both be absent.`,
        );
      }
      if (certExists && keyExists) {
        const [loadedCert, loadedKey] = await Promise.all([
          fs.promises.readFile(effectiveCertPath, 'utf8'),
          fs.promises.readFile(effectiveKeyPath, 'utf8'),
        ]);
        certPem = loadedCert;
        keyPem = loadedKey;
      } else {
        const generated = await generateSelfSignedForHost();
        await writeDataDirFileAtomic(effectiveKeyPath, generated.keyPem, 0o600);
        await writeDataDirFileAtomic(effectiveCertPath, generated.certPem, 0o644);
        certPem = generated.certPem;
        keyPem = generated.keyPem;
      }
    } else {
      try {
        const [loadedCert, loadedKey] = await Promise.all([
          fs.promises.readFile(effectiveCertPath, 'utf8'),
          fs.promises.readFile(effectiveKeyPath, 'utf8'),
        ]);
        certPem = loadedCert;
        keyPem = loadedKey;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Fail-closed: failed to read TLS certificate/key files ("${effectiveCertPath}", "${effectiveKeyPath}"): ${msg}`,
        );
      }
    }
  }

  if (!certPem || !keyPem) {
    const generated = await generateSelfSignedForHost();
    certPem = generated.certPem;
    keyPem = generated.keyPem;
  }

  const tunnelServer = new TunnelServer({
    host,
    port,
    token,
    serviceName: 'claude-vm-server',
    certPem,
    keyPem,
    allowedPaths: options.allowedPaths ?? DEFAULT_REMOTE_SERVER_ALLOWED_PATHS,
  });

  const bound = await tunnelServer.start();
  const rawAdvertisedHost =
    effectivePublicHost ??
    (host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host);
  const advertisedHost = formatAdvertisedHost(rawAdvertisedHost);
  const advertisedPort = explicitPublicPort ?? bound.port;
  const endpointUrl = `wss://${advertisedHost}:${advertisedPort}/tunnel`;

  let stopPromise: Promise<void> | null = null;

  return {
    server: tunnelServer,
    host: bound.host,
    port: bound.port,
    endpointUrl,
    fingerprintSha256: bound.fingerprintSha256,
    token,
    stop: async () => {
      if (!stopPromise) {
        stopPromise = tunnelServer.stop();
      }
      await stopPromise;
    },
  };
}

export interface RemoteServerCliConfig extends RemoteServerOptions {
  json: boolean;
  help: boolean;
  version?: boolean;
}

export function parseServerCliArgs(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): RemoteServerCliConfig {
  const cfg: RemoteServerCliConfig = {
    host: '0.0.0.0',
    port: 8443,
    json: false,
    help: false,
    version: false,
  };
  let portExplicit = false;
  let publicPortExplicit = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg) continue;

    switch (arg) {
      case '-h':
      case '--help':
        cfg.help = true;
        break;
      case '-v':
      case '--version':
        cfg.version = true;
        break;
      case '--json':
        cfg.json = true;
        break;
      case '--host': {
        const next = argv[++i];
        if (!next) throw new Error('--host requires an address value');
        cfg.host = validateServerBindHost(next);
        break;
      }
      case '--port': {
        const next = argv[++i];
        cfg.port = parseStrictPort(next, '--port', true);
        portExplicit = true;
        break;
      }
      case '--public-host': {
        const next = argv[++i];
        if (!next) throw new Error('--public-host requires a hostname or IP value');
        cfg.publicHost = validatePublicHost(next);
        break;
      }
      case '--public-port': {
        const next = argv[++i];
        cfg.publicPort = parseStrictPort(next, '--public-port', false);
        publicPortExplicit = true;
        break;
      }
      case '--token': {
        const next = argv[++i];
        if (!next || next.trim().length < 8) {
          throw new Error('--token requires a string of at least 8 characters');
        }
        cfg.token = next.trim();
        break;
      }
      case '--token-file': {
        const next = argv[++i];
        if (!next || !next.trim()) {
          throw new Error('--token-file requires a file path');
        }
        cfg.tokenFile = next.trim();
        cfg.tokenFileDerivedFromDataDir = false;
        break;
      }
      case '--cert': {
        const next = argv[++i];
        if (!next) throw new Error('--cert requires a PEM file path');
        cfg.certPath = next;
        cfg.tlsPathsDerivedFromDataDir = false;
        break;
      }
      case '--key': {
        const next = argv[++i];
        if (!next) throw new Error('--key requires a PEM file path');
        cfg.keyPath = next;
        cfg.tlsPathsDerivedFromDataDir = false;
        break;
      }
      case '--data-dir': {
        const next = argv[++i];
        if (!next || !next.trim()) throw new Error('--data-dir requires a directory path');
        cfg.dataDir = next.trim();
        break;
      }
      default:
        throw new Error(`Unknown CLI flag: "${arg}"`);
    }
  }

  if (cfg.help || cfg.version) {
    return cfg;
  }

  const dataDirEnv = pickEnv(env, 'CLAUDE_VM_DATA_DIR', 'CLAUDEDECK_DATA_DIR');
  if (!cfg.dataDir && dataDirEnv) {
    cfg.dataDir = dataDirEnv.value;
  }

  const tokenFileEnv = pickEnv(env, 'CLAUDE_VM_TUNNEL_TOKEN_FILE', 'CLAUDEDECK_TUNNEL_TOKEN_FILE');
  if (!cfg.token && !cfg.tokenFile && tokenFileEnv) {
    cfg.tokenFile = tokenFileEnv.value;
    cfg.tokenFileDerivedFromDataDir = false;
  }

  const tokenEnv = pickEnv(
    env,
    'CLAUDE_VM_TUNNEL_TOKEN',
    'CLAUDEDECK_TUNNEL_TOKEN',
    'CLAUDE_VM_TOKEN',
  );
  if (!cfg.token && !cfg.tokenFile && tokenEnv) {
    if (tokenEnv.value.length < 8) {
      throw new Error(`${tokenEnv.key} requires a string of at least 8 characters`);
    }
    cfg.token = tokenEnv.value;
  }

  const publicHostEnv = pickEnv(env, 'CLAUDE_VM_PUBLIC_HOST', 'CLAUDEDECK_PUBLIC_HOST');
  if (!cfg.publicHost && publicHostEnv) {
    cfg.publicHost = validatePublicHost(publicHostEnv.value);
  }

  const certPathEnv = pickEnv(
    env,
    'CLAUDE_VM_CERT_PATH',
    'CLAUDEDECK_CERT_PATH',
    'CLAUDE_VM_TLS_CERT',
  );
  if (!cfg.certPath && certPathEnv) {
    cfg.certPath = certPathEnv.value;
    cfg.tlsPathsDerivedFromDataDir = false;
  }

  const keyPathEnv = pickEnv(
    env,
    'CLAUDE_VM_KEY_PATH',
    'CLAUDEDECK_KEY_PATH',
    'CLAUDE_VM_TLS_KEY',
  );
  if (!cfg.keyPath && keyPathEnv) {
    cfg.keyPath = keyPathEnv.value;
    cfg.tlsPathsDerivedFromDataDir = false;
  }

  const portEnv = pickEnv(env, 'CLAUDE_VM_PORT', 'CLAUDEDECK_PORT');
  if (!portExplicit && portEnv) {
    cfg.port = parseStrictPort(portEnv.value, portEnv.key, true);
  }

  const publicPortEnv = pickEnv(env, 'CLAUDE_VM_PUBLIC_PORT', 'CLAUDEDECK_PUBLIC_PORT');
  if (!publicPortExplicit && publicPortEnv) {
    cfg.publicPort = parseStrictPort(publicPortEnv.value, publicPortEnv.key, false);
  }

  if (Boolean(cfg.certPath) !== Boolean(cfg.keyPath)) {
    throw new Error(
      'Fail-closed: both --cert (CLAUDE_VM_CERT_PATH / CLAUDEDECK_CERT_PATH / CLAUDE_VM_TLS_CERT) and --key (CLAUDE_VM_KEY_PATH / CLAUDEDECK_KEY_PATH / CLAUDE_VM_TLS_KEY) must be provided together.',
    );
  }

  if (cfg.dataDir) {
    if (!cfg.token && !cfg.tokenFile) {
      cfg.tokenFile = path.join(cfg.dataDir, 'tunnel.token');
      cfg.tokenFileDerivedFromDataDir = true;
    }
    if (!cfg.certPath && !cfg.keyPath) {
      cfg.certPath = path.join(cfg.dataDir, 'server.cert.pem');
      cfg.keyPath = path.join(cfg.dataDir, 'server.key.pem');
      cfg.tlsPathsDerivedFromDataDir = true;
    }
  }

  return cfg;
}
