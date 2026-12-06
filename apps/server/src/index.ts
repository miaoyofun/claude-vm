import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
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
  allowedPaths?: readonly string[];
}

const STRICT_PORT_REGEX = /^\d{1,5}$/;
const DEFAULT_REMOTE_SERVER_ALLOWED_PATHS = ['/tunnel', '/'] as const;

function pickEnv(
  env: Readonly<Record<string, string | undefined>>,
  primaryKey: string,
  fallbackKey: string,
): { value: string; key: string } | undefined {
  const primary = env[primaryKey]?.trim();
  if (primary) {
    return { value: primary, key: primaryKey };
  }
  const fallback = env[fallbackKey]?.trim();
  if (fallback) {
    return { value: fallback, key: fallbackKey };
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
  return crypto.randomBytes(24).toString('base64url');
}

export async function resolveServerTokenFromFile(tokenFilePath: string): Promise<string> {
  const raw = await fs.promises.readFile(tokenFilePath, 'utf8');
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
  const host = options.host ?? '0.0.0.0';
  const envPort = pickEnv(process.env, 'CLAUDE_VM_PORT', 'CLAUDEDECK_PORT');
  const port =
    options.port !== undefined
      ? options.port
      : envPort
        ? parseStrictPort(envPort.value, envPort.key, true)
        : 8443;

  const envDataDir = pickEnv(process.env, 'CLAUDE_VM_DATA_DIR', 'CLAUDEDECK_DATA_DIR');
  const effectiveDataDir = options.dataDir?.trim() || envDataDir?.value;

  const envPublicHost = pickEnv(process.env, 'CLAUDE_VM_PUBLIC_HOST', 'CLAUDEDECK_PUBLIC_HOST');
  const effectivePublicHost = options.publicHost?.trim() || envPublicHost?.value;

  const envTokenFile = pickEnv(
    process.env,
    'CLAUDE_VM_TUNNEL_TOKEN_FILE',
    'CLAUDEDECK_TUNNEL_TOKEN_FILE',
  );
  const effectiveTokenFile =
    options.tokenFile?.trim() ||
    envTokenFile?.value ||
    (effectiveDataDir ? path.join(effectiveDataDir, 'tunnel.token') : undefined);

  let token: string;
  if (options.token !== undefined) {
    const trimmed = options.token.trim();
    if (trimmed.length < 8) {
      throw new Error('Tunnel server token must be at least 8 characters.');
    }
    token = trimmed;
  } else if (effectiveTokenFile) {
    token = await resolveServerTokenFromFile(effectiveTokenFile);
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

  const envCertPath = pickEnv(process.env, 'CLAUDE_VM_CERT_PATH', 'CLAUDEDECK_CERT_PATH');
  const envKeyPath = pickEnv(process.env, 'CLAUDE_VM_KEY_PATH', 'CLAUDEDECK_KEY_PATH');
  let effectiveCertPath = options.certPath?.trim() || envCertPath?.value;
  let effectiveKeyPath = options.keyPath?.trim() || envKeyPath?.value;
  if (Boolean(effectiveCertPath) !== Boolean(effectiveKeyPath)) {
    throw new Error(
      'Fail-closed: both certPath (--cert) and keyPath (--key) must be provided together (partial TLS keypair configuration is forbidden).',
    );
  }
  if (!hasCertPem && !hasKeyPem && !effectiveCertPath && !effectiveKeyPath && effectiveDataDir) {
    effectiveCertPath = path.join(effectiveDataDir, 'server.cert.pem');
    effectiveKeyPath = path.join(effectiveDataDir, 'server.key.pem');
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

  let certPem = options.certPem;
  let keyPem = options.keyPem;

  if ((!certPem || !keyPem) && effectiveCertPath && effectiveKeyPath) {
    const [loadedCert, loadedKey] = await Promise.all([
      fs.promises.readFile(effectiveCertPath, 'utf8'),
      fs.promises.readFile(effectiveKeyPath, 'utf8'),
    ]);
    certPem = loadedCert;
    keyPem = loadedKey;
  }

  if (!certPem || !keyPem) {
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
    const generated = await generateSelfSignedTlsCert({
      commonName: 'claude-vm-vps',
      sanDns,
      sanIps,
    });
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
      case '--json':
        cfg.json = true;
        break;
      case '--host': {
        const next = argv[++i];
        if (!next) throw new Error('--host requires an address value');
        cfg.host = next;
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
        cfg.publicHost = next;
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
        break;
      }
      case '--cert': {
        const next = argv[++i];
        if (!next) throw new Error('--cert requires a PEM file path');
        cfg.certPath = next;
        break;
      }
      case '--key': {
        const next = argv[++i];
        if (!next) throw new Error('--key requires a PEM file path');
        cfg.keyPath = next;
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

  const dataDirEnv = pickEnv(env, 'CLAUDE_VM_DATA_DIR', 'CLAUDEDECK_DATA_DIR');
  if (!cfg.dataDir && dataDirEnv) {
    cfg.dataDir = dataDirEnv.value;
  }

  const tokenFileEnv = pickEnv(env, 'CLAUDE_VM_TUNNEL_TOKEN_FILE', 'CLAUDEDECK_TUNNEL_TOKEN_FILE');
  if (!cfg.token && !cfg.tokenFile && tokenFileEnv) {
    cfg.tokenFile = tokenFileEnv.value;
  }

  const publicHostEnv = pickEnv(env, 'CLAUDE_VM_PUBLIC_HOST', 'CLAUDEDECK_PUBLIC_HOST');
  if (!cfg.publicHost && publicHostEnv) {
    cfg.publicHost = publicHostEnv.value;
  }

  const certPathEnv = pickEnv(env, 'CLAUDE_VM_CERT_PATH', 'CLAUDEDECK_CERT_PATH');
  if (!cfg.certPath && certPathEnv) {
    cfg.certPath = certPathEnv.value;
  }

  const keyPathEnv = pickEnv(env, 'CLAUDE_VM_KEY_PATH', 'CLAUDEDECK_KEY_PATH');
  if (!cfg.keyPath && keyPathEnv) {
    cfg.keyPath = keyPathEnv.value;
  }

  const portEnv = pickEnv(env, 'CLAUDE_VM_PORT', 'CLAUDEDECK_PORT');
  if (!portExplicit && portEnv) {
    cfg.port = parseStrictPort(portEnv.value, portEnv.key, true);
  }

  const publicPortEnv = pickEnv(env, 'CLAUDE_VM_PUBLIC_PORT', 'CLAUDEDECK_PUBLIC_PORT');
  if (!publicPortExplicit && publicPortEnv) {
    cfg.publicPort = parseStrictPort(publicPortEnv.value, publicPortEnv.key, false);
  }

  if (!cfg.help && Boolean(cfg.certPath) !== Boolean(cfg.keyPath)) {
    throw new Error(
      'Fail-closed: both --cert (CLAUDE_VM_CERT_PATH / CLAUDEDECK_CERT_PATH) and --key (CLAUDE_VM_KEY_PATH / CLAUDEDECK_KEY_PATH) must be provided together.',
    );
  }

  if (cfg.dataDir) {
    if (!cfg.token && !cfg.tokenFile) {
      cfg.tokenFile = path.join(cfg.dataDir, 'tunnel.token');
    }
    if (!cfg.certPath && !cfg.keyPath) {
      cfg.certPath = path.join(cfg.dataDir, 'server.cert.pem');
      cfg.keyPath = path.join(cfg.dataDir, 'server.key.pem');
    }
  }

  return cfg;
}
