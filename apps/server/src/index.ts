import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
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
}

const STRICT_PORT_REGEX = /^\d{1,5}$/;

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
    ' ClaudeDeck Remote VPS Tunnel Daemon Ready',
    '========================================================================',
    ` Endpoint URL      : ${info.endpointUrl}`,
    ` Pinned SHA-256    : ${info.fingerprintSha256}`,
    ` Auth Bearer Token : ${info.token}`,
    '========================================================================',
    ' Paste the Endpoint URL, Pinned SHA-256, and Token into your ClaudeDeck',
    ' profile under Runtime Mode -> Remote VPS (WSS + TLS Cert Pin).',
    '========================================================================',
  ].join('\n');
}

export async function startRemoteServer(
  options: RemoteServerOptions = {},
): Promise<RemoteServerInstance> {
  const host = options.host ?? '0.0.0.0';
  const port = options.port ?? 8443;

  const envTokenFile = process.env.CLAUDEDECK_TUNNEL_TOKEN_FILE?.trim();
  const effectiveTokenFile = options.tokenFile?.trim() || envTokenFile;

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

  const hasCertPath = Boolean(options.certPath && options.certPath.trim().length > 0);
  const hasKeyPath = Boolean(options.keyPath && options.keyPath.trim().length > 0);
  if (hasCertPath !== hasKeyPath) {
    throw new Error(
      'Fail-closed: both certPath (--cert) and keyPath (--key) must be provided together (partial TLS keypair configuration is forbidden).',
    );
  }

  const envPublicPort = process.env.CLAUDEDECK_PUBLIC_PORT?.trim();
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
    explicitPublicPort = parseStrictPort(envPublicPort, 'CLAUDEDECK_PUBLIC_PORT', false);
  }

  let certPem = options.certPem;
  let keyPem = options.keyPem;

  if ((!certPem || !keyPem) && options.certPath && options.keyPath) {
    const [loadedCert, loadedKey] = await Promise.all([
      fs.promises.readFile(options.certPath, 'utf8'),
      fs.promises.readFile(options.keyPath, 'utf8'),
    ]);
    certPem = loadedCert;
    keyPem = loadedKey;
  }

  if (!certPem || !keyPem) {
    const rawPublicSan =
      options.publicHost ?? (host !== '0.0.0.0' && host !== '::' ? host : 'localhost');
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
      commonName: 'claudedeck-vps',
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
    serviceName: 'claudedeck-server',
    certPem,
    keyPem,
  });

  const bound = await tunnelServer.start();
  const rawAdvertisedHost =
    options.publicHost ??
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
      default:
        throw new Error(`Unknown CLI flag: "${arg}"`);
    }
  }

  if (!cfg.token && !cfg.tokenFile && env.CLAUDEDECK_TUNNEL_TOKEN_FILE?.trim()) {
    cfg.tokenFile = env.CLAUDEDECK_TUNNEL_TOKEN_FILE.trim();
  }
  if (!cfg.publicHost && env.CLAUDEDECK_PUBLIC_HOST?.trim()) {
    cfg.publicHost = env.CLAUDEDECK_PUBLIC_HOST.trim();
  }
  if (!cfg.certPath && env.CLAUDEDECK_CERT_PATH?.trim()) {
    cfg.certPath = env.CLAUDEDECK_CERT_PATH.trim();
  }
  if (!cfg.keyPath && env.CLAUDEDECK_KEY_PATH?.trim()) {
    cfg.keyPath = env.CLAUDEDECK_KEY_PATH.trim();
  }
  if (!portExplicit && env.CLAUDEDECK_PORT?.trim()) {
    cfg.port = parseStrictPort(env.CLAUDEDECK_PORT, 'CLAUDEDECK_PORT', true);
  }
  if (!publicPortExplicit && env.CLAUDEDECK_PUBLIC_PORT?.trim()) {
    cfg.publicPort = parseStrictPort(env.CLAUDEDECK_PUBLIC_PORT, 'CLAUDEDECK_PUBLIC_PORT', false);
  }
  if (!cfg.help && Boolean(cfg.certPath) !== Boolean(cfg.keyPath)) {
    throw new Error(
      'Fail-closed: both --cert (CLAUDEDECK_CERT_PATH) and --key (CLAUDEDECK_KEY_PATH) must be provided together.',
    );
  }

  return cfg;
}
