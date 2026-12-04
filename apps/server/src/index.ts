import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  TunnelServer,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  type TunnelEndpointInfo,
} from '@claudedeck/tunnel';

export {
  TunnelServer,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  type TunnelEndpointInfo,
};

export interface RemoteServerOptions {
  host?: string;
  port?: number;
  publicHost?: string;
  token?: string;
  tokenFile?: string;
  certPath?: string;
  keyPath?: string;
  certPem?: string;
  keyPem?: string;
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
    const publicSan = options.publicHost ?? (host !== '0.0.0.0' && host !== '::' ? host : 'localhost');
    const isIp = /^[0-9.]+$/.test(publicSan) || publicSan.includes(':');
    const generated = await generateSelfSignedTlsCert({
      commonName: 'claudedeck-vps',
      sanDns: isIp ? ['localhost'] : ['localhost', publicSan],
      sanIps: isIp ? ['127.0.0.1', publicSan] : ['127.0.0.1'],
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
  const advertisedHost =
    options.publicHost ??
    (host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host);
  const endpointUrl = `wss://${advertisedHost}:${bound.port}/tunnel`;

  return {
    server: tunnelServer,
    host: bound.host,
    port: bound.port,
    endpointUrl,
    fingerprintSha256: bound.fingerprintSha256,
    token,
    stop: async () => {
      await tunnelServer.stop();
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
        const parsed = Number.parseInt(next ?? '', 10);
        if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
          throw new Error(`Invalid --port value: "${next ?? ''}"`);
        }
        cfg.port = parsed;
        portExplicit = true;
        break;
      }
      case '--public-host': {
        const next = argv[++i];
        if (!next) throw new Error('--public-host requires a hostname or IP value');
        cfg.publicHost = next;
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
    const parsedEnvPort = Number.parseInt(env.CLAUDEDECK_PORT.trim(), 10);
    if (!Number.isInteger(parsedEnvPort) || parsedEnvPort < 0 || parsedEnvPort > 65535) {
      throw new Error(`Invalid CLAUDEDECK_PORT value: "${env.CLAUDEDECK_PORT}"`);
    }
    cfg.port = parsedEnvPort;
  }

  return cfg;
}
