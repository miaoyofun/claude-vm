#!/usr/bin/env node
import {
  formatConnectionBanner,
  parseServerCliArgs,
  resolveServerTokenFromFile,
  startRemoteServer,
} from './index.js';

function printUsage(): void {
  const text = [
    'Usage: claudedeck-server [options]',
    '',
    'Options:',
    '  --host <addr>         Listen address (default: 0.0.0.0)',
    '  --port <port>         Listen TCP port (default: 8443)',
    '  --public-host <host>  Public IP/DNS advertised in wss:// URL',
    '  --public-port <port>  Public port advertised in wss:// URL (or CLAUDEDECK_PUBLIC_PORT)',
    '  --token <secret>      Shared Bearer auth token (>= 8 chars; prefer --token-file)',
    '  --token-file <path>   Read shared Bearer auth token from file (or CLAUDEDECK_TUNNEL_TOKEN_FILE)',
    '  --cert <path>         Path to TLS X.509 certificate PEM',
    '  --key <path>          Path to TLS private key PEM',
    '  --json                Print startup details as single-line JSON',
    '  -h, --help            Show this help message',
    '',
    'Environment:',
    '  CLAUDEDECK_TUNNEL_TOKEN_FILE  Path to file containing shared Bearer auth token (>= 8 chars)',
    '  CLAUDEDECK_PUBLIC_PORT        Public port advertised in wss:// URL when behind NAT/port mapping',
  ].join('\n');
  process.stdout.write(`${text}\n`);
}

async function main(): Promise<void> {
  const cfg = parseServerCliArgs(process.argv.slice(2), process.env);
  if (cfg.help) {
    printUsage();
    return;
  }

  const envTokenFile = process.env.CLAUDEDECK_TUNNEL_TOKEN_FILE?.trim();
  const tokenFilePath = cfg.tokenFile ?? envTokenFile;
  const loadedFromTokenFile = !cfg.token && Boolean(tokenFilePath);
  if (loadedFromTokenFile && tokenFilePath) {
    cfg.token = await resolveServerTokenFromFile(tokenFilePath);
  }

  const instance = await startRemoteServer(cfg);
  const displayToken =
    loadedFromTokenFile && tokenFilePath
      ? `<loaded from ${tokenFilePath} (redacted)>`
      : instance.token;

  if (cfg.json) {
    process.stdout.write(
      `${JSON.stringify({
        endpointUrl: instance.endpointUrl,
        pinnedCertSha256: instance.fingerprintSha256,
        token: displayToken,
        port: instance.port,
      })}\n`,
    );
  } else {
    process.stdout.write(
      `${formatConnectionBanner({
        endpointUrl: instance.endpointUrl,
        fingerprintSha256: instance.fingerprintSha256,
        token: displayToken,
      })}\n`,
    );
  }

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    if (!cfg.json) {
      process.stderr.write(`\nReceived ${signal}, shutting down ClaudeDeck Remote Server...\n`);
    }
    await instance.stop();
    process.exit(0);
  };

  const handleSignal = (signal: string) => {
    void shutdown(signal).catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`claudedeck-server shutdown error: ${message}\n`);
      process.exit(1);
    });
  };

  process.on('SIGINT', () => handleSignal('SIGINT'));
  process.on('SIGTERM', () => handleSignal('SIGTERM'));
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`claudedeck-server error: ${message}\n`);
  process.exit(1);
});
