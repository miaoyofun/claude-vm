#!/usr/bin/env node
import fs from 'node:fs';
import {
  formatConnectionBanner,
  parseServerCliArgs,
  startRemoteServer,
} from './index.js';

function readServerPackageVersion(): string {
  const pkgUrl = new URL('../package.json', import.meta.url);
  const parsed = JSON.parse(fs.readFileSync(pkgUrl, 'utf8')) as { version?: string };
  return parsed.version ?? '0.0.0';
}

function printUsage(): void {
  const text = [
    'Usage: claude-vm-server [options]',
    '',
    'Options:',
    '  --host <addr>         Listen address (default: 0.0.0.0)',
    '  --port <port>         Listen TCP port (default: 8443; or CLAUDE_VM_PORT)',
    '  --public-host <host>  Public IP/DNS advertised in wss:// URL (or CLAUDE_VM_PUBLIC_HOST)',
    '  --public-port <port>  Public port advertised in wss:// URL (or CLAUDE_VM_PUBLIC_PORT)',
    '  --data-dir <dir>      State dir for persistent tunnel.token & TLS cert/key (or CLAUDE_VM_DATA_DIR)',
    '  --token <secret>      Shared Bearer auth token (>= 16 chars on non-loopback; or CLAUDE_VM_TUNNEL_TOKEN; prefer --data-dir/--token-file)',
    '  --token-file <path>   Read shared Bearer auth token from file (or CLAUDE_VM_TUNNEL_TOKEN_FILE)',
    '  --cert <path>         Path to TLS X.509 certificate PEM (or CLAUDE_VM_CERT_PATH)',
    '  --key <path>          Path to TLS private key PEM (or CLAUDE_VM_KEY_PATH)',
    '  --json                Print startup details as single-line JSON',
    '  -v, --version         Show claude-vm-server version',
    '  -h, --help            Show this help message',
    '',
    'Environment (CLAUDE_VM_* primary, CLAUDEDECK_* legacy fallback):',
    '  CLAUDE_VM_DATA_DIR           Directory to persist/load tunnel.token, server.cert.pem, and server.key.pem',
    '  CLAUDE_VM_PORT               Listen TCP port (default: 8443)',
    '  CLAUDE_VM_PUBLIC_HOST        Public IP/DNS advertised in wss:// URL',
    '  CLAUDE_VM_PUBLIC_PORT        Public port advertised in wss:// URL when behind NAT/port mapping',
    '  CLAUDE_VM_TUNNEL_TOKEN       Shared Bearer auth token (or CLAUDEDECK_TUNNEL_TOKEN; prefer CLAUDE_VM_TUNNEL_TOKEN_FILE)',
    '  CLAUDE_VM_TUNNEL_TOKEN_FILE  Path to file containing shared Bearer auth token (or CLAUDEDECK_TUNNEL_TOKEN_FILE)',
    '  CLAUDE_VM_CERT_PATH          Path to TLS X.509 certificate PEM',
    '  CLAUDE_VM_KEY_PATH           Path to TLS private key PEM',
  ].join('\n');
  process.stdout.write(`${text}\n`);
}

async function main(): Promise<void> {
  const cfg = parseServerCliArgs(process.argv.slice(2), process.env);
  if (cfg.help) {
    printUsage();
    return;
  }
  if (cfg.version) {
    process.stdout.write(`${readServerPackageVersion()}\n`);
    return;
  }

  const envTokenFile =
    process.env.CLAUDE_VM_TUNNEL_TOKEN_FILE?.trim() ||
    process.env.CLAUDEDECK_TUNNEL_TOKEN_FILE?.trim();
  const tokenFilePath = cfg.tokenFile ?? envTokenFile;
  const loadedFromTokenFile = !cfg.token && Boolean(tokenFilePath);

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
      process.stderr.write(`\nReceived ${signal}, shutting down Claude-VM Remote Server...\n`);
    }
    await instance.stop();
    process.exit(0);
  };

  const handleSignal = (signal: string) => {
    void shutdown(signal).catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`claude-vm-server shutdown error: ${message}\n`);
      process.exit(1);
    });
  };

  process.on('SIGINT', () => handleSignal('SIGINT'));
  process.on('SIGTERM', () => handleSignal('SIGTERM'));
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`claude-vm-server error: ${message}\n`);
  process.exit(1);
});
