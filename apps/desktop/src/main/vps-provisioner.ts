import { execFile as nodeExecFile } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  buildIsolatedHostToolEnv,
  canonicalizeEndpointHost,
  isForbiddenPrivateIp,
  isPrivateOrLocalHostname,
  type ProvisionRemoteVpsInput,
  type ProvisionRemoteVpsResult,
} from '@claudedeck/shared';

export const SSH_USERNAME_REGEX = /^[a-z_][a-z0-9_-]{0,31}$/;
const HOST_KEY_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const HOST_KEY_CACHE_MAX_ENTRIES = 64;
const PROVISION_MARKER_PREFIX = 'CLAUDE_VM_PROVISION_RESULT_JSON:';

export interface SshExecOptions {
  env: NodeJS.ProcessEnv;
  stdin?: string | Buffer;
  timeoutMs?: number;
}

export interface SshExecResult {
  stdout: string;
  stderr: string;
}

export type SshExecFileRunner = (
  file: string,
  args: readonly string[],
  options: SshExecOptions,
) => Promise<SshExecResult>;

export interface ProbeHostKeyParams {
  host: string;
  sshPort?: number;
}

export interface ProvisionVpsParams {
  host: string;
  sshPort?: number;
  sshUsername?: string;
  sshPassword?: string;
  sshPrivateKeyPem?: string;
  expectedHostKeySha256: string;
  tunnelPort?: number;
  serverBundlePath?: string;
}

export interface RemoteVpsProvisionerOptions {
  tempParentDir?: string;
  defaultServerBundlePath?: string;
  hostKeyCacheTtlMs?: number;
  platform?: NodeJS.Platform;
  now?: () => number;
  randomBytes?: (size: number) => Buffer;
  execFileImpl?: SshExecFileRunner;
  lookupHostFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
}

interface CachedHostKeyEntry {
  keyType: string;
  keyBase64: string;
  hostKeySha256: string;
  cachedAtMs: number;
}

function defaultSshExecFile(
  file: string,
  args: readonly string[],
  options: SshExecOptions,
): Promise<SshExecResult> {
  return new Promise((resolve, reject) => {
    const child = nodeExecFile(
      file,
      [...args],
      {
        env: options.env,
        timeout: options.timeoutMs ?? 60_000,
        maxBuffer: 8 * 1024 * 1024,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (error) {
          const detail = (stderr || stdout || error.message).trim();
          reject(new Error(`${file} failed: ${detail}`));
          return;
        }
        resolve({ stdout, stderr });
      },
    );

    if (options.stdin !== undefined && child.stdin) {
      child.stdin.on('error', () => {
        // Child exit error is reported by the execFile callback
      });
      child.stdin.end(options.stdin);
    } else if (child.stdin) {
      child.stdin.end();
    }
  });
}

export function validateRemoteVpsHost(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.startsWith('-') || /\s/.test(trimmed) || trimmed.includes('\0')) {
    throw new Error(`Invalid remote VPS host: ${JSON.stringify(rawHost)}`);
  }

  const canonical = canonicalizeEndpointHost(trimmed);
  if (!canonical || canonical.startsWith('-')) {
    throw new Error(`Invalid remote VPS host: ${JSON.stringify(rawHost)}`);
  }

  if (isForbiddenPrivateIp(canonical)) {
    throw new Error(
      `Remote VPS host "${canonical}" is a forbidden loopback, private, CGNAT, or link-local IP address.`,
    );
  }

  if (isPrivateOrLocalHostname(canonical)) {
    throw new Error(
      `Remote VPS host "${canonical}" is a forbidden local or internal hostname.`,
    );
  }

  const ipVersion = net.isIP(canonical);
  if (ipVersion === 0) {
    if (canonical.length > 253) {
      throw new Error(`Invalid remote VPS hostname "${canonical}".`);
    }
    const labels = canonical.replace(/\.$/, '').split('.');
    const dnsLabelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
    const tld = labels.at(-1) ?? '';
    if (
      labels.length < 2 ||
      !labels.every((lbl) => dnsLabelRe.test(lbl)) ||
      /^\d+$/.test(tld)
    ) {
      throw new Error(`Invalid remote VPS hostname "${canonical}".`);
    }
  }

  return canonical;
}

export function validateSshPort(port: number | undefined, label = 'sshPort'): number {
  const effective = port ?? 22;
  if (!Number.isInteger(effective) || effective < 1 || effective > 65535) {
    throw new Error(`Invalid ${label}: ${String(port)} (expected integer 1..65535).`);
  }
  return effective;
}

export function validateTunnelPort(port: number | undefined): number {
  const effective = port ?? 8443;
  if (!Number.isInteger(effective) || effective < 1024 || effective > 65535) {
    throw new Error(`Invalid tunnelPort: ${String(port)} (expected integer 1024..65535).`);
  }
  return effective;
}

export function validateSshUsername(rawUsername: string | undefined): string {
  const username = (rawUsername ?? 'root').trim();
  if (!SSH_USERNAME_REGEX.test(username)) {
    throw new Error(
      `Invalid SSH username "${username}": must match /^[a-z_][a-z0-9_-]{0,31}$/.`,
    );
  }
  return username;
}

export function normalizeHostKeyFingerprint(raw: string): string {
  const trimmed = raw.trim();
  const match = /^(SHA256:[A-Za-z0-9+/]+)=*$/.exec(trimmed);
  if (!match) {
    throw new Error(
      `Invalid SSH host key fingerprint "${trimmed}" (expected "SHA256:<base64>").`,
    );
  }
  return match[1]!;
}

export function normalizeCertSha256Hex(raw: string): string {
  const stripped = raw
    .trim()
    .replace(/^sha256\s+fingerprint\s*=\s*/i, '')
    .replace(/:/g, '')
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(stripped)) {
    throw new Error(`Invalid provisioned TLS certificate SHA-256 fingerprint: "${raw.trim()}".`);
  }
  return stripped;
}

function selectPreferredScannedKey(
  stdout: string,
): { keyType: string; keyBase64: string } | null {
  const candidates: Array<{ keyType: string; keyBase64: string; rank: number }> = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    const keyType = parts[1]!;
    const keyBase64 = parts[2]!;
    if (!/^[A-Za-z0-9._-]+$/.test(keyType) || !/^[A-Za-z0-9+/=]+$/.test(keyBase64)) {
      continue;
    }
    const rank =
      keyType === 'ssh-ed25519'
        ? 0
        : keyType.startsWith('ecdsa-sha2-')
          ? 1
          : keyType === 'ssh-rsa'
            ? 2
            : 3;
    candidates.push({ keyType, keyBase64, rank });
  }
  if (candidates.length === 0) {
    return null;
  }
  candidates.sort((a, b) => a.rank - b.rank);
  return { keyType: candidates[0]!.keyType, keyBase64: candidates[0]!.keyBase64 };
}

function extractSshKeygenSha256(stdout: string): string | null {
  const match = /\b(SHA256:[A-Za-z0-9+/]+)=*\b/.exec(stdout);
  return match ? match[1]! : null;
}

function chunkBase64Lines(buf: Buffer): string {
  const b64 = buf.toString('base64');
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76));
  }
  return lines.join('\n');
}

function buildRemoteBootstrapScript(params: {
  bundleBase64: string;
  tunnelPort: number;
  credentialToken: string;
  cleanHost: string;
}): string {
  const isIpv6 = params.cleanHost.includes(':');
  const isIpv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(params.cleanHost);
  const sanEntry = isIpv4 || isIpv6 ? `IP:${params.cleanHost}` : `DNS:${params.cleanHost}`;

  return [
    'set -eu',
    'SUDO=""',
    'if [ "$(id -u)" -ne 0 ]; then',
    '  SUDO="sudo -n"',
    'fi',
    '$SUDO install -d -m 0755 /opt/claude-vm-server',
    '$SUDO install -d -m 0700 /etc/claude-vm-server',
    'TMP_BUNDLE="$(mktemp)"',
    'trap \'rm -f "$TMP_BUNDLE"\' EXIT',
    "cat <<'__CLAUDE_VM_BUNDLE_EOF__' | base64 -d > \"$TMP_BUNDLE\"",
    params.bundleBase64,
    '__CLAUDE_VM_BUNDLE_EOF__',
    '$SUDO install -m 0644 "$TMP_BUNDLE" /opt/claude-vm-server/claude-vm-server.cjs',
    `$SUDO openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\`,
    `  -keyout /etc/claude-vm-server/tls.key \\`,
    `  -out /etc/claude-vm-server/tls.crt \\`,
    `  -days 3650 -subj "/CN=claude-vm-server" \\`,
    `  -addext "subjectAltName=${sanEntry}" >/dev/null 2>&1 || \\`,
    `$SUDO openssl req -x509 -newkey rsa:2048 -nodes \\`,
    `  -keyout /etc/claude-vm-server/tls.key \\`,
    `  -out /etc/claude-vm-server/tls.crt \\`,
    `  -days 3650 -subj "/CN=claude-vm-server" >/dev/null 2>&1`,
    '$SUDO chmod 0600 /etc/claude-vm-server/tls.key',
    '$SUDO chmod 0644 /etc/claude-vm-server/tls.crt',
    '$SUDO sh -c \'umask 077 && cat > /etc/claude-vm-server/server.env\' <<\'__CLAUDE_VM_ENV_EOF__\'',
    `CLAUDE_VM_PORT=${params.tunnelPort}`,
    `CLAUDE_VM_TUNNEL_TOKEN=${params.credentialToken}`,
    'CLAUDE_VM_CERT_PATH=/etc/claude-vm-server/tls.crt',
    'CLAUDE_VM_KEY_PATH=/etc/claude-vm-server/tls.key',
    '__CLAUDE_VM_ENV_EOF__',
    '$SUDO sh -c \'cat > /etc/systemd/system/claude-vm-server.service\' <<\'__CLAUDE_VM_UNIT_EOF__\'',
    '[Unit]',
    'Description=Claude-VM Isolated Remote Server',
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    'EnvironmentFile=/etc/claude-vm-server/server.env',
    'WorkingDirectory=/opt/claude-vm-server',
    'ExecStart=/usr/bin/env node /opt/claude-vm-server/claude-vm-server.cjs',
    'Restart=always',
    'RestartSec=3',
    'NoNewPrivileges=true',
    '',
    '[Install]',
    'WantedBy=multi-user.target',
    '__CLAUDE_VM_UNIT_EOF__',
    '$SUDO systemctl daemon-reload',
    '$SUDO systemctl enable claude-vm-server >/dev/null 2>&1 || true',
    '$SUDO systemctl restart claude-vm-server',
    'CERT_FP="$($SUDO openssl x509 -in /etc/claude-vm-server/tls.crt -noout -fingerprint -sha256 | sed \'s/^.*=//;s/://g\' | tr \'A-F\' \'a-f\')"',
    `printf '${PROVISION_MARKER_PREFIX}{"pinnedCertSha256":"%s","tunnelPort":${params.tunnelPort}}\\n' "$CERT_FP"`,
    '',
  ].join('\n');
}

export class RemoteVpsProvisioner {
  private readonly tempParentDir: string;
  private readonly defaultServerBundlePath?: string;
  private readonly hostKeyCacheTtlMs: number;
  private readonly effectivePlatform: NodeJS.Platform;
  private readonly nowFn: () => number;
  private readonly randomBytesFn: (size: number) => Buffer;
  private readonly execFileImpl: SshExecFileRunner;
  private readonly hasCustomExecFileImpl: boolean;
  private readonly lookupHostFn?: (
    hostname: string,
  ) => Promise<Array<{ address: string; family: number }>>;
  private readonly hostKeyCache = new Map<string, CachedHostKeyEntry>();

  constructor(options: RemoteVpsProvisionerOptions = {}) {
    this.tempParentDir = options.tempParentDir ?? os.tmpdir();
    this.defaultServerBundlePath = options.defaultServerBundlePath;
    this.hostKeyCacheTtlMs = options.hostKeyCacheTtlMs ?? HOST_KEY_CACHE_TTL_MS;
    this.effectivePlatform = options.platform ?? process.platform;
    this.nowFn = options.now ?? (() => Date.now());
    this.randomBytesFn = options.randomBytes ?? ((n) => crypto.randomBytes(n));
    this.execFileImpl = options.execFileImpl ?? defaultSshExecFile;
    this.hasCustomExecFileImpl = options.execFileImpl !== undefined;
    this.lookupHostFn = options.lookupHostFn;
  }

  private async assertResolvedHostPublicIp(cleanHost: string): Promise<void> {
    if (net.isIP(cleanHost) !== 0) {
      return;
    }
    if (!this.lookupHostFn && this.hasCustomExecFileImpl) {
      return;
    }
    const lookup =
      this.lookupHostFn ??
      ((hostname: string) => dns.promises.lookup(hostname, { all: true, verbatim: true }));
    const records = await lookup(cleanHost);
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(
        `SSRF guard: DNS resolution for remote VPS host "${cleanHost}" returned no A/AAAA records.`,
      );
    }
    for (const record of records) {
      const addr = typeof record?.address === 'string' ? record.address.trim() : '';
      const canonicalAddr = addr ? canonicalizeEndpointHost(addr) : '';
      if (!addr || isForbiddenPrivateIp(addr) || isForbiddenPrivateIp(canonicalAddr)) {
        throw new Error(
          `SSRF guard: remote VPS host "${cleanHost}" resolved to forbidden loopback, private, CGNAT, or link-local IP "${addr || 'empty'}".`,
        );
      }
    }
  }

  private createEphemeralHome(): { tempDir: string; env: NodeJS.ProcessEnv } {
    fs.mkdirSync(this.tempParentDir, { recursive: true });
    const tempDir = fs.mkdtempSync(path.join(this.tempParentDir, 'claude-vm-ssh-'));
    fs.chmodSync(tempDir, 0o700);
    const innerTmp = path.join(tempDir, 'tmp');
    fs.mkdirSync(innerTmp, { mode: 0o700 });

    const env: NodeJS.ProcessEnv = {
      ...buildIsolatedHostToolEnv({ scratchHomeDir: tempDir }),
      SSH_AUTH_SOCK: '',
    };
    return { tempDir, env };
  }

  private makeCacheKey(host: string, sshPort: number, sha256: string): string {
    return `${host}:${sshPort}:${sha256}`;
  }

  private pruneAndGetCachedKey(
    host: string,
    sshPort: number,
    sha256: string,
  ): CachedHostKeyEntry | null {
    const now = this.nowFn();
    for (const [k, entry] of this.hostKeyCache.entries()) {
      if (now - entry.cachedAtMs >= this.hostKeyCacheTtlMs) {
        this.hostKeyCache.delete(k);
      }
    }
    const key = this.makeCacheKey(host, sshPort, sha256);
    return this.hostKeyCache.get(key) ?? null;
  }

  private storeCachedKey(host: string, sshPort: number, entry: CachedHostKeyEntry): void {
    const key = this.makeCacheKey(host, sshPort, entry.hostKeySha256);
    if (this.hostKeyCache.size >= HOST_KEY_CACHE_MAX_ENTRIES && !this.hostKeyCache.has(key)) {
      const oldestKey = this.hostKeyCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.hostKeyCache.delete(oldestKey);
      }
    }
    this.hostKeyCache.set(key, entry);
  }

  public async probeHostKey(params: ProbeHostKeyParams): Promise<ProvisionRemoteVpsResult> {
    const cleanHost = validateRemoteVpsHost(params.host);
    const sshPort = validateSshPort(params.sshPort);
    await this.assertResolvedHostPublicIp(cleanHost);

    const { tempDir, env } = this.createEphemeralHome();
    try {
      const scanRes = await this.execFileImpl(
        'ssh-keyscan',
        ['-p', String(sshPort), '-T', '8', '-t', 'ed25519,ecdsa,rsa', cleanHost],
        { env, timeoutMs: 12_000 },
      );

      const selected = selectPreferredScannedKey(scanRes.stdout);
      if (!selected) {
        throw new Error(
          `No valid SSH public host key returned by ${cleanHost}:${sshPort}.`,
        );
      }

      const tempKeyFile = path.join(tempDir, 'probed_host.pub');
      fs.writeFileSync(
        tempKeyFile,
        `${cleanHost} ${selected.keyType} ${selected.keyBase64}\n`,
        { mode: 0o600 },
      );

      const fpRes = await this.execFileImpl(
        'ssh-keygen',
        ['-lf', tempKeyFile, '-E', 'sha256'],
        { env, timeoutMs: 8_000 },
      );

      const extractedFp = extractSshKeygenSha256(fpRes.stdout);
      if (!extractedFp) {
        throw new Error('Failed to parse SHA256 host key fingerprint from ssh-keygen output.');
      }
      const hostKeySha256 = normalizeHostKeyFingerprint(extractedFp);

      this.storeCachedKey(cleanHost, sshPort, {
        keyType: selected.keyType,
        keyBase64: selected.keyBase64,
        hostKeySha256,
        cachedAtMs: this.nowFn(),
      });

      return {
        action: 'probe-host-key',
        host: cleanHost,
        sshPort,
        hostKeyType: selected.keyType,
        hostKeySha256,
        endpointUrl: null,
        pinnedCertSha256: null,
        credentialToken: null,
        detail: `Verified remote ${selected.keyType} host key (${hostKeySha256}) on ${cleanHost}:${sshPort}.`,
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }

  public async provision(params: ProvisionVpsParams): Promise<ProvisionRemoteVpsResult> {
    const cleanHost = validateRemoteVpsHost(params.host);
    const sshPort = validateSshPort(params.sshPort);
    const sshUsername = validateSshUsername(params.sshUsername);
    const tunnelPort = validateTunnelPort(params.tunnelPort);
    const expectedSha256 = normalizeHostKeyFingerprint(params.expectedHostKeySha256);

    const hasPrivateKey =
      typeof params.sshPrivateKeyPem === 'string' && params.sshPrivateKeyPem.trim().length > 0;
    const hasPassword =
      typeof params.sshPassword === 'string' && params.sshPassword.length > 0;
    if (!hasPrivateKey && !hasPassword) {
      throw new Error(
        'Remote VPS provisioning requires either sshPrivateKeyPem or sshPassword.',
      );
    }

    const bundlePath = params.serverBundlePath ?? this.defaultServerBundlePath;
    if (!bundlePath || !fs.existsSync(bundlePath) || !fs.statSync(bundlePath).isFile()) {
      throw new Error(
        'Server bundle file (claude-vm-server.bundle.cjs) was not found on host.',
      );
    }
    const bundleBytes = fs.readFileSync(bundlePath);

    await this.assertResolvedHostPublicIp(cleanHost);

    // Resolve pinned public key line for expectedHostKeySha256 (fail-closed on TOFU mismatch!)
    let pinnedKey = this.pruneAndGetCachedKey(cleanHost, sshPort, expectedSha256);
    if (!pinnedKey) {
      const liveProbe = await this.probeHostKey({ host: cleanHost, sshPort });
      if (liveProbe.hostKeySha256 !== expectedSha256) {
        throw new Error(
          `SSH host key mismatch (TOFU abort) for ${cleanHost}:${sshPort}: expected ${expectedSha256}, got ${liveProbe.hostKeySha256}.`,
        );
      }
      pinnedKey = this.pruneAndGetCachedKey(cleanHost, sshPort, expectedSha256);
      if (!pinnedKey) {
        throw new Error('Failed to retain verified SSH host key for known_hosts pinning.');
      }
    }

    const credentialToken = this.randomBytesFn(32).toString('hex');
    const bootstrapScript = buildRemoteBootstrapScript({
      bundleBase64: chunkBase64Lines(bundleBytes),
      tunnelPort,
      credentialToken,
      cleanHost,
    });

    const { tempDir, env } = this.createEphemeralHome();
    try {
      const knownHostsPath = path.join(tempDir, 'known_hosts');
      const knownHostsLines = [
        `${cleanHost} ${pinnedKey.keyType} ${pinnedKey.keyBase64}`,
        `[${cleanHost}]:${sshPort} ${pinnedKey.keyType} ${pinnedKey.keyBase64}`,
      ].join('\n');
      fs.writeFileSync(knownHostsPath, `${knownHostsLines}\n`, { mode: 0o600 });
      fs.chmodSync(knownHostsPath, 0o600);

      const emptyKnownHostsPath = path.join(tempDir, 'empty_known_hosts');
      fs.writeFileSync(emptyKnownHostsPath, '', { mode: 0o600 });
      fs.chmodSync(emptyKnownHostsPath, 0o600);

      const sshArgs: string[] = [
        '-F',
        'none',
        '-o',
        'IdentityAgent=none',
        '-o',
        'IdentitiesOnly=yes',
        '-o',
        'StrictHostKeyChecking=yes',
        '-o',
        `UserKnownHostsFile=${knownHostsPath}`,
        '-o',
        `GlobalKnownHostsFile=${emptyKnownHostsPath}`,
        '-o',
        'ConnectTimeout=15',
        '-o',
        'ServerAliveInterval=15',
        '-o',
        'ServerAliveCountMax=3',
        '-T',
        '-p',
        String(sshPort),
      ];

      const execEnv: NodeJS.ProcessEnv = { ...env, SSH_AUTH_SOCK: '' };

      if (hasPrivateKey) {
        const keyPath = path.join(tempDir, 'id_ephemeral');
        const normalizedPem = `${params.sshPrivateKeyPem!.replace(/\r\n/g, '\n').trimEnd()}\n`;
        fs.writeFileSync(keyPath, normalizedPem, { mode: 0o600 });
        fs.chmodSync(keyPath, 0o600);
        sshArgs.push(
          '-o',
          'BatchMode=yes',
          '-o',
          'PasswordAuthentication=no',
          '-o',
          'KbdInteractiveAuthentication=no',
          '-o',
          'PubkeyAuthentication=yes',
          '-i',
          keyPath,
        );
      } else {
        const pwFilePath = path.join(tempDir, 'askpass.secret');
        const isWin32 = this.effectivePlatform === 'win32';
        const askpassScriptPath = path.join(tempDir, isWin32 ? 'askpass.cmd' : 'askpass.sh');
        fs.writeFileSync(pwFilePath, params.sshPassword!, { mode: 0o600 });
        fs.chmodSync(pwFilePath, 0o600);
        fs.writeFileSync(
          askpassScriptPath,
          isWin32
            ? '@echo off\r\ntype "%CLAUDE_VM_ASKPASS_PW_FILE%"\r\n'
            : '#!/bin/sh\ncat "$CLAUDE_VM_ASKPASS_PW_FILE"\n',
          { mode: 0o700 },
        );
        fs.chmodSync(askpassScriptPath, 0o700);

        execEnv.SSH_ASKPASS = askpassScriptPath;
        execEnv.SSH_ASKPASS_REQUIRE = 'force';
        execEnv.DISPLAY = ':0';
        execEnv.CLAUDE_VM_ASKPASS_PW_FILE = pwFilePath;

        sshArgs.push(
          '-o',
          'PubkeyAuthentication=no',
          '-o',
          'PreferredAuthentications=password,keyboard-interactive',
          '-o',
          'NumberOfPasswordPrompts=1',
        );
      }

      sshArgs.push('--', `${sshUsername}@${cleanHost}`, 'sh -eu');

      const sshRes = await this.execFileImpl('ssh', sshArgs, {
        env: execEnv,
        stdin: bootstrapScript,
        timeoutMs: 120_000,
      });

      const markerLine = sshRes.stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.startsWith(PROVISION_MARKER_PREFIX));

      if (!markerLine) {
        throw new Error(
          'Remote VPS bootstrap did not emit verified TLS certificate metadata.',
        );
      }

      const markerJson = JSON.parse(
        markerLine.slice(PROVISION_MARKER_PREFIX.length),
      ) as { pinnedCertSha256?: unknown };
      if (typeof markerJson.pinnedCertSha256 !== 'string') {
        throw new Error('Remote VPS bootstrap returned malformed certificate fingerprint.');
      }

      const pinnedCertSha256 = normalizeCertSha256Hex(markerJson.pinnedCertSha256);
      const endpointHost = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;
      const endpointUrl = `wss://${endpointHost}:${tunnelPort}`;

      return {
        action: 'provision',
        host: cleanHost,
        sshPort,
        hostKeyType: pinnedKey.keyType,
        hostKeySha256: expectedSha256,
        endpointUrl,
        pinnedCertSha256,
        credentialToken,
        detail: `Provisioned claude-vm-server on ${endpointUrl} with pinned TLS certificate.`,
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }

  public async execute(
    input: ProvisionRemoteVpsInput,
    options?: { serverBundlePath?: string },
  ): Promise<ProvisionRemoteVpsResult> {
    if (input.action === 'probe-host-key') {
      return this.probeHostKey({
        host: input.host,
        sshPort: input.sshPort,
      });
    }
    return this.provision({
      host: input.host,
      sshPort: input.sshPort,
      sshUsername: input.sshUsername,
      sshPassword: input.sshPassword,
      sshPrivateKeyPem: input.sshPrivateKeyPem,
      expectedHostKeySha256: input.expectedHostKeySha256,
      tunnelPort: input.tunnelPort,
      serverBundlePath: options?.serverBundlePath,
    });
  }
}
