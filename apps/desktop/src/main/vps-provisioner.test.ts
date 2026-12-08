import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ProvisionRemoteVpsResultSchema, RemoteVpsConfigSchema } from '@claudedeck/shared';
import {
  RemoteVpsProvisioner,
  validateRemoteVpsHost,
  validateSshUsername,
  type SshExecOptions,
} from './vps-provisioner.js';

const SAMPLE_ED25519_PUB =
  'AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const SAMPLE_HOST_KEY_FP = 'SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s';
const SAMPLE_CERT_FP_COLON =
  'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99';

describe('Ephemeral-SSH RemoteVpsProvisioner (Zero Host ~/.ssh Correlation)', () => {
  const tempDirs: string[] = [];

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const d = tempDirs.pop()!;
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('rejects loopback, RFC1918, CGNAT, link-local, local/internal hostnames, option injection, and invalid SSH usernames', () => {
    const forbiddenHosts = [
      '127.0.0.1',
      '::1',
      '0.0.0.0',
      '10.0.0.5',
      '172.16.10.2',
      '172.31.255.254',
      '192.168.1.20',
      '100.64.0.10', // RFC 6598 CGNAT
      '169.254.169.254', // cloud metadata link-local
      'fe80::1',
      'fd00::1234',
      'localhost',
      'my-box.local',
      'corp-gateway.internal',
      '-oProxyCommand=sh',
      'vps host with spaces.com',
      '',
    ];

    for (const badHost of forbiddenHosts) {
      expect(() => validateRemoteVpsHost(badHost)).toThrow();
    }

    expect(validateRemoteVpsHost('198.51.100.42')).toBe('198.51.100.42');
    expect(validateRemoteVpsHost('edge-01.example.com')).toBe('edge-01.example.com');

    const badUsers = [
      '',
      'Root',
      '0admin',
      '-root',
      'root;whoami',
      'ubuntu user',
      'a'.repeat(33),
    ];
    for (const badUser of badUsers) {
      expect(() => validateSshUsername(badUser)).toThrow();
    }

    expect(validateSshUsername('root')).toBe('root');
    expect(validateSshUsername('ubuntu')).toBe('ubuntu');
    expect(validateSshUsername('_claude-vm_01')).toBe('_claude-vm_01');
  });

  it('probes host key with isolated 0o700 HOME + SSH_AUTH_SOCK="" and aborts fail-closed on TOFU fingerprint mismatch before invoking ssh', async () => {
    const scratchParent = makeTempDir('vps-tofu-');
    const bundleDir = makeTempDir('vps-bundle-');
    const bundlePath = path.join(bundleDir, 'claude-vm-server.bundle.cjs');
    fs.writeFileSync(bundlePath, 'console.log("claude-vm-server");\n');

    const recordedCalls: Array<{
      file: string;
      args: readonly string[];
      homeDir: string;
      homeMode: number;
      sshAuthSock: string | undefined;
    }> = [];

    const provisioner = new RemoteVpsProvisioner({
      tempParentDir: scratchParent,
      defaultServerBundlePath: bundlePath,
      execFileImpl: async (file, args, options: SshExecOptions) => {
        const homeDir = options.env.HOME!;
        const stat = fs.statSync(homeDir);
        recordedCalls.push({
          file,
          args,
          homeDir,
          homeMode: stat.mode & 0o777,
          sshAuthSock: options.env.SSH_AUTH_SOCK,
        });

        if (file === 'ssh-keyscan') {
          return {
            stdout: [
              '# 198.51.100.88:2222 SSH-2.0-OpenSSH_9.6',
              `[198.51.100.88]:2222 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7`,
              `[198.51.100.88]:2222 ssh-ed25519 ${SAMPLE_ED25519_PUB}`,
            ].join('\n'),
            stderr: '',
          };
        }
        if (file === 'ssh-keygen') {
          return {
            stdout: `256 ${SAMPLE_HOST_KEY_FP} 198.51.100.88 (ED25519)\n`,
            stderr: '',
          };
        }
        throw new Error(`Unexpected command ${file}`);
      },
    });

    const probeResult = await provisioner.probeHostKey({
      host: '198.51.100.88',
      sshPort: 2222,
    });
    expect(ProvisionRemoteVpsResultSchema.parse(probeResult)).toBeTruthy();
    expect(probeResult.action).toBe('probe-host-key');
    expect(probeResult.hostKeyType).toBe('ssh-ed25519'); // Preferred over ssh-rsa
    expect(probeResult.hostKeySha256).toBe(SAMPLE_HOST_KEY_FP);

    expect(recordedCalls.map((c) => c.file)).toEqual(['ssh-keyscan', 'ssh-keygen']);
    for (const call of recordedCalls) {
      expect(call.homeDir.startsWith(scratchParent)).toBe(true);
      expect(call.homeDir).not.toBe(os.homedir());
      if (process.platform !== 'win32') {
        expect(call.homeMode).toBe(0o700);
      }
      expect(call.sshAuthSock).toBe('');
      // Ephemeral HOME wiped after probeHostKey completes
      expect(fs.existsSync(call.homeDir)).toBe(false);
    }

    // TOFU mismatch MUST fail closed without ever invoking `ssh`!
    recordedCalls.length = 0;
    await expect(
      provisioner.provision({
        host: '198.51.100.88',
        sshPort: 2222,
        sshUsername: 'ubuntu',
        sshPrivateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK\n-----END OPENSSH PRIVATE KEY-----',
        expectedHostKeySha256: 'SHA256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ',
        tunnelPort: 9443,
      }),
    ).rejects.toThrow(/mismatch|TOFU/i);

    expect(recordedCalls.some((c) => c.file === 'ssh')).toBe(false);
    expect(fs.readdirSync(scratchParent)).toEqual([]);
  });

  it('provisions end-to-end with PEM key and SSH_ASKPASS password (never on argv), pinned known_hosts, and complete temp dir wipe', async () => {
    const scratchParent = makeTempDir('vps-prov-');
    const bundleDir = makeTempDir('vps-srv-');
    const bundlePath = path.join(bundleDir, 'claude-vm-server.bundle.cjs');
    const bundleContent = '// Bundled claude-vm-server v2\nprocess.exit(0);\n';
    fs.writeFileSync(bundlePath, bundleContent);

    let sshCallCount = 0;
    let capturedPemMode = 0;
    let capturedKnownHosts = '';
    let capturedStdin = '';
    let capturedAskpassMode = 0;
    let capturedSecretPwContent = '';
    let capturedAskpassScript = '';
    const capturedHomes: string[] = [];

    const provisioner = new RemoteVpsProvisioner({
      tempParentDir: scratchParent,
      defaultServerBundlePath: bundlePath,
      execFileImpl: async (file, args, options) => {
        const homeDir = options.env.HOME!;
        capturedHomes.push(homeDir);

        if (file === 'ssh-keyscan') {
          return {
            stdout: `203.0.113.10 ssh-ed25519 ${SAMPLE_ED25519_PUB}\n`,
            stderr: '',
          };
        }
        if (file === 'ssh-keygen') {
          return {
            stdout: `256 ${SAMPLE_HOST_KEY_FP} 203.0.113.10 (ED25519)\n`,
            stderr: '',
          };
        }
        if (file === 'ssh') {
          sshCallCount += 1;
          // Mandatory anti-correlation flags (Win32-OpenSSH & POSIX compatible)
          expect(args).toContain('-F');
          expect(args[args.indexOf('-F') + 1]).toBe('none');
          expect(args).toContain('IdentityAgent=none');
          expect(args).toContain('IdentitiesOnly=yes');
          expect(args).toContain('StrictHostKeyChecking=yes');
          expect(options.env.SSH_AUTH_SOCK).toBe('');

          const gkhOpt = args.find((a) => a.startsWith('GlobalKnownHostsFile='))!;
          expect(gkhOpt).toBeDefined();
          const gkhPath = gkhOpt.slice('GlobalKnownHostsFile='.length);
          expect(path.basename(gkhPath)).toBe('empty_known_hosts');
          expect(fs.readFileSync(gkhPath, 'utf8')).toBe('');

          const khOpt = args.find((a) => a.startsWith('UserKnownHostsFile='))!;
          const khPath = khOpt.slice('UserKnownHostsFile='.length);
          capturedKnownHosts = fs.readFileSync(khPath, 'utf8');

          const keyIdx = args.indexOf('-i');
          if (keyIdx !== -1) {
            const keyFile = args[keyIdx + 1]!;
            capturedPemMode = fs.statSync(keyFile).mode & 0o777;
          } else {
            expect(options.env.SSH_ASKPASS_REQUIRE).toBe('force');
            const askpassPath = options.env.SSH_ASKPASS!;
            const pwFilePath = options.env.CLAUDE_VM_ASKPASS_PW_FILE!;
            capturedAskpassMode = fs.statSync(askpassPath).mode & 0o777;
            capturedAskpassScript = fs.readFileSync(askpassPath, 'utf8');
            capturedSecretPwContent = fs.readFileSync(pwFilePath, 'utf8');
          }

          capturedStdin = String(options.stdin ?? '');
          return {
            stdout: [
              'Installing systemd unit...',
              `CLAUDE_VM_PROVISION_RESULT_JSON:{"pinnedCertSha256":"${SAMPLE_CERT_FP_COLON}","tunnelPort":9443}`,
            ].join('\n'),
            stderr: '',
          };
        }
        throw new Error(`Unexpected binary: ${file}`);
      },
    });

    // 1. Provision via execute() with ephemeral PEM private key
    const pemResult = await provisioner.execute({
      action: 'provision',
      host: '203.0.113.10',
      sshPort: 2222,
      sshUsername: 'ubuntu',
      sshPrivateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nKEYDATA\n-----END OPENSSH PRIVATE KEY-----',
      expectedHostKeySha256: SAMPLE_HOST_KEY_FP,
      tunnelPort: 9443,
    });

    expect(ProvisionRemoteVpsResultSchema.parse(pemResult)).toBeTruthy();
    expect(pemResult.endpointUrl).toBe('wss://203.0.113.10:9443');
    expect(pemResult.pinnedCertSha256).toBe(
      SAMPLE_CERT_FP_COLON.replace(/:/g, '').toLowerCase(),
    );
    expect(pemResult.credentialToken).toMatch(/^[0-9a-f]{64}$/);
    expect(
      RemoteVpsConfigSchema.parse({
        endpointUrl: pemResult.endpointUrl,
        pinnedCertSha256: pemResult.pinnedCertSha256,
        credentialSecretId: 'sec_vps_1',
      }),
    ).toBeTruthy();

    if (process.platform !== 'win32') {
      expect(capturedPemMode).toBe(0o600);
    }
    expect(capturedKnownHosts).toContain(`203.0.113.10 ssh-ed25519 ${SAMPLE_ED25519_PUB}`);
    expect(capturedKnownHosts).toContain(`[203.0.113.10]:2222 ssh-ed25519 ${SAMPLE_ED25519_PUB}`);
    expect(capturedStdin).toContain('/opt/claude-vm-server/claude-vm-server.cjs');
    expect(capturedStdin).toContain('claude-vm-server.service');
    expect(capturedStdin).toContain(Buffer.from(bundleContent).toString('base64'));
    // Canonical apps/server env var names in /etc/claude-vm-server/server.env (P0-1)
    expect(capturedStdin).toContain('CLAUDE_VM_PORT=9443');
    expect(capturedStdin).toContain(`CLAUDE_VM_TUNNEL_TOKEN=${pemResult.credentialToken}`);
    expect(capturedStdin).toContain('CLAUDE_VM_CERT_PATH=/etc/claude-vm-server/tls.crt');
    expect(capturedStdin).toContain('CLAUDE_VM_KEY_PATH=/etc/claude-vm-server/tls.key');
    expect(capturedStdin).not.toContain('CLAUDE_VM_TOKEN=');
    expect(capturedStdin).not.toContain('CLAUDE_VM_TLS_CERT=');
    expect(capturedStdin).not.toContain('CLAUDE_VM_TLS_KEY=');

    // 2. Provision with sshPassword containing special characters (uses cached known_hosts key!)
    const complexPassword = `S3cr3t!'$"\\backtick\`pw`;
    let capturedPasswordArgs: readonly string[] = [];
    const pwProvisioner = new RemoteVpsProvisioner({
      tempParentDir: scratchParent,
      defaultServerBundlePath: bundlePath,
      execFileImpl: async (file, args, options) => {
        if (file === 'ssh-keyscan') {
          return { stdout: `203.0.113.10 ssh-ed25519 ${SAMPLE_ED25519_PUB}\n`, stderr: '' };
        }
        if (file === 'ssh-keygen') {
          return { stdout: `256 ${SAMPLE_HOST_KEY_FP} 203.0.113.10 (ED25519)\n`, stderr: '' };
        }
        capturedPasswordArgs = args;
        expect(options.env.SSH_ASKPASS_REQUIRE).toBe('force');
        capturedAskpassMode = fs.statSync(options.env.SSH_ASKPASS!).mode & 0o777;
        capturedAskpassScript = fs.readFileSync(options.env.SSH_ASKPASS!, 'utf8');
        capturedSecretPwContent = fs.readFileSync(options.env.CLAUDE_VM_ASKPASS_PW_FILE!, 'utf8');
        return {
          stdout: `CLAUDE_VM_PROVISION_RESULT_JSON:{"pinnedCertSha256":"${'ab'.repeat(32)}","tunnelPort":8443}\n`,
          stderr: '',
        };
      },
    });

    const pwRes = await pwProvisioner.provision({
      host: '203.0.113.10',
      sshPort: 22,
      sshUsername: 'root',
      sshPassword: complexPassword,
      expectedHostKeySha256: SAMPLE_HOST_KEY_FP,
      tunnelPort: 8443,
    });

    expect(ProvisionRemoteVpsResultSchema.parse(pwRes)).toBeTruthy();
    expect(sshCallCount).toBe(1);
    // Password MUST NEVER appear in CLI argv or askpass script source!
    expect(capturedPasswordArgs.join(' ')).not.toContain(complexPassword);
    expect(capturedAskpassScript).not.toContain(complexPassword);
    if (process.platform !== 'win32') {
      expect(capturedAskpassMode).toBe(0o700);
    }
    expect(capturedSecretPwContent).toBe(complexPassword);

    // Every ephemeral directory under scratchParent must be completely wiped!
    for (const h of capturedHomes) {
      expect(fs.existsSync(h)).toBe(false);
    }
    expect(fs.readdirSync(scratchParent)).toEqual([]);
  });

  it('supports Win32-OpenSSH askpass.cmd + -F none + empty_known_hosts and blocks DNS-rebinding to private/CGNAT/link-local IPs', async () => {
    const scratchParent = makeTempDir('vps-win32-dns-');
    const bundleDir = makeTempDir('vps-win32-bundle-');
    const bundlePath = path.join(bundleDir, 'claude-vm-server.bundle.cjs');
    fs.writeFileSync(bundlePath, 'console.log("server");\n');

    let capturedAskpassFileName = '';
    let capturedAskpassBody = '';
    let capturedFArg = '';
    let capturedGlobalKnownHostsBase = '';
    let currentDnsRecords: Array<{ address: string; family: number }> = [
      { address: '203.0.113.77', family: 4 },
      { address: '169.254.169.254', family: 4 }, // DNS rebinding / split-horizon private IP
    ];
    let execCalled = false;

    const winProvisioner = new RemoteVpsProvisioner({
      tempParentDir: scratchParent,
      defaultServerBundlePath: bundlePath,
      platform: 'win32',
      lookupHostFn: async () => currentDnsRecords,
      execFileImpl: async (file, args, options) => {
        execCalled = true;
        if (file === 'ssh-keyscan') {
          return {
            stdout: `vps.example.com ssh-ed25519 ${SAMPLE_ED25519_PUB}\n`,
            stderr: '',
          };
        }
        if (file === 'ssh-keygen') {
          return {
            stdout: `256 ${SAMPLE_HOST_KEY_FP} vps.example.com (ED25519)\n`,
            stderr: '',
          };
        }
        if (file === 'ssh') {
          capturedFArg = args[args.indexOf('-F') + 1]!;
          const gkh = args.find((a) => a.startsWith('GlobalKnownHostsFile='))!;
          const gkhFile = gkh.slice('GlobalKnownHostsFile='.length);
          capturedGlobalKnownHostsBase = path.basename(gkhFile);
          expect(fs.readFileSync(gkhFile, 'utf8')).toBe('');

          const askpassPath = options.env.SSH_ASKPASS!;
          capturedAskpassFileName = path.basename(askpassPath);
          capturedAskpassBody = fs.readFileSync(askpassPath, 'utf8');
          expect(fs.readFileSync(options.env.CLAUDE_VM_ASKPASS_PW_FILE!, 'utf8')).toBe('WinPw!123');
          return {
            stdout: `CLAUDE_VM_PROVISION_RESULT_JSON:{"pinnedCertSha256":"${'cd'.repeat(32)}","tunnelPort":8443}\n`,
            stderr: '',
          };
        }
        throw new Error(`Unexpected command: ${file}`);
      },
    });

    // 1. Mixed public + link-local/private DNS records MUST fail closed before invoking ssh-keyscan or ssh!
    await expect(
      winProvisioner.probeHostKey({ host: 'vps.example.com', sshPort: 22 }),
    ).rejects.toThrow(/SSRF|forbidden/i);
    expect(execCalled).toBe(false);

    // 2. Empty DNS resolution MUST fail closed!
    currentDnsRecords = [];
    await expect(
      winProvisioner.probeHostKey({ host: 'vps.example.com', sshPort: 22 }),
    ).rejects.toThrow(/SSRF|no A\/AAAA/i);
    expect(execCalled).toBe(false);

    // 3. Public A + AAAA records pass, probe caches host key, and DNS rebinding BEFORE provision() still fails closed!
    currentDnsRecords = [
      { address: '203.0.113.77', family: 4 },
      { address: '2001:db8::10', family: 6 },
    ];
    const probed = await winProvisioner.probeHostKey({ host: 'vps.example.com', sshPort: 22 });
    expect(probed.hostKeySha256).toBe(SAMPLE_HOST_KEY_FP);

    execCalled = false;
    currentDnsRecords = [{ address: '10.0.0.42', family: 4 }];
    await expect(
      winProvisioner.provision({
        host: 'vps.example.com',
        sshPort: 22,
        sshUsername: 'ubuntu',
        sshPassword: 'WinPw!123',
        expectedHostKeySha256: SAMPLE_HOST_KEY_FP,
      }),
    ).rejects.toThrow(/SSRF|forbidden/i);
    expect(execCalled).toBe(false);

    // 4. Valid public DNS on Win32 writes askpass.cmd + -F none + empty_known_hosts
    currentDnsRecords = [{ address: '203.0.113.77', family: 4 }];
    const provisioned = await winProvisioner.provision({
      host: 'vps.example.com',
      sshPort: 22,
      sshUsername: 'ubuntu',
      sshPassword: 'WinPw!123',
      expectedHostKeySha256: SAMPLE_HOST_KEY_FP,
    });
    expect(provisioned.endpointUrl).toBe('wss://vps.example.com:8443');
    expect(capturedFArg).toBe('none');
    expect(capturedGlobalKnownHostsBase).toBe('empty_known_hosts');
    expect(capturedAskpassFileName).toBe('askpass.cmd');
    expect(capturedAskpassBody).toBe('@echo off\r\ntype "%CLAUDE_VM_ASKPASS_PW_FILE%"\r\n');
    expect(fs.readdirSync(scratchParent)).toEqual([]);
  });
});
