import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  MountSecurityError,
  ProfileSchema,
  resolveAlignedGeoLocale,
  validateAuthorizedMount,
  type EgressCheckResult,
  type Profile,
} from '@claudedeck/shared';
import { TunnelServer, TunnelTlsPinError } from '@claudedeck/tunnel';
import { parse as parseYaml } from 'yaml';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  PreflightGateError,
  ProfileRuntimeManager,
  materializeProfileBundle,
} from './index.js';

const execFileAsync = promisify(execFile);

function createValidTestProfile(overrides: Partial<Profile> = {}): Profile {
  const now = new Date().toISOString();
  const base = ProfileSchema.parse({
    id: crypto.randomUUID(),
    name: 'US West Dev Profile',
    group: 'Engineering',
    tags: ['isolated'],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'local-container',
    fingerprint: {
      hostname: 'WS-B650M-7A2F',
      machineId: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
      hardwareUuid: crypto.randomUUID(),
      macAddress: '02:4a:8b:1c:2d:3e',
      gatewayMacAddress: '02:4a:8b:1c:2d:3f',
      smbios: {
        vendor: 'ASUS',
        productModel: 'ROG STRIX B650E-F',
        systemSerial: 'SN9A8B7C6D5E',
        boardSerial: 'MB1A2B3C4D5E',
        chassisSerial: 'CH5E4D3C2B1A',
      },
      guestUsers: {
        workspaceUser: 'dev_alex',
        workspaceHome: '/home/dev_alex',
        browserUser: 'web_alex',
        browserHome: '/home/web_alex',
      },
      audioDevice: {
        vendor: 'Focusrite',
        model: 'Scarlett 2i2 USB',
        sinkName: 'usb_scarlett_2i2',
        description: 'Focusrite Scarlett 2i2 USB Audio',
      },
      display: {
        screenWidth: 1920,
        screenHeight: 1080,
        windowWidth: 1440,
        windowHeight: 900,
        pixelRatio: 2,
      },
      browserPolicy: {
        webgl: 'native',
        canvas: 'block-readback',
        graphicsBackend: 'angle-opengl',
        extensionName: 'Viewport Sync Helper',
        extensionId: 'abcdefghijklmnopabcdefghijklmnop',
      },
      createdAt: now,
      rotatedAt: now,
    },
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
    },
    proxy: {
      mode: 'node',
      targetId: 'node-us-sjc-01',
      expectedCountryCode: 'US',
      dedicatedMixedPort: 24100,
      dedicatedDnsPort: 25100,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {},
    status: 'stopped',
    lastError: null,
    createdAt: now,
    updatedAt: now,
  });

  return {
    ...base,
    ...overrides,
  };
}

function createVerifiedEgress(overrides: Partial<EgressCheckResult> = {}): EgressCheckResult {
  return {
    ok: true,
    exitIp: '198.51.100.42',
    countryCode: 'US',
    countryName: 'United States',
    city: 'San Jose',
    asn: 'AS13335',
    timezone: 'America/Los_Angeles',
    alignedLocale: 'en_US.UTF-8',
    alignedBrowserLang: 'en-US',
    latencyMs: 68,
    checkedAt: new Date().toISOString(),
    error: null,
    ...overrides,
  };
}

describe('@claudedeck/runtime-driver', () => {
  let tempRoot: string;
  let fakeHomeDir: string;
  let workRootDir: string;
  let projectDir: string;
  const activeServers: TunnelServer[] = [];
  const activeManagers: ProfileRuntimeManager[] = [];

  beforeEach(async () => {
    tempRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-rt-test-'));
    fakeHomeDir = path.join(tempRoot, 'simulated-user-home');
    workRootDir = path.join(tempRoot, 'workroot');
    projectDir = path.join(tempRoot, 'clean-project');

    await Promise.all([
      fs.promises.mkdir(path.join(fakeHomeDir, '.ssh'), { recursive: true }),
      fs.promises.mkdir(path.join(fakeHomeDir, '.claude'), { recursive: true }),
      fs.promises.mkdir(path.join(fakeHomeDir, 'Library'), { recursive: true }),
      fs.promises.mkdir(workRootDir, { recursive: true }),
      fs.promises.mkdir(path.join(projectDir, 'src'), { recursive: true }),
    ]);

    await fs.promises.writeFile(
      path.join(projectDir, 'src', 'index.ts'),
      'export const ready = true;\n',
      'utf8',
    );
  });

  afterEach(async () => {
    while (activeManagers.length > 0) {
      const mgr = activeManagers.pop()!;
      void mgr;
    }
    while (activeServers.length > 0) {
      const srv = activeServers.pop()!;
      await srv.stop();
    }
    await fs.promises.rm(tempRoot, { recursive: true, force: true });
  });

  it('blocks launch fail-closed when proxy targetId is missing or egress verification fails', async () => {
    const noProxyProfile = createValidTestProfile({
      proxy: {
        mode: 'node',
        targetId: null,
        expectedCountryCode: null,
        dedicatedMixedPort: 24101,
        dedicatedDnsPort: 25101,
      },
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });

    await expect(manager.start(noProxyProfile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'MISSING_PROXY_TARGET',
    });
    expect(manager.getStatus(noProxyProfile.id)).toBeNull();

    const failingProxyProfile = createValidTestProfile();
    const failingManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () =>
        createVerifiedEgress({
          ok: false,
          exitIp: null,
          error: 'Mihomo outbound connection refused',
        }),
    });

    await expect(failingManager.start(failingProxyProfile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'EGRESS_FAILED',
    });
    expect(failingManager.getStatus(failingProxyProfile.id)).toBeNull();
  });

  it('blocks launch when proxy exit timezone is missing/invalid or exit country mismatches', async () => {
    const profile = createValidTestProfile();

    const missingTzManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () =>
        createVerifiedEgress({
          timezone: null,
        }),
    });

    await expect(missingTzManager.start(profile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'GEO_ALIGNMENT_FAILED',
    });

    const wrongCountryManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () =>
        createVerifiedEgress({
          countryCode: 'DE',
          timezone: 'Europe/Berlin',
        }),
    });

    await expect(wrongCountryManager.start(profile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'COUNTRY_MISMATCH',
    });
  });

  it('rejects $HOME, ~/.ssh, ~/.claude, and symlink-swapped mounts during preflight gate AND inside materializeProfileBundle', async () => {
    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });

    // 1. Direct $HOME mount attempt
    const homeMountProfile = createValidTestProfile({
      authorizedMounts: [
        {
          id: crypto.randomUUID(),
          hostPath: fakeHomeDir,
          guestAlias: 'host-home',
          readOnly: true,
        },
      ],
    });
    await expect(manager.start(homeMountProfile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'MOUNT_VALIDATION_FAILED',
    });

    // Also verify materializeProfileBundle directly enforces validateAuthorizedMount
    const alignedGeo = resolveAlignedGeoLocale(
      { timezone: 'America/Los_Angeles', countryCode: 'US' },
      'en_US',
    );
    await expect(
      materializeProfileBundle(workRootDir, homeMountProfile, alignedGeo, {}, {
        hostHomeDir: fakeHomeDir,
      }),
    ).rejects.toBeInstanceOf(MountSecurityError);

    // 2. ~/.ssh dot-directory mount attempt
    const sshMountProfile = createValidTestProfile({
      authorizedMounts: [
        {
          id: crypto.randomUUID(),
          hostPath: path.join(fakeHomeDir, '.ssh'),
          guestAlias: 'ssh-keys',
          readOnly: true,
        },
      ],
    });
    await expect(manager.start(sshMountProfile)).rejects.toMatchObject({
      name: 'PreflightGateError',
      code: 'MOUNT_VALIDATION_FAILED',
    });

    // 3. Symlink swap after initial registration pointing to ~/.claude
    const swapDir = path.join(tempRoot, 'swappable-proj');
    await fs.promises.mkdir(swapDir, { recursive: true });
    const validMount = validateAuthorizedMount(
      {
        hostPath: swapDir,
        guestAlias: 'swappable',
        readOnly: false,
      },
      [],
      { homeDir: fakeHomeDir },
    );

    // Swap directory for a symlink targeting ~/.claude BEFORE start()
    await fs.promises.rm(swapDir, { recursive: true, force: true });
    await fs.promises.symlink(path.join(fakeHomeDir, '.claude'), swapDir);

    const swappedProfile = createValidTestProfile({
      authorizedMounts: [validMount],
    });
    await expect(manager.start(swappedProfile)).rejects.toBeInstanceOf(PreflightGateError);
  });

  it('enforces proxy TZ + en_US.UTF-8 lock and materializes fail-closed nftables.conf (with DNS :53 DNAT) and clean lima-base.yaml', async () => {
    // dedicatedMixedPort 24222 -> slot = ((24222 - 24100) % 250) + 1 = 123 -> 10.200.123.1
    const jpProfile = createValidTestProfile({
      proxy: {
        mode: 'node',
        targetId: 'node-jp-tyo-01',
        expectedCountryCode: 'JP',
        dedicatedMixedPort: 24222,
        dedicatedDnsPort: 25222,
      },
      authorizedMounts: [],
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () =>
        createVerifiedEgress({
          exitIp: '203.0.113.88',
          countryCode: 'JP',
          countryName: 'Japan',
          city: 'Tokyo',
          timezone: 'Asia/Tokyo',
        }),
    });

    const instance = await manager.start(jpProfile);
    expect(instance.status).toBe('running');
    expect(instance.appliedEnv.TZ).toBe('Asia/Tokyo');
    expect(instance.appliedEnv.LANG).toBe('en_US.UTF-8');
    expect(instance.appliedEnv.LC_ALL).toBe('en_US.UTF-8');
    expect(instance.appliedEnv.HOME).toBe('/home/dev_alex');
    expect(instance.appliedEnv.USER).toBe('dev_alex');
    expect(instance.appliedEnv.ALL_PROXY).toBe('socks5h://10.200.123.1:24222');
    expect(instance.mountedPaths).toEqual([]);
    expect(instance.bundleDir).toBeTruthy();

    const bundleDir = instance.bundleDir!;
    const [nftConf, limaRaw, guestEnvRaw, chromiumRaw, manifestRaw] = await Promise.all([
      fs.promises.readFile(path.join(bundleDir, 'nftables.conf'), 'utf8'),
      fs.promises.readFile(path.join(bundleDir, 'lima-base.yaml'), 'utf8'),
      fs.promises.readFile(path.join(bundleDir, 'guest-env.json'), 'utf8'),
      fs.promises.readFile(path.join(bundleDir, 'chromium-flags.json'), 'utf8'),
      fs.promises.readFile(path.join(bundleDir, 'launch-manifest.json'), 'utf8'),
    ]);

    // Verify nftables.conf is strictly fail-closed and includes DNS :53 DNAT
    expect(nftConf).toContain('flush ruleset');
    expect(nftConf).toContain('table inet claudedeck_failclosed');
    expect(nftConf.match(/policy drop;/g)?.length).toBe(3);
    expect(nftConf).toContain('meta nfproto ipv6 counter drop');
    expect(nftConf).toContain('udp dport 53 dnat ip to 10.200.123.1:25222');
    expect(nftConf).toContain('tcp dport 53 dnat ip to 10.200.123.1:25222');
    expect(nftConf).toContain('ip daddr 10.200.123.1 tcp dport 24222 accept');
    expect(nftConf).toContain('ip daddr 10.200.123.1 udp dport 25222 accept');
    expect(nftConf).not.toMatch(/policy accept/i);

    // Verify lima-base.yaml has mounts: [] and NEVER mounts ~ or /Users
    expect(limaRaw).not.toContain('~');
    expect(limaRaw).not.toContain('/Users');
    const parsedLima = parseYaml(limaRaw) as {
      mounts: unknown[];
      ssh: { loadDotSSHPubKeys: boolean; forwardAgent: boolean };
      hostResolver: { enabled: boolean };
    };
    expect(parsedLima.mounts).toEqual([]);
    expect(parsedLima.ssh.loadDotSSHPubKeys).toBe(false);
    expect(parsedLima.ssh.forwardAgent).toBe(false);
    expect(parsedLima.hostResolver.enabled).toBe(false);

    // Verify guest-env.json, chromium-flags.json, and launch-manifest.json
    const parsedEnv = JSON.parse(guestEnvRaw) as Record<string, string>;
    expect(parsedEnv.TZ).toBe('Asia/Tokyo');
    expect(parsedEnv.LANG).toBe('en_US.UTF-8');

    const parsedChromium = JSON.parse(chromiumRaw) as { args: string[] };
    expect(parsedChromium.args).toContain('--proxy-server=socks5://10.200.123.1:24222');
    expect(parsedChromium.args).toContain(
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    );
    expect(parsedChromium.args).toContain('--lang=en-US');

    const parsedManifest = JSON.parse(manifestRaw) as {
      commands: {
        claudeDesktop: { executable: string; display: string };
        claudeCodeCli: { executable: string };
        chromium: { display: string };
      };
    };
    expect(parsedManifest.commands.claudeDesktop.executable).toBe('/usr/bin/claude-desktop');
    expect(parsedManifest.commands.claudeCodeCli.executable).toContain('claudedeck-code-shell');
    // Separate X11 displays for workspaceUser and browserUser
    expect(parsedManifest.commands.claudeDesktop.display).not.toBe(
      parsedManifest.commands.chromium.display,
    );

    const updated = await manager.openSurface(jpProfile.id, 'auth-browser');
    expect(updated.activeSurfaces).toContain('auth-browser');

    const diag = manager.inspectDiagnostics(jpProfile);
    expect(diag.securityChecks.every((c) => c.passed)).toBe(true);

    const stopped = await manager.stop(jpProfile.id);
    expect(stopped.status).toBe('stopped');

    // Verify removeProfileArtifacts cleans <workRootDir>/runtimes/<profile.id> and blocks traversal
    expect(fs.existsSync(bundleDir)).toBe(true);
    expect(() => manager.removeProfileArtifacts('../outside')).toThrow();
    manager.removeProfileArtifacts(jpProfile.id);
    expect(fs.existsSync(bundleDir)).toBe(false);
  });

  it('assigns distinct 10.200.<slot>.* /30 subnets and VNC ports across profiles, writes plain KEY=VALUE bootstrap.env, and validates profile-netns-init.sh syntax without source', async () => {
    const profileA = createValidTestProfile({
      proxy: {
        mode: 'node',
        targetId: 'node-us-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24100,
        dedicatedDnsPort: 25100,
      },
    });
    const profileB = createValidTestProfile({
      proxy: {
        mode: 'node',
        targetId: 'node-us-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24101,
        dedicatedDnsPort: 25101,
      },
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });

    const [instA, instB] = await Promise.all([
      manager.start(profileA),
      manager.start(profileB),
    ]);

    expect(instA.appliedEnv.ALL_PROXY).toBe('socks5h://10.200.1.1:24100');
    expect(instB.appliedEnv.ALL_PROXY).toBe('socks5h://10.200.2.1:24101');

    const [bootA, bootB] = await Promise.all([
      fs.promises.readFile(path.join(instA.bundleDir!, 'bootstrap.env'), 'utf8'),
      fs.promises.readFile(path.join(instB.bundleDir!, 'bootstrap.env'), 'utf8'),
    ]);

    expect(bootA).toContain('GATEWAY_CIDR=10.200.1.1/30\n');
    expect(bootA).toContain('GUEST_CIDR=10.200.1.2/30\n');
    expect(bootA).toContain('VNC_PORT=5902\n');
    expect(bootA).toContain('BROWSER_VNC_PORT=5903\n');
    expect(bootA).not.toContain('"');

    expect(bootB).toContain('GATEWAY_CIDR=10.200.2.1/30\n');
    expect(bootB).toContain('GUEST_CIDR=10.200.2.2/30\n');
    expect(bootB).toContain('VNC_PORT=5904\n');
    expect(bootB).toContain('BROWSER_VNC_PORT=5905\n');
    expect(bootB).not.toContain('"');

    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScriptContent = await fs.promises.readFile(initScriptPath, 'utf8');

    // Zero `source` or `. <file>` shell evaluation and zero `su -c` string interpolation
    expect(initScriptContent).not.toMatch(/\bsource\b/);
    expect(initScriptContent).not.toMatch(/\bsu\s+-/);
    expect(initScriptContent).toContain("while IFS='=' read -r key val");
    expect(initScriptContent).toContain('runuser -u "${WORKSPACE_USER}" -- env -i');
    expect(initScriptContent).toContain('runuser -u "${BROWSER_USER}" -- env -i');
    expect(initScriptContent).toContain('peer name eth0 netns "${NETNS_NAME}"');
    expect(initScriptContent).toContain('CHROMIUM_FLAGS_PATH');

    // Verify bash -n syntax check passes cleanly
    const { stderr } = await execFileAsync('bash', ['-n', initScriptPath]);
    expect(stderr).toBe('');

    // Prove live execution of profile-netns-init.sh against tampered bootstrap.env NEVER executes $(...) payloads
    const canaryPath = path.join(tempRoot, 'shell-injection-canary');
    const maliciousEnvPath = path.join(tempRoot, 'malicious-bootstrap.env');
    const tamperedEnv = bootA.replace(
      /TZ_IANA=.*/,
      `TZ_IANA=$(touch ${canaryPath})`,
    );
    await fs.promises.writeFile(maliciousEnvPath, tamperedEnv, 'utf8');

    await expect(
      execFileAsync('bash', [initScriptPath, '--env-file', maliciousEnvPath]),
    ).rejects.toMatchObject({ code: 2 });
    expect(fs.existsSync(canaryPath)).toBe(false);

    await manager.stop(profileA.id);
    await manager.stop(profileB.id);
  });

  it('connects remote-vps mode over a live pinned WSS TunnelServer and exposes only authorized mounts', async () => {
    const serverToken = 'remote-vps-secret-token-888888';
    const tunnelServer = new TunnelServer({
      token: serverToken,
    });
    activeServers.push(tunnelServer);
    const endpoint = await tunnelServer.start();

    const authorizedProj = validateAuthorizedMount(
      {
        hostPath: projectDir,
        guestAlias: 'core-sdk',
        readOnly: false,
      },
      [],
      { homeDir: fakeHomeDir },
    );

    const remoteProfile = createValidTestProfile({
      runtimeMode: 'remote-vps',
      authorizedMounts: [authorizedProj],
      remoteVps: {
        endpointUrl: endpoint.endpointUrl,
        pinnedCertSha256: endpoint.fingerprintSha256,
        credentialSecretId: 'sec-vps-1',
      },
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      secretLookup: async (secretId) =>
        secretId === 'sec-vps-1' ? serverToken : null,
    });

    const running = await manager.start(remoteProfile);
    expect(running.status).toBe('running');
    expect(running.tunnelConnected).toBe(true);
    expect(running.mountedPaths).toEqual([
      {
        guestAlias: 'core-sdk',
        guestPath: '/workspace/projects/core-sdk',
        readOnly: false,
      },
    ]);

    const remoteFile = await tunnelServer.readProjectFile(
      'core-sdk',
      'src/index.ts',
      remoteProfile.id,
    );
    expect(Buffer.from(remoteFile.contentBase64, 'base64').toString('utf8')).toBe(
      'export const ready = true;\n',
    );

    // Remote command execution must be disabled by default on profile runtime bridges
    await expect(
      tunnelServer.execInProject('core-sdk', 'git', ['status'], undefined, remoteProfile.id),
    ).rejects.toMatchObject({
      code: 'MOUNT_SECURITY_ERROR',
    });

    const diag = manager.inspectDiagnostics(remoteProfile);
    expect(diag.securityChecks.every((c) => c.passed)).toBe(true);

    const stopped = await manager.stop(remoteProfile.id);
    expect(stopped.status).toBe('stopped');
    expect(stopped.tunnelConnected).toBe(false);

    const badPinProfile = createValidTestProfile({
      runtimeMode: 'remote-vps',
      remoteVps: {
        endpointUrl: endpoint.endpointUrl,
        pinnedCertSha256: 'AA:'.repeat(31) + 'BB',
        credentialSecretId: 'sec-vps-1',
      },
    });
    await expect(manager.start(badPinProfile)).rejects.toBeInstanceOf(TunnelTlsPinError);
  });
});
