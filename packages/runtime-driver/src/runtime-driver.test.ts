import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  MountSecurityError,
  ProfileSchema,
  RuntimeInstanceInfoSchema,
  resolveAlignedGeoLocale,
  validateAuthorizedMount,
  type EgressCheckResult,
  type Profile,
} from '@claudedeck/shared';
import {
  TunnelClient,
  TunnelServer,
  TunnelTlsPinError,
  generateSelfSignedTlsCert,
} from '@claudedeck/tunnel';
import { parse as parseYaml } from 'yaml';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_REMOTE_TUNNEL_RESILIENCE,
  PreflightGateError,
  ProfileRuntimeManager,
  deriveProfileNetworkAllocation,
  materializeProfileBundle,
  renderFailClosedNftables,
  runProfilePreflightGate,
} from './index.js';

const execFileAsync = promisify(execFile);

interface MockRfbServer {
  port: number;
  connectionCount: () => number;
  close: () => Promise<void>;
}

async function startMockRfbServer(): Promise<MockRfbServer> {
  let connections = 0;
  const activeSockets = new Set<net.Socket>();

  const server = net.createServer((socket) => {
    connections += 1;
    activeSockets.add(socket);
    socket.setNoDelay(true);
    socket.on('close', () => activeSockets.delete(socket));
    socket.on('error', () => socket.destroy());

    socket.write(Buffer.from('RFB 003.008\n', 'ascii'));
    socket.on('data', (chunk: Buffer) => {
      socket.write(Buffer.concat([Buffer.from('ACK:', 'ascii'), chunk]));
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind mock RFB TCP server');
  }

  return {
    port: addr.port,
    connectionCount: () => connections,
    close: async () => {
      for (const sock of activeSockets) {
        sock.destroy();
      }
      activeSockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function wsPayloadToBuffer(data: unknown): Promise<Buffer> {
  if (Buffer.isBuffer(data)) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data);
  }
  if (ArrayBuffer.isView(data)) {
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  }
  if (data instanceof Blob) {
    return Buffer.from(await data.arrayBuffer());
  }
  return Buffer.from(String(data), 'utf8');
}

function waitForNativeWsMessage(ws: WebSocket, timeoutMs = 5_000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
    }, timeoutMs);

    const onMessage = (event: MessageEvent) => {
      cleanup();
      void wsPayloadToBuffer(event.data).then(resolve, reject);
    };
    const onError = () => {
      cleanup();
      reject(new Error('WebSocket error while waiting for message'));
    };
    const onClose = () => {
      cleanup();
      reject(new Error('WebSocket closed before message arrived'));
    };

    const cleanup = () => {
      clearTimeout(timer);
      ws.removeEventListener('message', onMessage);
      ws.removeEventListener('error', onError);
      ws.removeEventListener('close', onClose);
    };

    ws.addEventListener('message', onMessage);
    ws.addEventListener('error', onError);
    ws.addEventListener('close', onClose);
  });
}

function openNativeWs(url: string, timeoutMs = 5_000): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';

    const timer = setTimeout(() => {
      cleanup();
      ws.close();
      reject(new Error(`Timed out opening WebSocket to ${url}`));
    }, timeoutMs);

    const onOpen = () => {
      cleanup();
      resolve(ws);
    };
    const onError = () => {
      cleanup();
      reject(new Error(`WebSocket connection failed for ${url}`));
    };
    const onClose = () => {
      cleanup();
      reject(new Error(`WebSocket closed before opening for ${url}`));
    };

    const cleanup = () => {
      clearTimeout(timer);
      ws.removeEventListener('open', onOpen);
      ws.removeEventListener('error', onError);
      ws.removeEventListener('close', onClose);
    };

    ws.addEventListener('open', onOpen);
    ws.addEventListener('error', onError);
    ws.addEventListener('close', onClose);
  });
}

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
  const activeRfbServers: MockRfbServer[] = [];
  const activeSockets: WebSocket[] = [];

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
    while (activeSockets.length > 0) {
      const ws = activeSockets.pop()!;
      try {
        ws.close();
      } catch {
        // ignore close errors during test teardown
      }
    }
    while (activeManagers.length > 0) {
      const mgr = activeManagers.pop()!;
      await mgr.stopAll();
    }
    while (activeServers.length > 0) {
      const srv = activeServers.pop()!;
      await srv.stop();
    }
    while (activeRfbServers.length > 0) {
      const rfb = activeRfbServers.pop()!;
      await rfb.close();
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
    expect(RuntimeInstanceInfoSchema.parse(instance)).toEqual(instance);
    expect(instance.status).toBe('running');
    expect(instance.vncWsEndpoint).toBeNull();
    expect(instance.vncWsToken).toBeNull();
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

    // Verify nftables.conf is strictly fail-closed, includes DNS :53 DNAT, and allows gateway-locked VNC only from 10.200.123.1 on eth0
    expect(nftConf).toContain('flush ruleset');
    expect(nftConf).toContain('table inet claudedeck_failclosed');
    expect(nftConf.match(/policy drop;/g)?.length).toBe(3);
    expect(nftConf.match(/ct state established,related accept/g)?.length).toBe(2);
    expect(nftConf).toContain(
      'iifname "eth0" ip saddr 10.200.123.1 tcp dport { 6146, 6147 } ct state new accept',
    );
    expect(nftConf).toContain('meta nfproto ipv6 counter drop');
    expect(nftConf).toContain('udp dport 53 dnat ip to 10.200.123.1:25222');
    expect(nftConf).toContain('tcp dport 53 dnat ip to 10.200.123.1:25222');
    expect(nftConf).toContain('ip daddr 10.200.123.1 tcp dport 24222 accept');
    expect(nftConf).toContain('ip daddr 10.200.123.1 udp dport 25222 accept');
    expect(nftConf).not.toMatch(/policy accept/i);

    // Reject duplicate VNC ports or invalid veth interface names in renderFailClosedNftables
    expect(() =>
      renderFailClosedNftables({
        proxyGatewayIp: '10.200.123.1',
        proxyPort: 24222,
        dnsPort: 25222,
        vncPort: 6146,
        browserVncPort: 6146,
      }),
    ).toThrow(/distinct/i);
    expect(() =>
      renderFailClosedNftables({
        proxyGatewayIp: '10.200.123.1',
        proxyPort: 24222,
        dnsPort: 25222,
        vethGuest: 'eth0"; drop',
      }),
    ).toThrow(/vethGuest/i);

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
      network: {
        guestIp: string;
        proxyGatewayIp: string;
        workspaceVncPort: number;
        browserVncPort: number;
      };
      commands: {
        claudeDesktop: { executable: string; display: string };
        claudeCodeCli: { executable: string };
        chromium: { display: string };
      };
    };
    expect(parsedManifest.network.proxyGatewayIp).toBe('10.200.123.1');
    expect(parsedManifest.network.guestIp).toBe('10.200.123.2');
    expect(parsedManifest.network.workspaceVncPort).toBe(6146);
    expect(parsedManifest.network.browserVncPort).toBe(6147);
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

    // Verify removeProfileArtifacts rejects while running, then cleans after stop() and blocks traversal
    expect(fs.existsSync(bundleDir)).toBe(true);
    await expect(manager.removeProfileArtifacts(jpProfile.id)).rejects.toThrow(/still running/i);
    expect(fs.existsSync(bundleDir)).toBe(true);

    const stopped = await manager.stop(jpProfile.id);
    expect(stopped.status).toBe('stopped');
    expect(stopped.appliedEnv).toEqual({});
    expect(stopped.mountedPaths).toEqual([]);

    expect(fs.existsSync(bundleDir)).toBe(true);
    await expect(manager.removeProfileArtifacts('../outside')).rejects.toThrow();
    await manager.removeProfileArtifacts(jpProfile.id);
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
    expect(bootA).toContain('GUEST_IP=10.200.1.2\n');
    expect(bootA).toContain('VNC_PORT=5902\n');
    expect(bootA).toContain('BROWSER_VNC_PORT=5903\n');
    expect(bootA).not.toContain('"');

    expect(bootB).toContain('GATEWAY_CIDR=10.200.2.1/30\n');
    expect(bootB).toContain('GUEST_CIDR=10.200.2.2/30\n');
    expect(bootB).toContain('GUEST_IP=10.200.2.2\n');
    expect(bootB).toContain('VNC_PORT=5904\n');
    expect(bootB).toContain('BROWSER_VNC_PORT=5905\n');
    expect(bootB).not.toContain('"');

    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScriptContent = await fs.promises.readFile(initScriptPath, 'utf8');

    // Zero `source` or `. <file>` shell evaluation, zero `su -c` string interpolation,
    // zero `-SecurityTypes None`, zero `chown -R` as root in user homes, root-owned bin dir,
    // VncAuth + rfbauth, --mount-proc --kill-child=SIGKILL, X11 socket poll, 0750 /workspace/projects
    expect(initScriptContent).not.toMatch(/\bsource\b/);
    expect(initScriptContent).not.toMatch(/\bsu\s+-/);
    expect(initScriptContent).not.toContain('-SecurityTypes None');
    expect(initScriptContent).not.toContain('chown -R');
    expect(initScriptContent).toContain("while IFS='=' read -r key val");
    expect(initScriptContent).toContain('runuser -u "${WORKSPACE_USER}" -- env -i');
    expect(initScriptContent).toContain('runuser -u "${BROWSER_USER}" -- env -i');
    expect(initScriptContent).toContain('peer name eth0 netns "${NETNS_NAME}"');
    expect(initScriptContent).toContain('CHROMIUM_FLAGS_PATH');
    expect(initScriptContent).toContain('install -d -m 0755 -o root -g root "${PROFILE_BIN_DIR}"');
    expect(initScriptContent).toContain('-SecurityTypes VncAuth');
    expect(initScriptContent).toContain('-interface "${GUEST_IP}"');
    expect(initScriptContent.match(/-interface "\$\{GUEST_IP\}"/g)?.length).toBe(2);
    expect(initScriptContent).not.toContain('-localhost');
    expect(initScriptContent).toContain('GUEST_IP="${GUEST_IP}"');
    expect(initScriptContent).toContain('-rfbauth "${WS_VNC_PASS}"');
    expect(initScriptContent).toContain('-rfbauth "${BR_VNC_PASS}"');
    expect(initScriptContent).toContain("openssl rand -base64 9 | tr '+/' '-_' | tr -d '=\\n'");
    expect(initScriptContent).toContain('printf \'%s\' "${raw:0:8}"');
    expect(initScriptContent).toContain('--mount-proc --kill-child=SIGKILL');
    expect(initScriptContent).toContain('wait_for_x11_socket');
    expect(initScriptContent).toContain('chown "root:${WORKSPACE_USER}" /workspace/projects');
    expect(initScriptContent).toContain('chmod 0750 /workspace/projects');
    expect(initScriptContent).toContain('safe_bind_etc "${ETC_OVERLAY_DIR}/localtime" /etc/localtime');
    expect(initScriptContent).toContain('--state-dir');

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
    expect(stopped.appliedEnv).toEqual({});
    expect(stopped.mountedPaths).toEqual([]);

    // Stopped remote-vps profile must still pass runtime-bundle-readiness diagnostics (guarded by status === 'running')
    const stoppedDiag = manager.inspectDiagnostics(remoteProfile);
    const readinessCheck = stoppedDiag.securityChecks.find(
      (c) => c.id === 'runtime-bundle-readiness',
    );
    expect(readinessCheck?.passed).toBe(true);
    expect(readinessCheck?.detail).toContain('tunnel currently stopped');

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

  it('auto-starts WsVncBridge for local runtimes with a VNC target port, relays binary RFB bytes, and tears down cleanly on stop() and stopAll()', async () => {
    const rfb = await startMockRfbServer();
    activeRfbServers.push(rfb);

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      vncTargetPortOverride: (_profile, _bundle) => rfb.port,
    });
    activeManagers.push(manager);

    const localProfile = createValidTestProfile({
      runtimeMode: 'local-container',
    });

    const running = await manager.start(localProfile);
    expect(RuntimeInstanceInfoSchema.parse(running)).toEqual(running);
    expect(running.status).toBe('running');
    expect(running.vncEndpoint).toBe(`vnc://127.0.0.1:${rfb.port}`);
    expect(running.vncWsEndpoint).toMatch(/^ws:\/\/127\.0\.0\.1:\d+\/vnc$/);
    expect(running.vncWsToken).toBeTruthy();
    expect(running.vncWsToken!.length).toBeGreaterThanOrEqual(43);

    // Unauthenticated upgrade attempt must be rejected and never reach the RFB server
    await expect(openNativeWs(running.vncWsEndpoint!)).rejects.toThrow();
    expect(rfb.connectionCount()).toBe(0);

    // Authenticated WebSocket client exchanges binary RFB frames end-to-end
    const authedUrl = `${running.vncWsEndpoint!}?token=${encodeURIComponent(running.vncWsToken!)}`;
    const ws = new WebSocket(authedUrl);
    ws.binaryType = 'arraybuffer';
    activeSockets.push(ws);

    const greetingPromise = waitForNativeWsMessage(ws);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', () => reject(new Error('Failed to open authenticated VNC WS')), {
        once: true,
      });
    });

    const greeting = await greetingPromise;
    expect(greeting.toString('ascii')).toBe('RFB 003.008\n');
    expect(rfb.connectionCount()).toBe(1);

    const clientFrame = Uint8Array.from([0x00, 0x01, 0xfe, 0xff, 0x42, 0x99]);
    const echoPromise = waitForNativeWsMessage(ws);
    ws.send(clientFrame);
    const echoed = await echoPromise;
    expect(echoed).toEqual(
      Buffer.concat([Buffer.from('ACK:', 'ascii'), Buffer.from(clientFrame)]),
    );

    // stop() closes live client, stops WsVncBridge, and resets vncWsEndpoint/vncWsToken to null
    const closedPromise = new Promise<void>((resolve) => {
      ws.addEventListener('close', () => resolve(), { once: true });
    });
    const stopped = await manager.stop(localProfile.id);
    await closedPromise;

    expect(RuntimeInstanceInfoSchema.parse(stopped)).toEqual(stopped);
    expect(stopped.status).toBe('stopped');
    expect(stopped.vncEndpoint).toBeNull();
    expect(stopped.vncWsEndpoint).toBeNull();
    expect(stopped.vncWsToken).toBeNull();
    await expect(openNativeWs(authedUrl)).rejects.toThrow();

    // Respects enableWsVncBridge: false
    const disabledBridgeManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      enableWsVncBridge: false,
      vncTargetPortOverride: () => rfb.port,
    });
    activeManagers.push(disabledBridgeManager);

    const noBridgeProfile = createValidTestProfile({ runtimeMode: 'local-vm' });
    const noBridgeInfo = await disabledBridgeManager.start(noBridgeProfile);
    expect(RuntimeInstanceInfoSchema.parse(noBridgeInfo)).toEqual(noBridgeInfo);
    expect(noBridgeInfo.vncEndpoint).toBe(`vnc://127.0.0.1:${rfb.port}`);
    expect(noBridgeInfo.vncWsEndpoint).toBeNull();
    expect(noBridgeInfo.vncWsToken).toBeNull();
    await disabledBridgeManager.stop(noBridgeProfile.id);

    // stopAll() cleanly tears down multiple concurrent WsVncBridge runtimes
    const profileOne = createValidTestProfile({
      runtimeMode: 'local-container',
      proxy: {
        mode: 'node',
        targetId: 'node-us-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24110,
        dedicatedDnsPort: 25110,
      },
    });
    const profileTwo = createValidTestProfile({
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-us-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24111,
        dedicatedDnsPort: 25111,
      },
    });

    const [infoOne, infoTwo] = await Promise.all([
      manager.start(profileOne),
      manager.start(profileTwo),
    ]);
    expect(infoOne.vncWsEndpoint).toMatch(/^ws:\/\/127\.0\.0\.1:\d+\/vnc$/);
    expect(infoTwo.vncWsEndpoint).toMatch(/^ws:\/\/127\.0\.0\.1:\d+\/vnc$/);
    expect(infoOne.vncWsEndpoint).not.toBe(infoTwo.vncWsEndpoint);
    expect(infoOne.vncWsToken).not.toBe(infoTwo.vncWsToken);

    await manager.stopAll();

    const statusOne = manager.getStatus(profileOne.id);
    const statusTwo = manager.getStatus(profileTwo.id);
    expect(statusOne?.status).toBe('stopped');
    expect(statusOne?.vncWsEndpoint).toBeNull();
    expect(statusOne?.vncWsToken).toBeNull();
    expect(statusTwo?.status).toBe('stopped');
    expect(statusTwo?.vncWsEndpoint).toBeNull();
    expect(statusTwo?.vncWsToken).toBeNull();

    await expect(
      openNativeWs(`${infoOne.vncWsEndpoint!}?token=${encodeURIComponent(infoOne.vncWsToken!)}`),
    ).rejects.toThrow();
    await expect(
      openNativeWs(`${infoTwo.vncWsEndpoint!}?token=${encodeURIComponent(infoTwo.vncWsToken!)}`),
    ).rejects.toThrow();
  });

  it('serializes start/stop/removeProfileArtifacts per profileId, avoids phantom stopped entries, and cleans up TunnelClient on ping failure', async () => {
    // 1. Stopping an unknown profileId must NOT insert a phantom stopped entry into runtimes
    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => {
        await new Promise((r) => setTimeout(r, 40));
        return createVerifiedEgress();
      },
    });
    activeManagers.push(manager);

    const unknownId = crypto.randomUUID();
    const unknownStopped = await manager.stop(unknownId);
    expect(unknownStopped.status).toBe('stopped');
    expect(unknownStopped.appliedEnv).toEqual({});
    expect(unknownStopped.mountedPaths).toEqual([]);
    expect(manager.getStatus(unknownId)).toBeNull();

    // 2. Concurrent start() -> stop() -> removeProfileArtifacts() on the same profileId serialize via per-profile mutex
    const racingProfile = createValidTestProfile();
    const startPromise = manager.start(racingProfile);
    const stopPromise = manager.stop(racingProfile.id);
    const removePromise = manager.removeProfileArtifacts(racingProfile.id);

    const [startedInfo, stoppedInfo] = await Promise.all([
      startPromise,
      stopPromise,
      removePromise,
    ]);
    expect(startedInfo.status).toBe('running');
    expect(stoppedInfo.status).toBe('stopped');
    expect(stoppedInfo.appliedEnv).toEqual({});
    expect(stoppedInfo.mountedPaths).toEqual([]);
    expect(manager.getStatus(racingProfile.id)).toBeNull();
    expect(fs.existsSync(path.join(workRootDir, 'runtimes', racingProfile.id))).toBe(false);

    // 3. If client.ping() fails after client.connect() succeeds, partially started TunnelClient is closed cleanly
    const serverToken = 'ping-fail-cleanup-secret-token-999';
    const tunnelServer = new TunnelServer({ token: serverToken });
    activeServers.push(tunnelServer);
    const endpoint = await tunnelServer.start();

    const closeSpy = vi.spyOn(TunnelClient.prototype, 'close');
    const pingSpy = vi
      .spyOn(TunnelClient.prototype, 'ping')
      .mockRejectedValueOnce(new Error('Simulated ping timeout after connect'));

    try {
      const remoteManager = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        verifyEgress: async () => createVerifiedEgress(),
        secretLookup: () => serverToken,
      });
      activeManagers.push(remoteManager);

      const remoteProfile = createValidTestProfile({
        runtimeMode: 'remote-vps',
        remoteVps: {
          endpointUrl: endpoint.endpointUrl,
          pinnedCertSha256: endpoint.fingerprintSha256,
          credentialSecretId: 'sec-ping-fail',
        },
      });

      await expect(remoteManager.start(remoteProfile)).rejects.toThrow(/Simulated ping timeout/i);
      expect(closeSpy).toHaveBeenCalledTimes(1);
      expect(remoteManager.getStatus(remoteProfile.id)).toBeNull();
    } finally {
      pingSpy.mockRestore();
      closeSpy.mockRestore();
    }
  });

  it('uses @claudedeck/fingerprint Chromium args, supports baseImageDigest/stateDirOverride, avoids gateway IP collisions, and enforces 0600 file modes', async () => {
    const profile = createValidTestProfile();
    profile.fingerprint = {
      ...profile.fingerprint,
      browserPolicy: {
        ...profile.fingerprint.browserPolicy,
        webgl: 'disabled',
        graphicsBackend: 'swiftshader',
      },
    };
    const alignedGeo = resolveAlignedGeoLocale(
      { timezone: 'America/Los_Angeles', countryCode: 'US' },
      'en_US',
    );
    const guestEnv = {
      HOME: profile.fingerprint.guestUsers.workspaceHome,
      USER: profile.fingerprint.guestUsers.workspaceUser,
      TZ: 'America/Los_Angeles',
      LANG: 'en_US.UTF-8',
      LC_ALL: 'en_US.UTF-8',
    };

    // 1. Default unpinned lima-base.yaml includes clear warning comment & fingerprint Chromium args (--disable-3d-apis, --enable-unsafe-swiftshader)
    const unpinnedBundle = await materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
      hostHomeDir: fakeHomeDir,
    });
    expect(unpinnedBundle.chromiumArgs).toContain('--disable-3d-apis');
    expect(unpinnedBundle.chromiumArgs).toContain('--enable-unsafe-swiftshader');
    const unpinnedLima = await fs.promises.readFile(unpinnedBundle.limaYamlPath, 'utf8');
    expect(unpinnedLima).toContain('WARNING: Using unpinned Debian 13 cloud image URL');

    // Pre-loosen permissions to 0o644 and verify re-materialization tightens explicitly back to 0o600
    await fs.promises.chmod(unpinnedBundle.bootstrapEnvPath, 0o644);
    const validDigest = `sha512:${'a'.repeat(128)}`;
    const pinnedBundle = await materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
      hostHomeDir: fakeHomeDir,
      stateDirOverride: unpinnedBundle.bundleDir,
      baseImageDigest: validDigest,
      baseImageLocation: 'https://cloud.debian.org/images/cloud/trixie/pinned.qcow2',
    });
    const bootStat = await fs.promises.stat(pinnedBundle.bootstrapEnvPath);
    expect(bootStat.mode & 0o777).toBe(0o600);

    const pinnedLima = await fs.promises.readFile(pinnedBundle.limaYamlPath, 'utf8');
    expect(pinnedLima).not.toContain('WARNING: Using unpinned');
    expect(pinnedLima).toContain(`digest: ${validDigest}`);
    expect(pinnedLima).toContain('https://cloud.debian.org/images/cloud/trixie/pinned.qcow2');

    const bootContent = await fs.promises.readFile(pinnedBundle.bootstrapEnvPath, 'utf8');
    expect(bootContent).toContain(`PROFILE_STATE_DIR=${pinnedBundle.bundleDir}\n`);
    expect(bootContent).toContain(`NFT_CONF_PATH=${pinnedBundle.bundleDir}/nftables.conf\n`);
    expect(bootContent).toContain(`CHROMIUM_FLAGS_PATH=${pinnedBundle.bundleDir}/chromium-flags.json\n`);

    // Invalid baseImageDigest and insecure http:// baseImageLocation fail closed
    await expect(
      materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
        hostHomeDir: fakeHomeDir,
        baseImageDigest: 'sha256:deadbeef',
      }),
    ).rejects.toThrow(/baseImageDigest/i);
    await expect(
      materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
        hostHomeDir: fakeHomeDir,
        baseImageLocation: 'http://insecure.example.com/debian.qcow2',
      }),
    ).rejects.toThrow(/insecure URL/i);

    // deriveProfileNetworkAllocation avoids .2 self-collision and resets invalid loopback / network / broadcast overrides back to 10.200.<slot>.1
    const dotTwoAlloc = deriveProfileNetworkAllocation(24100, '10.200.5.2');
    expect(dotTwoAlloc.proxyGatewayIp).toBe('10.200.5.2');
    expect(dotTwoAlloc.guestIp).toBe('10.200.5.1');
    expect(dotTwoAlloc.guestIp).not.toBe(dotTwoAlloc.proxyGatewayIp);

    const loopbackAlloc = deriveProfileNetworkAllocation(24100, '127.0.0.1');
    expect(loopbackAlloc.slot).toBe(1);
    expect(loopbackAlloc.proxyGatewayIp).toBe('10.200.1.1');
    expect(loopbackAlloc.guestIp).toBe('10.200.1.2');
    expect(loopbackAlloc.gatewayCidr).toBe('10.200.1.1/30');
    expect(loopbackAlloc.guestCidr).toBe('10.200.1.2/30');

    const networkAddrAllocSlot1 = deriveProfileNetworkAllocation(24100, '10.200.5.0');
    expect(networkAddrAllocSlot1.slot).toBe(1);
    expect(networkAddrAllocSlot1.proxyGatewayIp).toBe('10.200.1.1');
    expect(networkAddrAllocSlot1.guestIp).toBe('10.200.1.2');
    expect(networkAddrAllocSlot1.gatewayCidr).toBe('10.200.1.1/30');
    expect(networkAddrAllocSlot1.guestCidr).toBe('10.200.1.2/30');

    const networkAddrAllocSlot5 = deriveProfileNetworkAllocation(24104, '10.200.5.0');
    expect(networkAddrAllocSlot5.slot).toBe(5);
    expect(networkAddrAllocSlot5.proxyGatewayIp).toBe('10.200.5.1');
    expect(networkAddrAllocSlot5.guestIp).toBe('10.200.5.2');
    expect(networkAddrAllocSlot5.gatewayCidr).toBe('10.200.5.1/30');
    expect(networkAddrAllocSlot5.guestCidr).toBe('10.200.5.2/30');

    const broadcastAddrAllocSlot5 = deriveProfileNetworkAllocation(24104, '10.200.5.3');
    expect(broadcastAddrAllocSlot5.proxyGatewayIp).toBe('10.200.5.1');
    expect(broadcastAddrAllocSlot5.guestIp).toBe('10.200.5.2');
    expect(broadcastAddrAllocSlot5.gatewayCidr).toBe('10.200.5.1/30');
    expect(broadcastAddrAllocSlot5.guestCidr).toBe('10.200.5.2/30');
  });

  it('reports live tunnelConnected=false in getStatus() and inspectDiagnostics() after remote tunnel drops and serializes openSurface()', async () => {
    const serverToken = 'live-status-secret-token-123456';
    const tunnelServer = new TunnelServer({ token: serverToken });
    activeServers.push(tunnelServer);
    const endpoint = await tunnelServer.start();

    const remoteProfile = createValidTestProfile({
      runtimeMode: 'remote-vps',
      remoteVps: {
        endpointUrl: endpoint.endpointUrl,
        pinnedCertSha256: endpoint.fingerprintSha256,
        credentialSecretId: 'sec-live-status',
      },
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      secretLookup: () => serverToken,
    });
    activeManagers.push(manager);

    const started = await manager.start(remoteProfile);
    expect(started.tunnelConnected).toBe(true);
    expect(manager.getStatus(remoteProfile.id)?.tunnelConnected).toBe(true);
    expect(
      manager
        .inspectDiagnostics(remoteProfile)
        .securityChecks.find((c) => c.id === 'runtime-bundle-readiness')?.passed,
    ).toBe(true);

    // Serialize openSurface() cleanly
    const updated = await manager.openSurface(remoteProfile.id, 'diagnostics');
    expect(updated.activeSurfaces).toContain('diagnostics');
    expect(updated.tunnelConnected).toBe(true);

    // Drop the remote TunnelServer while ProfileRuntimeManager still holds the running runtime
    await tunnelServer.stop();
    const deadline = Date.now() + 2_000;
    while (Date.now() < deadline && manager.getStatus(remoteProfile.id)?.tunnelConnected) {
      await new Promise((r) => setTimeout(r, 20));
    }

    expect(manager.getStatus(remoteProfile.id)?.tunnelConnected).toBe(false);
    const afterDropDiag = manager.inspectDiagnostics(remoteProfile);
    expect(afterDropDiag.runtime?.tunnelConnected).toBe(false);
    const readiness = afterDropDiag.securityChecks.find((c) => c.id === 'runtime-bundle-readiness');
    expect(readiness?.passed).toBe(false);
    expect(readiness?.detail).toMatch(/disconnected/i);
  });

  it('wires resilient heartbeat & auto-reconnect for remote-vps, recovers on server restart, and surfaces live latency/reconnect metrics in inspectDiagnostics()', async () => {
    // 1. Verify default remote-vps resilience policy matches expected hardened production defaults
    expect(DEFAULT_REMOTE_TUNNEL_RESILIENCE).toEqual({
      autoReconnect: true,
      heartbeatIntervalMs: 15_000,
      heartbeatTimeoutMs: 30_000,
      reconnectBaseDelayMs: 1_000,
      reconnectMaxDelayMs: 15_000,
      maxReconnectAttempts: 8,
    });

    const cert = await generateSelfSignedTlsCert({ commonName: 'runtime-vps-resilient.local' });
    const serverToken = 'runtime-resilient-secret-token-777777';

    // Prove default ProfileRuntimeManager (without tunnelResilience override) enables autoReconnect by default
    const defaultServer = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token: serverToken,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(defaultServer);
    const defaultEndpoint = await defaultServer.start();

    const defaultRemoteProfile = createValidTestProfile({
      runtimeMode: 'remote-vps',
      remoteVps: {
        endpointUrl: defaultEndpoint.endpointUrl,
        pinnedCertSha256: cert.fingerprintSha256,
        credentialSecretId: 'sec-default-resilience',
      },
    });
    const defaultManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      secretLookup: () => serverToken,
    });
    activeManagers.push(defaultManager);

    await defaultManager.start(defaultRemoteProfile);
    await defaultServer.stop();
    const defaultDropDeadline = Date.now() + 2_000;
    while (
      Date.now() < defaultDropDeadline &&
      (defaultManager.getStatus(defaultRemoteProfile.id)?.tunnelConnected ||
        !defaultManager.getTunnelMetrics(defaultRemoteProfile.id)?.reconnecting)
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(defaultManager.getStatus(defaultRemoteProfile.id)?.tunnelConnected).toBe(false);
    expect(defaultManager.getTunnelMetrics(defaultRemoteProfile.id)?.reconnecting).toBe(true);
    await defaultManager.stop(defaultRemoteProfile.id);

    // 2. Full live integration with fast tunnelResilience override: heartbeat RTT -> server restart -> auto-reconnect -> diagnostics + RPC
    const tunnelServer1 = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token: serverToken,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(tunnelServer1);
    const endpoint = await tunnelServer1.start();
    const boundPort = endpoint.port;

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
        pinnedCertSha256: cert.fingerprintSha256,
        credentialSecretId: 'sec-vps-resilient',
      },
    });

    const reconnectingCalls: Array<{ profileId: string; attempt: number; delayMs: number }> = [];
    let resolveReconnected!: () => void;
    const reconnectedPromise = new Promise<void>((resolve) => {
      resolveReconnected = resolve;
    });

    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      secretLookup: (secretId) => (secretId === 'sec-vps-resilient' ? serverToken : null),
      tunnelResilience: {
        autoReconnect: true,
        heartbeatIntervalMs: 30,
        heartbeatTimeoutMs: 250,
        reconnectBaseDelayMs: 30,
        reconnectMaxDelayMs: 120,
        maxReconnectAttempts: 8,
        onReconnecting: (profileId, attempt, delayMs) => {
          reconnectingCalls.push({ profileId, attempt, delayMs });
        },
        onReconnected: (profileId) => {
          if (profileId === remoteProfile.id) {
            resolveReconnected();
          }
        },
      },
    });
    activeManagers.push(manager);

    const started = await manager.start(remoteProfile);
    expect(started.tunnelConnected).toBe(true);

    // Wait for first live WS heartbeat pong to populate lastPingMs
    const pingDeadline = Date.now() + 2_000;
    while (
      Date.now() < pingDeadline &&
      manager.getTunnelMetrics(remoteProfile.id)?.lastPingMs === null
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }

    const beforeMetrics = manager.getTunnelMetrics(remoteProfile.id);
    expect(beforeMetrics?.connected).toBe(true);
    expect(beforeMetrics?.reconnectCount).toBe(0);
    expect(beforeMetrics?.lastPingMs).not.toBeNull();
    expect(beforeMetrics!.lastPingMs!).toBeGreaterThanOrEqual(0);

    const diagBefore = manager.inspectDiagnostics(remoteProfile);
    const readinessBefore = diagBefore.securityChecks.find(
      (c) => c.id === 'runtime-bundle-readiness',
    );
    expect(readinessBefore?.passed).toBe(true);
    expect(readinessBefore?.detail).toMatch(/ping \d+ms/);
    expect(readinessBefore?.detail).toContain('reconnects=0');
    expect(readinessBefore?.detail).not.toContain(serverToken);
    expect(readinessBefore?.detail).not.toContain(cert.fingerprintSha256);

    // Stop TunnelServer and confirm live disconnected/reconnecting status
    await tunnelServer1.stop();
    const dropDeadline = Date.now() + 2_000;
    while (
      Date.now() < dropDeadline &&
      (manager.getStatus(remoteProfile.id)?.tunnelConnected ||
        !manager.getTunnelMetrics(remoteProfile.id)?.reconnecting)
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(manager.getStatus(remoteProfile.id)?.tunnelConnected).toBe(false);
    expect(manager.getTunnelMetrics(remoteProfile.id)?.reconnecting).toBe(true);

    const diagDuringDrop = manager.inspectDiagnostics(remoteProfile);
    const readinessDuringDrop = diagDuringDrop.securityChecks.find(
      (c) => c.id === 'runtime-bundle-readiness',
    );
    expect(readinessDuringDrop?.passed).toBe(false);
    expect(readinessDuringDrop?.detail).toMatch(/disconnected/i);
    expect(readinessDuringDrop?.detail).toContain('reconnecting');

    // Restart TunnelServer on the same port with the SAME pinned TLS cert/key
    const tunnelServer2 = new TunnelServer({
      host: '127.0.0.1',
      port: boundPort,
      token: serverToken,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(tunnelServer2);
    await tunnelServer2.start();

    await Promise.race([
      reconnectedPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Timed out waiting for ProfileRuntimeManager tunnel reconnect')), 3_000),
      ),
    ]);

    expect(reconnectingCalls.length).toBeGreaterThanOrEqual(1);
    expect(reconnectingCalls[0]?.profileId).toBe(remoteProfile.id);
    expect(manager.getStatus(remoteProfile.id)?.tunnelConnected).toBe(true);

    const afterMetrics = manager.getTunnelMetrics(remoteProfile.id);
    expect(afterMetrics?.connected).toBe(true);
    expect(afterMetrics?.reconnectCount).toBe(1);
    expect(afterMetrics?.reconnecting).toBe(false);
    expect(afterMetrics?.lastPingMs).not.toBeNull();

    const diagAfter = manager.inspectDiagnostics(remoteProfile);
    expect(diagAfter.securityChecks.every((c) => c.passed)).toBe(true);
    const readinessAfter = diagAfter.securityChecks.find(
      (c) => c.id === 'runtime-bundle-readiness',
    );
    expect(readinessAfter?.detail).toMatch(/ping \d+ms/);
    expect(readinessAfter?.detail).toContain('reconnects=1');
    expect(readinessAfter?.detail).not.toContain(serverToken);
    expect(readinessAfter?.detail).not.toContain(cert.fingerprintSha256);
    expect(readinessAfter?.detail).not.toContain(fakeHomeDir);

    // Live project bridge RPC works immediately across the reconnected tunnel
    await tunnelServer2.waitForClient(2_000, remoteProfile.id);
    const remoteFile = await tunnelServer2.readProjectFile(
      'core-sdk',
      'src/index.ts',
      remoteProfile.id,
    );
    expect(Buffer.from(remoteFile.contentBase64, 'base64').toString('utf8')).toBe(
      'export const ready = true;\n',
    );

    await manager.stop(remoteProfile.id);
    expect(manager.getTunnelMetrics(remoteProfile.id)).toBeNull();
  });

  it('supports explicit opt-in localeMode zh_CN across preflight, bundle, diagnostics, while keeping en_US fail-closed against zh_CN', async () => {
    const zhProfile = createValidTestProfile({
      name: 'Opt-In zh_CN Profile',
      runtimeMode: 'local-container',
      geo: {
        timezoneMode: 'auto-from-proxy',
        localeMode: 'zh_CN',
        resolvedExitIp: null,
        resolvedCountryCode: null,
        resolvedCity: null,
        resolvedAsn: null,
        resolvedTimezone: null,
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'zh-CN',
        lastVerifiedAt: null,
      },
    });

    const zhEgress = createVerifiedEgress({
      timezone: 'America/Los_Angeles',
      countryCode: 'US',
      alignedLocale: 'zh_CN.UTF-8',
      alignedBrowserLang: 'zh-CN',
    });

    // 1. Preflight succeeds for explicit zh_CN and emits clean-room zh_CN.UTF-8 env (never host TZ)
    const preflight = await runProfilePreflightGate(zhProfile, {
      verifyEgress: async () => zhEgress,
      hostHomeDir: fakeHomeDir,
      hostUsername: 'host_real_user',
    });
    expect(preflight.alignedGeo).toEqual({
      tz: 'America/Los_Angeles',
      posixLocale: 'zh_CN.UTF-8',
      browserLang: 'zh-CN',
      acceptLanguage: 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
    });
    expect(preflight.guestEnv.TZ).toBe('America/Los_Angeles');
    expect(preflight.guestEnv.LANG).toBe('zh_CN.UTF-8');
    expect(preflight.guestEnv.LC_ALL).toBe('zh_CN.UTF-8');
    expect(preflight.guestEnv.LANGUAGE).toBe('zh_CN');

    // 2. ProfileRuntimeManager starts & materializes bundle + diagnostics pass all 5 security checks
    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      hostUsername: 'host_real_user',
      verifyEgress: async () => zhEgress,
    });
    activeManagers.push(manager);

    const instance = await manager.start(zhProfile);
    expect(instance.status).toBe('running');
    expect(instance.appliedEnv.TZ).toBe('America/Los_Angeles');
    expect(instance.appliedEnv.LANG).toBe('zh_CN.UTF-8');
    expect(instance.appliedEnv.LC_ALL).toBe('zh_CN.UTF-8');
    expect(instance.appliedEnv.LANGUAGE).toBe('zh_CN');
    expect(instance.bundleDir).toBeTruthy();

    const guestEnvDisk = JSON.parse(
      fs.readFileSync(path.join(instance.bundleDir!, 'guest-env.json'), 'utf8'),
    ) as Record<string, string>;
    expect(guestEnvDisk.LANG).toBe('zh_CN.UTF-8');
    expect(guestEnvDisk.LC_ALL).toBe('zh_CN.UTF-8');
    expect(guestEnvDisk.LANGUAGE).toBe('zh_CN');

    const bootstrapEnv = fs.readFileSync(
      path.join(instance.bundleDir!, 'bootstrap.env'),
      'utf8',
    );
    expect(bootstrapEnv).toContain('POSIX_LOCALE=zh_CN.UTF-8');
    expect(bootstrapEnv).toContain('BROWSER_LANG=zh-CN');

    const chromiumFlags = JSON.parse(
      fs.readFileSync(path.join(instance.bundleDir!, 'chromium-flags.json'), 'utf8'),
    ) as { browserLang: string; acceptLanguage: string; args: string[] };
    expect(chromiumFlags.browserLang).toBe('zh-CN');
    expect(chromiumFlags.acceptLanguage).toBe('zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7');
    expect(chromiumFlags.args).toContain('--lang=zh-CN');

    const zhDiag = manager.inspectDiagnostics(zhProfile, zhEgress);
    expect(zhDiag.securityChecks.every((c) => c.passed)).toBe(true);
    const geoCheck = zhDiag.securityChecks.find((c) => c.id === 'geo-tz-locale');
    expect(geoCheck?.label).toContain('zh_CN.UTF-8');
    expect(geoCheck?.detail).toContain('LANG=LC_ALL=zh_CN.UTF-8');

    // 3. Verify en_US profile with leaked zh_CN.UTF-8 still fails closed in diagnostics
    const leakedEnProfile = createValidTestProfile({
      name: 'Leaked EN Profile',
    });
    leakedEnProfile.geo.resolvedLocale = 'zh_CN.UTF-8';
    const leakedEnDiag = manager.inspectDiagnostics(leakedEnProfile, {
      ...createVerifiedEgress(),
      alignedLocale: 'zh_CN.UTF-8',
    });
    const leakedGeoCheck = leakedEnDiag.securityChecks.find((c) => c.id === 'geo-tz-locale');
    expect(leakedGeoCheck?.passed).toBe(false);

    await manager.stop(zhProfile.id);
  });
});
