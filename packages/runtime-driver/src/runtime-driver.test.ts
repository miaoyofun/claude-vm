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
  DEBIAN_13_PINNED_AMD64_IMAGE,
  DEBIAN_13_PINNED_ARM64_IMAGE,
  DEFAULT_REMOTE_TUNNEL_RESILIENCE,
  PreflightGateError,
  ProfileRuntimeManager,
  deriveProfileNetworkAllocation,
  detectHostRuntimeCapabilities,
  detectLimactlBinary,
  materializeProfileBundle,
  renderFailClosedNftables,
  runProfilePreflightGate,
  type VmStorageFootprint,
  type VmStoragePruneSummary,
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

interface ReservedMixedPortsHandle {
  mixedPorts: number[];
  releaseForVncPort: (vncPort: number) => Promise<void>;
  releaseAll: () => Promise<void>;
}

async function reserveDistinctFreeMixedPorts(
  count: number,
  startOffset: number,
): Promise<ReservedMixedPortsHandle> {
  const reserved = new Map<number, { srv: net.Server; sockets: Set<net.Socket> }>();
  const mixedPorts: number[] = [];

  try {
    for (let offset = startOffset; offset < startOffset + 220 && mixedPorts.length < count; offset += 1) {
      const candidateMixed = 24100 + (offset % 240);
      const alloc = deriveProfileNetworkAllocation(candidateMixed);
      if (reserved.has(alloc.workspaceVncPort)) {
        continue;
      }
      const sockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
        sock.destroy();
      });
      const bound = await new Promise<boolean>((resolve) => {
        srv.once('error', () => resolve(false));
        srv.listen(alloc.workspaceVncPort, '127.0.0.1', () => {
          srv.removeAllListeners('error');
          resolve(true);
        });
      });
      if (bound) {
        reserved.set(alloc.workspaceVncPort, { srv, sockets });
        mixedPorts.push(candidateMixed);
      }
    }

    if (mixedPorts.length < count) {
      throw new Error(`Unable to reserve ${count} free test VNC ports.`);
    }

    const releaseForVncPort = async (vncPort: number): Promise<void> => {
      const entry = reserved.get(vncPort);
      if (!entry) return;
      reserved.delete(vncPort);
      for (const s of entry.sockets) {
        s.destroy();
      }
      entry.sockets.clear();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    };

    const releaseAll = async (): Promise<void> => {
      for (const vncPort of Array.from(reserved.keys())) {
        await releaseForVncPort(vncPort);
      }
    };

    return { mixedPorts, releaseForVncPort, releaseAll };
  } catch (err) {
    for (const entry of reserved.values()) {
      for (const s of entry.sockets) s.destroy();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    }
    throw err;
  }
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
    expect(parsedChromium.args).toContain('--proxy-bypass-list=<-loopback>');
    expect(parsedChromium.args).toContain(
      '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE 10.200.123.1',
    );
    expect(parsedChromium.args).not.toContain(
      '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
    );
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
    expect(initScriptContent).toContain('install -d -m 0700 -o root -g root "${PROFILE_BIN_DIR}"');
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
    expect(initScriptContent).not.toContain('chown "root:${WORKSPACE_USER}" /workspace/projects');
    expect(initScriptContent).toContain('mount -t tmpfs -o "mode=0750,uid=0,gid=${WS_GID}" tmpfs /workspace/projects');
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

    // 1. Default lima-base.yaml uses pinned Debian 13 20261103-2651 images + sha512 digests (eliminating daily/latest drift)
    const defaultBundle = await materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
      hostHomeDir: fakeHomeDir,
    });
    expect(defaultBundle.chromiumArgs).toContain('--disable-3d-apis');
    expect(defaultBundle.chromiumArgs).toContain('--enable-unsafe-swiftshader');
    const defaultLima = await fs.promises.readFile(defaultBundle.limaYamlPath, 'utf8');
    expect(defaultLima).not.toContain('daily/latest');
    expect(defaultLima).not.toContain('WARNING: Using unpinned');
    expect(defaultLima).toContain(DEBIAN_13_PINNED_ARM64_IMAGE.location);
    expect(defaultLima).toContain(DEBIAN_13_PINNED_ARM64_IMAGE.digest);
    expect(defaultLima).toContain(DEBIAN_13_PINNED_AMD64_IMAGE.location);
    expect(defaultLima).toContain(DEBIAN_13_PINNED_AMD64_IMAGE.digest);

    // 1b. Custom baseImageLocation without baseImageDigest emits clear unpinned warning comment
    const unpinnedBundle = await materializeProfileBundle(workRootDir, profile, alignedGeo, guestEnv, {
      hostHomeDir: fakeHomeDir,
      baseImageLocation: 'https://cloud.debian.org/images/cloud/trixie/custom-unpinned.qcow2',
    });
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

  it('prevents multi-profile limactl stop murder, stages mounts.manifest, guards VNC port conflicts & RFB banners, and purges Lima guest state on removal', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'isolated-lima-root');
    const projA = path.join(tempRoot, 'proj-alpha');
    const projB = path.join(tempRoot, 'proj-beta');
    const projHotSmall = path.join(tempRoot, 'proj-hot-small');
    const projHotHuge = path.join(tempRoot, 'proj-hot-huge');
    await Promise.all([
      fs.promises.mkdir(projA, { recursive: true }),
      fs.promises.mkdir(projB, { recursive: true }),
      fs.promises.mkdir(projHotSmall, { recursive: true }),
      fs.promises.mkdir(projHotHuge, { recursive: true }),
    ]);
    await fs.promises.writeFile(path.join(projA, 'a.txt'), 'alpha\n', 'utf8');
    await fs.promises.writeFile(path.join(projB, 'b.txt'), 'beta\n', 'utf8');
    await fs.promises.writeFile(path.join(projHotSmall, 'small.txt'), 'small\n', 'utf8');
    await fs.promises.writeFile(path.join(projHotHuge, 'huge.bin'), Buffer.alloc(16 * 1024, 0x55));

    const mountA = validateAuthorizedMount(
      { hostPath: projA, guestAlias: 'alpha-svc', readOnly: false },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountB = validateAuthorizedMount(
      { hostPath: projB, guestAlias: 'beta-docs', readOnly: true },
      [mountA],
      { homeDir: fakeHomeDir },
    );
    const mountHotSmall = validateAuthorizedMount(
      { hostPath: projHotSmall, guestAlias: 'hot-small', readOnly: false },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountHotHuge = validateAuthorizedMount(
      { hostPath: projHotHuge, guestAlias: 'hot-huge', readOnly: false },
      [],
      { homeDir: fakeHomeDir },
    );

    const portReservations = await reserveDistinctFreeMixedPorts(4, 50);
    const [mixedPort1, mixedPort2, mixedPort3, mixedPort4] = portReservations.mixedPorts as [
      number,
      number,
      number,
      number,
    ];

    const vmProfile1 = createValidTestProfile({
      name: 'VM Profile 1',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountA],
      proxy: {
        mode: 'node',
        targetId: 'node-us-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort1,
        dedicatedDnsPort: mixedPort1 + 1000,
      },
    });
    const vmProfile2 = createValidTestProfile({
      name: 'VM Profile 2 (Pre-configured Shared Mount)',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountB],
      proxy: {
        mode: 'node',
        targetId: 'node-us-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort2,
        dedicatedDnsPort: mixedPort2 + 1000,
      },
    });
    const vmProfile3 = createValidTestProfile({
      name: 'VM Profile 3 (Hot-Staged Mount)',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountHotSmall],
      proxy: {
        mode: 'node',
        targetId: 'node-us-3',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort3,
        dedicatedDnsPort: mixedPort3 + 1000,
      },
    });
    const vmProfile4 = createValidTestProfile({
      name: 'VM Profile 4 (Oversized Mount)',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountHotHuge],
      proxy: {
        mode: 'node',
        targetId: 'node-us-4',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort4,
        dedicatedDnsPort: mixedPort4 + 1000,
      },
    });

    // Simulated Lima VM state + on-demand mock VNC servers bound when profile-netns-init.sh runs
    let vmCreated = false;
    let vmRunning = false;
    const limaCalls: Array<{ args: string[] }> = [];
    const perPortVncServers = new Map<number, { srv: net.Server; sockets: Set<net.Socket> }>();
    let nextBannerMode: 'rfb' | 'http' = 'rfb';
    const orphanId = '99999999-9999-4999-8999-999999999999';

    const bindSimVncPort = async (port: number, mode: 'rfb' | 'http'): Promise<void> => {
      await portReservations.releaseForVncPort(port);
      if (perPortVncServers.has(port)) return;
      const sockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        sockets.add(sock);
        sock.setNoDelay(true);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => sock.destroy());
        if (mode === 'rfb') {
          sock.write(Buffer.from('RFB 003.008\n', 'ascii'));
        } else {
          sock.write(Buffer.from('HTTP/1.1 200 OK\r\n\r\n', 'ascii'));
        }
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, '127.0.0.1', () => resolve());
      });
      perPortVncServers.set(port, { srv, sockets });
    };

    const closeSimVncPort = async (port: number): Promise<void> => {
      const entry = perPortVncServers.get(port);
      if (!entry) return;
      perPortVncServers.delete(port);
      for (const s of entry.sockets) {
        s.destroy();
      }
      entry.sockets.clear();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    };

    try {
      const manager = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: fakeLimaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        maxHotStageMountBytes: 8 * 1024, // 8 KiB ceiling so 16 KiB projHotHuge triggers fail-safe error
        verifyEgress: async () => createVerifiedEgress(),
        limaCommandRunner: async (_bin, args) => {
          const argv = [...args];
          limaCalls.push({ args: argv });

          if (argv[0] === 'list' && argv[1] === '--json') {
            if (!vmCreated) return { stdout: '', stderr: '' };
            return {
              stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
              stderr: '',
            };
          }

          if (argv[0] === 'start') {
            const templateArg = argv.find((a) => a.endsWith('base-template.yaml'));
            const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
            await fs.promises.mkdir(instanceDir, { recursive: true });
            if (templateArg && fs.existsSync(templateArg)) {
              await fs.promises.copyFile(templateArg, path.join(instanceDir, 'lima.yaml'));
            }
            vmCreated = true;
            vmRunning = true;
            return { stdout: 'started', stderr: '' };
          }

          if (argv[0] === 'stop') {
            vmRunning = false;
            return { stdout: 'stopped', stderr: '' };
          }

          if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
            const envArg = argv[argv.indexOf('--env-file') + 1] ?? '';
            const matchId = /\/var\/lib\/claudedeck\/([^/]+)\/bootstrap\.env$/.exec(envArg);
            const profId = matchId?.[1] ?? '';
            const matchingProf = [vmProfile1, vmProfile2, vmProfile3, vmProfile4].find(
              (p) => p.id === profId,
            );
            if (matchingProf) {
              const vncPort = deriveProfileNetworkAllocation(
                matchingProf.proxy.dedicatedMixedPort,
              ).workspaceVncPort;
              await bindSimVncPort(vncPort, nextBannerMode);
            }
            return { stdout: 'namespace started', stderr: '' };
          }

          if (argv.some((a) => a.includes('workspace.vncsecret'))) {
            return { stdout: 'VncSec88\n', stderr: '' };
          }

          if (argv.some((a) => a.includes('echo READY'))) {
            return { stdout: 'READY\n', stderr: '' };
          }

          if (argv.some((a) => a.includes('ls -1 /run/claudedeck'))) {
            return { stdout: `${vmProfile1.id}\n${orphanId}\n`, stderr: '' };
          }

          // Stop profile namespace script -> release reservation and close simulated VNC port for that profile
          if (argv.some((a) => a.includes('socat-dns-udp.pid'))) {
            const profId = argv[argv.length - 3] ?? '';
            const matchingProf = [vmProfile1, vmProfile2, vmProfile3, vmProfile4].find(
              (p) => p.id === profId,
            );
            if (matchingProf) {
              const vncPort = deriveProfileNetworkAllocation(
                matchingProf.proxy.dedicatedMixedPort,
              ).workspaceVncPort;
              await portReservations.releaseForVncPort(vncPort);
              await closeSimVncPort(vncPort);
            }
          }

          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(manager);

      // 1. Start vmProfile1 passing allConfiguredMounts across vmProfile1 + vmProfile2
      const info1 = await manager.start(vmProfile1, {
        allConfiguredMounts: [mountA, mountB],
      });
      expect(info1.status).toBe('running');
      expect(info1.vncAuthPassword).toBe('VncSec88');
      const manifest1 = await fs.promises.readFile(
        path.join(info1.bundleDir!, 'mounts.manifest'),
        'utf8',
      );
      expect(manifest1).toBe('alpha-svc\trw\n');

      // 2. Start vmProfile2 (with readOnly mountB) while vmProfile1 is RUNNING:
      //    Must reuse shared VirtioFS mount in lima.yaml and NEVER invoke `limactl stop`!
      const info2 = await manager.start(vmProfile2);
      expect(info2.status).toBe('running');
      const manifest2 = await fs.promises.readFile(
        path.join(info2.bundleDir!, 'mounts.manifest'),
        'utf8',
      );
      expect(manifest2).toBe('beta-docs\tro\n');
      expect(limaCalls.filter((c) => c.args[0] === 'stop')).toHaveLength(0);

      // 3. Start vmProfile3 (brand-new small host mount NOT in lima.yaml) while siblings run:
      //    Hot-stages via `limactl copy -r` and NEVER invokes `limactl stop`!
      const info3 = await manager.start(vmProfile3);
      expect(info3.status).toBe('running');
      expect(limaCalls.filter((c) => c.args[0] === 'stop')).toHaveLength(0);
      expect(
        limaCalls.some(
          (c) => c.args[0] === 'copy' && c.args[1] === '-r' && c.args[2] === mountHotSmall.hostPath,
        ),
      ).toBe(true);

      // 4. Oversized brand-new host mount (> maxHotStageMountBytes) while siblings run fails safe WITHOUT killing sibling VMs!
      await expect(manager.start(vmProfile4)).rejects.toThrow(
        /Cannot hot-attach new host mount "hot-huge" while another local VM profile is running/i,
      );
      expect(limaCalls.filter((c) => c.args[0] === 'stop')).toHaveLength(0);

      // 5. cleanupColdStartOrphans sweeps orphanId in /run/claudedeck while preserving running vmProfile1
      const swept = await manager.cleanupColdStartOrphans();
      expect(swept).toEqual([orphanId]);

      // 6. Foreign host process occupying VNC port BEFORE start fails fast with port-conflict error
      await manager.stop(vmProfile3.id);
      const conflictPort = deriveProfileNetworkAllocation(
        vmProfile3.proxy.dedicatedMixedPort,
      ).workspaceVncPort;
      const foreignServer = net.createServer();
      await new Promise<void>((resolve) =>
        foreignServer.listen(conflictPort, '127.0.0.1', () => resolve()),
      );
      try {
        await expect(manager.start(vmProfile3)).rejects.toThrow(/already in use/i);
      } finally {
        await new Promise<void>((resolve) => foreignServer.close(() => resolve()));
      }

      // 7. Non-RFB protocol banner on VNC port fails closed
      nextBannerMode = 'http';
      await expect(manager.start(vmProfile3)).rejects.toThrow(/RFB 003\./i);
      nextBannerMode = 'rfb';

      // 8. removeProfileArtifacts purges guest state inside running claudedeck-base
      await manager.stop(vmProfile2.id);
      const callsBeforeRemove = limaCalls.length;
      await manager.removeProfileArtifacts(vmProfile2.id);
      const purgeCalls = limaCalls.slice(callsBeforeRemove);
      expect(
        purgeCalls.some((c) =>
          c.args.some((a) => a.includes('rm -rf --one-file-system -- "/var/lib/claudedeck/${PROFILE_ID}"')),
        ),
      ).toBe(true);

      await manager.stopAll();
    } finally {
      await portReservations.releaseAll();
      for (const port of Array.from(perPortVncServers.keys())) {
        await closeSimVncPort(port);
      }
    }
  });

  it('protects concurrent in-flight Lima starts, unmounts stale bind aliases, unwraps SOURCE_BASENAME, blocks hot-stage symlink escapes, cleans up failed startSpec, retries failed stop, and honors guest-provisioned marker', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-regression-root');
    const projConcurrentA = path.join(tempRoot, 'proj-conc-a');
    const projConcurrentB = path.join(tempRoot, 'proj-conc-b');
    const projAliasOld = path.join(tempRoot, 'proj-alias-old');
    const projAliasNew = path.join(tempRoot, 'proj-alias-new');
    const projUnwrapSrc = path.join(tempRoot, 'distinct-host-folder-name');
    const projSymlinkEscape = path.join(tempRoot, 'proj-symlink-escape');

    await Promise.all([
      fs.promises.mkdir(projConcurrentA, { recursive: true }),
      fs.promises.mkdir(projConcurrentB, { recursive: true }),
      fs.promises.mkdir(projAliasOld, { recursive: true }),
      fs.promises.mkdir(projAliasNew, { recursive: true }),
      fs.promises.mkdir(path.join(projUnwrapSrc, 'nested'), { recursive: true }),
      fs.promises.mkdir(projSymlinkEscape, { recursive: true }),
    ]);

    await fs.promises.writeFile(path.join(projConcurrentA, 'a.ts'), 'export const a = 1;\n', 'utf8');
    await fs.promises.writeFile(path.join(projConcurrentB, 'b.ts'), 'export const b = 2;\n', 'utf8');
    await fs.promises.writeFile(path.join(projAliasOld, 'ver.txt'), 'old\n', 'utf8');
    await fs.promises.writeFile(path.join(projAliasNew, 'ver.txt'), 'new\n', 'utf8');
    await fs.promises.writeFile(path.join(projUnwrapSrc, 'nested', 'ok.txt'), 'unwrapped\n', 'utf8');
    await fs.promises.writeFile(path.join(fakeHomeDir, '.ssh', 'id_ed25519'), 'PRIVATE_KEY\n', 'utf8');

    const mountConcA = validateAuthorizedMount(
      { hostPath: projConcurrentA, guestAlias: 'conc-a', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountConcB = validateAuthorizedMount(
      { hostPath: projConcurrentB, guestAlias: 'conc-b', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountAliasOld = validateAuthorizedMount(
      { hostPath: projAliasOld, guestAlias: 'shared-app', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountAliasNew = validateAuthorizedMount(
      { hostPath: projAliasNew, guestAlias: 'shared-app', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountUnwrap = validateAuthorizedMount(
      { hostPath: projUnwrapSrc, guestAlias: 'clean-alias', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    const mountEscape = validateAuthorizedMount(
      { hostPath: projSymlinkEscape, guestAlias: 'escape-alias', readOnly: true },
      [],
      { homeDir: fakeHomeDir },
    );
    // Add an internal symlink inside projSymlinkEscape pointing outside rootDir to ~/.ssh AFTER mount validation
    await fs.promises.symlink(
      path.join(fakeHomeDir, '.ssh'),
      path.join(projSymlinkEscape, 'leaked-ssh'),
    );

    // 0. Verify detectLimactlBinary probes win32 limactl.exe paths and autoExecLima fails closed when limactl is absent
    const fakeWinBinDir = path.join(tempRoot, 'win-lima-bin');
    await fs.promises.mkdir(fakeWinBinDir, { recursive: true });
    const fakeWinLimactl = path.join(fakeWinBinDir, 'limactl.exe');
    await fs.promises.writeFile(fakeWinLimactl, 'MZ-fake-exe', { mode: 0o644 });
    expect(
      detectLimactlBinary({
        platform: 'win32',
        searchPaths: [path.join(fakeWinBinDir, 'missing.exe'), fakeWinLimactl],
      }),
    ).toBe(fakeWinLimactl);
    expect(
      detectLimactlBinary({
        platform: 'win32',
        searchPaths: [fakeWinBinDir],
      }),
    ).toBeNull();

    const missingLimaManager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: true,
      limactlBinaryOverride: null,
      verifyEgress: async () => createVerifiedEgress(),
    });
    const missingLimaProfile = createValidTestProfile({ runtimeMode: 'local-vm' });
    await expect(missingLimaManager.start(missingLimaProfile)).rejects.toThrow(
      /Lima \(limactl\) is not installed/i,
    );
    expect(missingLimaManager.getStatus(missingLimaProfile.id)).toBeNull();

    const portReservations2 = await reserveDistinctFreeMixedPorts(4, 130);
    const [p1Port, p2Port, p3Port, p4Port] = portReservations2.mixedPorts as [
      number,
      number,
      number,
      number,
    ];

    const profA = createValidTestProfile({
      name: 'Concurrent Lima A',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountConcA],
      proxy: {
        mode: 'node',
        targetId: 'node-us-a',
        expectedCountryCode: 'US',
        dedicatedMixedPort: p1Port,
        dedicatedDnsPort: p1Port + 1000,
      },
    });
    const profB = createValidTestProfile({
      name: 'Concurrent Lima B',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountConcB],
      proxy: {
        mode: 'node',
        targetId: 'node-us-b',
        expectedCountryCode: 'US',
        dedicatedMixedPort: p2Port,
        dedicatedDnsPort: p2Port + 1000,
      },
    });
    const profUnwrap = createValidTestProfile({
      name: 'Hot-Stage Unwrap Profile',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountUnwrap],
      proxy: {
        mode: 'node',
        targetId: 'node-us-u',
        expectedCountryCode: 'US',
        dedicatedMixedPort: p3Port,
        dedicatedDnsPort: p3Port + 1000,
      },
    });
    const profEscape = createValidTestProfile({
      name: 'Hot-Stage Symlink Escape Profile',
      runtimeMode: 'local-vm',
      authorizedMounts: [mountEscape],
      proxy: {
        mode: 'node',
        targetId: 'node-us-e',
        expectedCountryCode: 'US',
        dedicatedMixedPort: p4Port,
        dedicatedDnsPort: p4Port + 1000,
      },
    });

    let vmCreated = false;
    let vmRunning = false;
    let guestProvisionedMarker = false;
    let installGuestRunCount = 0;
    let failStartSpecForProfileId: string | null = null;
    let failNextStopForProfileId: string | null = null;
    let releaseProfAStage!: () => void;
    const profAStageGate = new Promise<void>((resolve) => {
      releaseProfAStage = resolve;
    });
    let notifyProfAReachedStage!: () => void;
    const profAReachedStage = new Promise<void>((resolve) => {
      notifyProfAReachedStage = resolve;
    });
    let notifyProfBReachedStage!: () => void;
    const profBReachedStage = new Promise<void>((resolve) => {
      notifyProfBReachedStage = resolve;
    });

    const limaCalls: Array<{ args: string[] }> = [];
    const perPortVncServers = new Map<number, { srv: net.Server; sockets: Set<net.Socket> }>();

    const bindSimVncPort = async (port: number): Promise<void> => {
      await portReservations2.releaseForVncPort(port);
      if (perPortVncServers.has(port)) return;
      const sockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        sockets.add(sock);
        sock.setNoDelay(true);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => sock.destroy());
        sock.write(Buffer.from('RFB 003.008\n', 'ascii'));
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, '127.0.0.1', () => resolve());
      });
      perPortVncServers.set(port, { srv, sockets });
    };

    const closeSimVncPort = async (port: number): Promise<void> => {
      const entry = perPortVncServers.get(port);
      if (!entry) return;
      perPortVncServers.delete(port);
      for (const s of entry.sockets) {
        s.destroy();
      }
      entry.sockets.clear();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    };

    try {
      const manager = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: fakeLimaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        verifyEgress: async () => createVerifiedEgress(),
        limaCommandRunner: async (_bin, args) => {
          const argv = [...args];
          limaCalls.push({ args: argv });

          if (argv[0] === 'list' && argv[1] === '--json') {
            if (!vmCreated) return { stdout: '', stderr: '' };
            return {
              stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
              stderr: '',
            };
          }

          if (argv[0] === 'start') {
            const templateArg = argv.find((a) => a.endsWith('base-template.yaml'));
            const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
            await fs.promises.mkdir(instanceDir, { recursive: true });
            if (templateArg && fs.existsSync(templateArg)) {
              await fs.promises.copyFile(templateArg, path.join(instanceDir, 'lima.yaml'));
            }
            vmCreated = true;
            vmRunning = true;
            return { stdout: 'started', stderr: '' };
          }

          if (argv[0] === 'stop') {
            vmRunning = false;
            return { stdout: 'stopped', stderr: '' };
          }

          // Simulate arm64 VM where claude-desktop is absent and /etc/claude-vm/guest-provisioned is written by install-claude-guest.sh
          if (argv.some((a) => a.includes('echo READY'))) {
            const probeScript = argv[argv.indexOf('-c') + 1] ?? '';
            expect(probeScript).toContain('/etc/claude-vm/guest-provisioned');
            return { stdout: guestProvisionedMarker ? 'READY\n' : 'MISSING\n', stderr: '' };
          }

          if (argv.includes('/opt/claudedeck/guest/install-claude-guest.sh')) {
            installGuestRunCount += 1;
            guestProvisionedMarker = true;
            return { stdout: 'provisioned', stderr: '' };
          }

          // Hold profA right after ensureLimaBaseVmReady released limaLifecycleMutex (before this.runtimes.set!)
          if (
            argv[0] === 'copy' &&
            argv[1] === '-r' &&
            argv[2]?.endsWith(profA.id)
          ) {
            notifyProfAReachedStage();
            await profAStageGate;
          }

          if (
            argv[0] === 'copy' &&
            argv[1] === '-r' &&
            argv[2]?.endsWith(profB.id)
          ) {
            notifyProfBReachedStage();
          }

          if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
            const envArg = argv[argv.indexOf('--env-file') + 1] ?? '';
            const matchId = /\/var\/lib\/claudedeck\/([^/]+)\/bootstrap\.env$/.exec(envArg);
            const profId = matchId?.[1] ?? '';
            if (failStartSpecForProfileId === profId) {
              throw new Error(`Simulated profile-netns-init.sh failure for ${profId}`);
            }
            const matchingProf = [profA, profB, profUnwrap, profEscape].find(
              (p) => p.id === profId,
            );
            if (matchingProf) {
              const vncPort = deriveProfileNetworkAllocation(
                matchingProf.proxy.dedicatedMixedPort,
              ).workspaceVncPort;
              await bindSimVncPort(vncPort);
            }
            return { stdout: 'namespace started', stderr: '' };
          }

          if (argv.some((a) => a.includes('workspace.vncsecret'))) {
            return { stdout: 'VncSec99\n', stderr: '' };
          }

          if (argv.some((a) => a.includes('socat-dns-udp.pid'))) {
            const profId = argv[argv.length - 3] ?? '';
            if (failNextStopForProfileId === profId) {
              failNextStopForProfileId = null;
              throw new Error(`Simulated transient stop failure for ${profId}`);
            }
            const matchingProf = [profA, profB, profUnwrap, profEscape].find(
              (p) => p.id === profId,
            );
            if (matchingProf) {
              const vncPort = deriveProfileNetworkAllocation(
                matchingProf.proxy.dedicatedMixedPort,
              ).workspaceVncPort;
              await portReservations2.releaseForVncPort(vncPort);
              await closeSimVncPort(vncPort);
            }
            return { stdout: 'stopped namespace', stderr: '' };
          }

          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(manager);

      // 1. Concurrent start race protection [P0-5] & guest-provisioned marker [P1-6]:
      //    Start profA (provisions VM once, sets guestProvisionedMarker=true, then pauses in bundle staging while inFlightLimaStarts holds profA).
      //    Start profB concurrently while profA is STILL in-flight (not yet in this.runtimes):
      //    profB MUST detect profA via inFlightLimaStarts, NEVER run `limactl stop`, and skip re-running install-claude-guest.sh!
      const startAPromise = manager.start(profA, {
        allConfiguredMounts: [mountConcA, mountAliasOld, mountAliasNew],
      });
      await profAReachedStage;
      expect(manager.getStatus(profA.id)).toBeNull(); // profA is NOT in this.runtimes yet!

      const startBPromise = manager.start(profB);
      // Deterministically wait until profB finishes ensureLimaBaseVmReady and reaches bundle staging while profA is still held!
      await profBReachedStage;
      expect(manager.getStatus(profA.id)).toBeNull();
      releaseProfAStage();

      const [resA, resB] = await Promise.all([startAPromise, startBPromise]);
      expect(resA.status).toBe('running');
      expect(resB.status).toBe('running');
      expect(limaCalls.filter((c) => c.args[0] === 'stop')).toHaveLength(0);
      expect(installGuestRunCount).toBe(1); // guest-provisioned marker prevented second 600s install!

      // 2. Symlink escape inside hot-staged mount [P0-6] fails closed BEFORE `limactl copy -r` runs!
      const copyCallsBeforeEscape = limaCalls.filter(
        (c) => c.args[0] === 'copy' && c.args[2] === projSymlinkEscape,
      ).length;
      await expect(manager.start(profEscape)).rejects.toThrow(
        /Security violation: symbolic link "leaked-ssh" (points|resolves) outside authorized mount root/i,
      );
      const copyCallsAfterEscape = limaCalls.filter(
        (c) => c.args[0] === 'copy' && c.args[2] === projSymlinkEscape,
      ).length;
      expect(copyCallsAfterEscape).toBe(copyCallsBeforeEscape);

      // 3. Hot-stage unwrap passes SOURCE_BASENAME ("distinct-host-folder-name") != guestAlias ("clean-alias")
      //    and unwraps nested directory deterministically in live bash execution!
      const resUnwrap = await manager.start(profUnwrap);
      expect(resUnwrap.status).toBe('running');
      const unwrapCall = limaCalls.find(
        (c) =>
          c.args.some((a) => a.includes('SOURCE_BASENAME="$4"')) &&
          c.args.includes(profUnwrap.id),
      );
      expect(unwrapCall).toBeTruthy();
      expect(unwrapCall!.args.slice(-4)).toEqual([
        profUnwrap.id,
        'clean-alias',
        `/tmp/claudedeck-mnt-${profUnwrap.id}-clean-alias`,
        'distinct-host-folder-name',
      ]);

      // Live bash verification of the emitted unwrap script
      const unwrapScriptRaw = unwrapCall!.args[unwrapCall!.args.indexOf('-c') + 1]!;
      const simUnwrapRoot = path.join(tempRoot, 'sim-unwrap-mounts');
      const simStageDir = path.join(tempRoot, 'sim-stage-tmp');
      await fs.promises.mkdir(path.join(simStageDir, 'distinct-host-folder-name', 'nested'), {
        recursive: true,
      });
      await fs.promises.writeFile(path.join(simStageDir, '.claudedeck-stage-root'), '', 'utf8');
      await fs.promises.writeFile(
        path.join(simStageDir, 'distinct-host-folder-name', 'nested', 'ok.txt'),
        'live-unwrapped\n',
        'utf8',
      );
      const localUnwrapScript = unwrapScriptRaw
        .replaceAll('/var/lib/claudedeck/mounts', simUnwrapRoot)
        .replaceAll('-o root -g root ', '')
        .replaceAll('--one-file-system ', '');
      const localUnwrapScriptPath = path.join(tempRoot, 'run-unwrap.sh');
      await fs.promises.writeFile(localUnwrapScriptPath, `${localUnwrapScript}\n`, { mode: 0o755 });
      await execFileAsync('bash', [
        localUnwrapScriptPath,
        profUnwrap.id,
        'clean-alias',
        simStageDir,
        'distinct-host-folder-name',
      ]);
      expect(
        fs.readFileSync(
          path.join(simUnwrapRoot, profUnwrap.id, 'clean-alias', 'nested', 'ok.txt'),
          'utf8',
        ),
      ).toBe('live-unwrapped\n');
      expect(fs.existsSync(simStageDir)).toBe(false);

      // 4. Stale bind-mount alias replacement [P0-6]: updating shared-app from mountAliasOld -> mountAliasNew
      //    unmounts existing mountpoint at ${dst} BEFORE binding new source!
      const profAlias = {
        ...profB,
        authorizedMounts: [mountAliasOld],
      };
      await manager.start(profAlias);
      const callsBeforeSwap = limaCalls.length;
      await manager.start({
        ...profB,
        authorizedMounts: [mountAliasNew],
      });
      const swapCalls = limaCalls.slice(callsBeforeSwap);
      const bindSyncCall = swapCalls.find((c) => c.args.some((a) => a.includes('BIND_SPEC="$2"')));
      expect(bindSyncCall).toBeTruthy();
      const bindSyncScript = bindSyncCall!.args[bindSyncCall!.args.indexOf('-c') + 1]!;
      expect(bindSyncScript).toContain('if mountpoint -q "${dst}" 2>/dev/null; then');
      expect(bindSyncScript).toContain('umount -l "${dst}" 2>/dev/null || true');
      expect(bindSyncScript).not.toContain('if ! mountpoint -q "${dst}" 2>/dev/null; then\n      mount --bind');

      // Live bash verification that an already-mounted ${dst} is unmounted and re-bound to the new source
      const simBindRoot = path.join(tempRoot, 'sim-bind-mounts');
      const simSharedNewSrc = path.join(tempRoot, 'sim-shared-new-src');
      const bindActionLog = path.join(tempRoot, 'bind-actions.log');
      const fakeMountBins = path.join(tempRoot, 'fake-mount-bins');
      await Promise.all([
        fs.promises.mkdir(path.join(simBindRoot, profB.id, 'shared-app'), { recursive: true }),
        fs.promises.mkdir(simSharedNewSrc, { recursive: true }),
        fs.promises.mkdir(fakeMountBins, { recursive: true }),
      ]);
      const mountedMarker = path.join(tempRoot, 'dst-is-mounted');
      await fs.promises.writeFile(mountedMarker, '1', 'utf8');
      await fs.promises.writeFile(
        path.join(fakeMountBins, 'mountpoint'),
        `#!/bin/sh\n[ -f "${mountedMarker}" ]\n`,
        { mode: 0o755 },
      );
      await fs.promises.writeFile(
        path.join(fakeMountBins, 'umount'),
        `#!/bin/sh\nrm -f "${mountedMarker}"\nprintf 'umount %s\\n' "$*" >> "${bindActionLog}"\n`,
        { mode: 0o755 },
      );
      await fs.promises.writeFile(
        path.join(fakeMountBins, 'mount'),
        `#!/bin/sh\ntouch "${mountedMarker}"\nprintf 'mount %s\\n' "$*" >> "${bindActionLog}"\n`,
        { mode: 0o755 },
      );
      const localBindScript = bindSyncScript
        .replaceAll('/var/lib/claudedeck/mounts', simBindRoot)
        .replaceAll('-o root -g root ', '')
        .replaceAll('--one-file-system ', '');
      const localBindScriptPath = path.join(tempRoot, 'run-bind-sync.sh');
      await fs.promises.writeFile(localBindScriptPath, `${localBindScript}\n`, { mode: 0o755 });
      await execFileAsync(
        'bash',
        [localBindScriptPath, profB.id, `shared-app\t${simSharedNewSrc}`, 'shared-app'],
        { env: { PATH: `${fakeMountBins}:${process.env.PATH ?? '/usr/bin:/bin'}` } },
      );
      const bindActions = fs.readFileSync(bindActionLog, 'utf8');
      expect(bindActions).toContain(`umount -l ${path.join(simBindRoot, profB.id, 'shared-app')}`);
      expect(bindActions).toContain(
        `mount --bind ${simSharedNewSrc} ${path.join(simBindRoot, profB.id, 'shared-app')}`,
      );

      // 5. Failed startSpec triggers stopSpec cleanup in catch block [P1-2]!
      await manager.stop(profUnwrap.id);
      failStartSpecForProfileId = profUnwrap.id;
      const callsBeforeFailedStart = limaCalls.length;
      await expect(manager.start(profUnwrap)).rejects.toThrow(/Simulated profile-netns-init\.sh failure/);
      failStartSpecForProfileId = null;
      const failedStartCalls = limaCalls.slice(callsBeforeFailedStart);
      const startSpecIndex = failedStartCalls.findIndex((c) =>
        c.args.includes('/opt/claudedeck/guest/profile-netns-init.sh'),
      );
      const postFailureStopIndex = failedStartCalls.findIndex(
        (c, idx) => idx > startSpecIndex && c.args.some((a) => a.includes('socat-dns-udp.pid')),
      );
      expect(startSpecIndex).toBeGreaterThan(-1);
      expect(postFailureStopIndex).toBeGreaterThan(startSpecIndex);

      // 6. Retryable stopUnlocked [P1-2]: when execLimaSpec(stopSpec) throws, status becomes 'error'
      //    and limaVmName is preserved so a subsequent stop() retry tears down the guest namespace!
      failNextStopForProfileId = profA.id;
      await expect(manager.stop(profA.id)).rejects.toThrow(/Simulated transient stop failure/);
      const erroredStatus = manager.getStatus(profA.id);
      expect(erroredStatus?.status).toBe('error');
      expect(erroredStatus?.limaVmName).toBe('claudedeck-base');

      const callsBeforeRetryStop = limaCalls.length;
      const recoveredStop = await manager.stop(profA.id);
      expect(recoveredStop.status).toBe('stopped');
      expect(recoveredStop.limaVmName).toBeNull();
      const retryStopCalls = limaCalls.slice(callsBeforeRetryStop);
      expect(
        retryStopCalls.some(
          (c) =>
            c.args.some((a) => a.includes('socat-dns-udp.pid')) &&
            c.args[c.args.length - 3] === profA.id,
        ),
      ).toBe(true);

      await manager.stopAll();
    } finally {
      releaseProfAStage();
      await portReservations2.releaseAll();
      for (const port of Array.from(perPortVncServers.keys())) {
        await closeSimVncPort(port);
      }
    }
  });

  it('auto-remediates v0.1.2 guest cache bloat, prunes Lima downloads safely via lstat, stops base VM on stopAll({ stopBaseVm: true }), and flushes deferred guest purges + orphan guest accounts', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-v013-lifecycle-root');
    const macDownloadDir = path.join(fakeLimaRoot, 'Library', 'Caches', 'lima', 'download');
    const xdgDownloadDir = path.join(fakeLimaRoot, '.cache', 'lima', 'download');
    const outsideProtectedTarget = path.join(tempRoot, 'outside-protected-blob.bin');
    await Promise.all([
      fs.promises.mkdir(path.join(macDownloadDir, 'by-url-sha256'), { recursive: true }),
      fs.promises.mkdir(xdgDownloadDir, { recursive: true }),
    ]);
    await fs.promises.writeFile(outsideProtectedTarget, 'MUST_NEVER_BE_DELETED\n', 'utf8');
    await fs.promises.writeFile(
      path.join(macDownloadDir, 'by-url-sha256', 'debian-13.qcow2'),
      Buffer.alloc(32 * 1024, 0xaa),
    );
    await fs.promises.writeFile(
      path.join(xdgDownloadDir, 'cached-digest.blob'),
      Buffer.alloc(16 * 1024, 0xbb),
    );
    // Symlink inside download dir pointing outside MUST NOT be traversed or delete its target
    await fs.promises.symlink(
      outsideProtectedTarget,
      path.join(macDownloadDir, 'escape-symlink.bin'),
    );

    const portReservations = await reserveDistinctFreeMixedPorts(2, 185);
    const [portA, portB] = portReservations.mixedPorts as [number, number];

    const profLegacyUpgrade = createValidTestProfile({
      name: 'Legacy v0.1.2 Upgrade Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-us-up-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: portA,
        dedicatedDnsPort: portA + 1000,
      },
    });
    const profNextBoot = createValidTestProfile({
      name: 'Next Boot Reconciliation Profile',
      runtimeMode: 'local-vm',
      fingerprint: {
        ...createValidTestProfile().fingerprint,
        guestUsers: {
          workspaceUser: 'dev_kept',
          workspaceHome: '/home/dev_kept',
          browserUser: 'web_kept',
          browserHome: '/home/web_kept',
        },
      },
      proxy: {
        mode: 'node',
        targetId: 'node-us-up-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: portB,
        dedicatedDnsPort: portB + 1000,
      },
    });

    const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });

    let vmRunning = true;
    let needsCompact = true;
    let compactShouldThrowOnce = true;
    const recordedCalls: Array<{ args: string[] }> = [];
    const perPortVncServers = new Map<number, { srv: net.Server; sockets: Set<net.Socket> }>();

    const bindSimVncPort = async (port: number): Promise<void> => {
      await portReservations.releaseForVncPort(port);
      if (perPortVncServers.has(port)) return;
      const sockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        sockets.add(sock);
        sock.setNoDelay(true);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => sock.destroy());
        sock.write(Buffer.from('RFB 003.008\n', 'ascii'));
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, '127.0.0.1', () => resolve());
      });
      perPortVncServers.set(port, { srv, sockets });
    };

    const closeSimVncPort = async (port: number): Promise<void> => {
      const entry = perPortVncServers.get(port);
      if (!entry) return;
      perPortVncServers.delete(port);
      for (const s of entry.sockets) s.destroy();
      entry.sockets.clear();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    };

    const sharedRunner = async (_bin: string, args: readonly string[]) => {
      const argv = [...args];
      recordedCalls.push({ args: argv });

      if (argv[0] === 'list' && argv[1] === '--json') {
        return {
          stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
          stderr: '',
        };
      }
      if (argv[0] === 'start') {
        vmRunning = true;
        return { stdout: 'started', stderr: '' };
      }
      if (argv[0] === 'stop') {
        vmRunning = false;
        return { stdout: 'stopped', stderr: '' };
      }
      if (argv.some((a) => a.includes('echo READY'))) {
        return { stdout: needsCompact ? 'READY_NEEDS_COMPACT\n' : 'READY\n', stderr: '' };
      }
      if (
        argv.includes('/opt/claudedeck/guest/install-claude-guest.sh') &&
        argv.includes('--compact-caches')
      ) {
        if (compactShouldThrowOnce) {
          compactShouldThrowOnce = false;
          throw new Error('Simulated non-fatal compact-caches failure');
        }
        needsCompact = false;
        return { stdout: 'compacted', stderr: '' };
      }
      if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
        const envArg = argv[argv.indexOf('--env-file') + 1] ?? '';
        const matchId = /\/var\/lib\/claudedeck\/([^/]+)\/bootstrap\.env$/.exec(envArg);
        const profId = matchId?.[1] ?? '';
        const matchingProf = [profLegacyUpgrade, profNextBoot].find((p) => p.id === profId);
        if (matchingProf) {
          const vncPort = deriveProfileNetworkAllocation(
            matchingProf.proxy.dedicatedMixedPort,
          ).workspaceVncPort;
          await bindSimVncPort(vncPort);
        }
        return { stdout: 'namespace started', stderr: '' };
      }
      if (argv.some((a) => a.includes('workspace.vncsecret'))) {
        return { stdout: 'VncSec77\n', stderr: '' };
      }
      if (argv.some((a) => a.includes('socat-dns-udp.pid'))) {
        const profId = argv[argv.length - 3] ?? '';
        const matchingProf = [profLegacyUpgrade, profNextBoot].find((p) => p.id === profId);
        if (matchingProf) {
          const vncPort = deriveProfileNetworkAllocation(
            matchingProf.proxy.dedicatedMixedPort,
          ).workspaceVncPort;
          await portReservations.releaseForVncPort(vncPort);
          await closeSimVncPort(vncPort);
        }
        return { stdout: 'stopped ns', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    try {
      const manager1 = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: fakeLimaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        verifyEgress: async () => createVerifiedEgress(),
        limaCommandRunner: sharedRunner,
      });

      // 1. First boot sees READY_NEEDS_COMPACT: runs --compact-caches (non-fatal even when throwing!),
      //    executes `limactl prune`, deletes real cached blobs, and preserves outside symlink target!
      const started1 = await manager1.start(profLegacyUpgrade);
      expect(started1.status).toBe('running');
      expect(
        recordedCalls.some(
          (c) =>
            c.args.includes('/opt/claudedeck/guest/install-claude-guest.sh') &&
            c.args.includes('--compact-caches'),
        ),
      ).toBe(true);
      expect(recordedCalls.some((c) => c.args[0] === 'prune')).toBe(true);
      expect(fs.existsSync(path.join(macDownloadDir, 'by-url-sha256', 'debian-13.qcow2'))).toBe(false);
      expect(fs.existsSync(path.join(xdgDownloadDir, 'cached-digest.blob'))).toBe(false);
      expect(fs.readFileSync(outsideProtectedTarget, 'utf8')).toBe('MUST_NEVER_BE_DELETED\n');

      // 2. Default stopAll() stops profile namespace WITHOUT stopping claudedeck-base;
      //    stopAll({ stopBaseVm: true }) stops both profile runtimes AND claudedeck-base!
      await manager1.stopAll();
      expect(vmRunning).toBe(true);

      await manager1.start(profLegacyUpgrade);
      expect(vmRunning).toBe(true);
      await manager1.stopAll({ stopBaseVm: true });
      expect(vmRunning).toBe(false);
      expect(
        recordedCalls.some((c) => c.args[0] === 'stop' && c.args[1] === 'claudedeck-base'),
      ).toBe(true);

      // 3. Removing profLegacyUpgrade while claudedeck-base is 'Stopped' persists .pending-guest-purges.json
      //    without cold-booting the VM!
      const callsBeforeOfflineRemove = recordedCalls.length;
      await manager1.removeProfileArtifacts(profLegacyUpgrade.id);
      const offlineRemoveCalls = recordedCalls.slice(callsBeforeOfflineRemove);
      expect(offlineRemoveCalls.some((c) => c.args[0] === 'start')).toBe(false);
      expect(vmRunning).toBe(false);

      const pendingFilePath = path.join(workRootDir, 'runtimes', '.pending-guest-purges.json');
      expect(fs.existsSync(pendingFilePath)).toBe(true);
      const persistedPending = JSON.parse(fs.readFileSync(pendingFilePath, 'utf8')) as string[];
      expect(persistedPending).toEqual([profLegacyUpgrade.id]);

      // 4. Simulate fresh app session (manager2): starting profNextBoot boots claudedeck-base,
      //    flushes deferred purge for profLegacyUpgrade.id, deletes .pending-guest-purges.json,
      //    and reconciles orphan WORKSPACE_USER/BROWSER_USER accounts via userdel -f!
      const manager2 = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: fakeLimaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        verifyEgress: async () => createVerifiedEgress(),
        limaCommandRunner: sharedRunner,
      });
      activeManagers.push(manager2);

      const callsBeforeNextBoot = recordedCalls.length;
      const started2 = await manager2.start(profNextBoot);
      expect(started2.status).toBe('running');
      expect(fs.existsSync(pendingFilePath)).toBe(false);

      const nextBootCalls = recordedCalls.slice(callsBeforeNextBoot);
      expect(
        nextBootCalls.some(
          (c) =>
            c.args.some((a) =>
              a.includes('rm -rf --one-file-system -- "/var/lib/claudedeck/${PROFILE_ID}"'),
            ) && c.args.includes(profLegacyUpgrade.id),
        ),
      ).toBe(true);

      const userReconcileCall = nextBootCalls.find((c) =>
        c.args.some((a) => a.includes('userdel -f "${pw_user}"')),
      );
      expect(userReconcileCall).toBeTruthy();
      expect(userReconcileCall!.args).toContain('dev_kept');
      expect(userReconcileCall!.args).toContain('web_kept');

      // Live bash verification of the userdel -f reconciliation script:
      // Deletes unreferenced dev_orphan/web_orphan while preserving root, lima, SUDO_USER, sudoers, *.linux, and referenced profile users!
      const rawReconcileScript =
        userReconcileCall!.args[userReconcileCall!.args.indexOf('-c') + 1]!;
      const simGuestRoot = path.join(tempRoot, 'sim-user-reconcile');
      const simClaudedeckDir = path.join(simGuestRoot, 'claudedeck');
      const simPasswdPath = path.join(simGuestRoot, 'passwd');
      const simSudoersDir = path.join(simGuestRoot, 'sudoers.d');
      const simHomeDir = path.join(simGuestRoot, 'home');
      const simBinsDir = path.join(simGuestRoot, 'bins');
      const userdelLog = path.join(simGuestRoot, 'userdel.log');

      await Promise.all([
        fs.promises.mkdir(path.join(simClaudedeckDir, 'stopped-prof-1'), { recursive: true }),
        fs.promises.mkdir(simSudoersDir, { recursive: true }),
        fs.promises.mkdir(path.join(simHomeDir, 'dev_orphan'), { recursive: true }),
        fs.promises.mkdir(path.join(simHomeDir, 'web_orphan'), { recursive: true }),
        fs.promises.mkdir(path.join(simHomeDir, 'dev_stopped'), { recursive: true }),
        fs.promises.mkdir(simBinsDir, { recursive: true }),
      ]);
      await fs.promises.writeFile(
        path.join(simClaudedeckDir, 'stopped-prof-1', 'bootstrap.env'),
        'WORKSPACE_USER=dev_stopped\nBROWSER_USER=web_stopped\n',
        'utf8',
      );
      await fs.promises.writeFile(
        path.join(simSudoersDir, '90-lima-users'),
        'lima_admin ALL=(ALL:ALL) NOPASSWD:ALL\n',
        'utf8',
      );
      await fs.promises.writeFile(
        simPasswdPath,
        [
          'root:x:0:0:root:/root:/bin/bash',
          `hostmac:x:1000:1000:hostmac:${simHomeDir}/hostmac.linux:/bin/bash`,
          `lima_admin:x:1001:1001:lima:${simHomeDir}/lima_admin:/bin/bash`,
          `sudo_member:x:1002:1002::${simHomeDir}/sudo_member:/bin/bash`,
          `dev_kept:x:1003:1003::${simHomeDir}/dev_kept:/bin/bash`,
          `web_kept:x:1004:1004::${simHomeDir}/web_kept:/bin/bash`,
          `dev_stopped:x:1005:1005::${simHomeDir}/dev_stopped:/bin/bash`,
          `web_stopped:x:1006:1006::${simHomeDir}/web_stopped:/bin/bash`,
          `dev_orphan:x:1007:1007::${simHomeDir}/dev_orphan:/bin/bash`,
          `web_orphan:x:1008:1008::${simHomeDir}/web_orphan:/bin/bash`,
          'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin',
        ].join('\n') + '\n',
        'utf8',
      );
      await fs.promises.writeFile(
        path.join(simBinsDir, 'id'),
        '#!/bin/sh\nif [ "$1" = "-Gn" ] && [ "$2" = "sudo_member" ]; then echo "sudo_member sudo"; else echo "$2"; fi\n',
        { mode: 0o755 },
      );
      await fs.promises.writeFile(path.join(simBinsDir, 'pgrep'), '#!/bin/sh\nexit 1\n', {
        mode: 0o755,
      });
      await fs.promises.writeFile(path.join(simBinsDir, 'mountpoint'), '#!/bin/sh\nexit 1\n', {
        mode: 0o755,
      });
      await fs.promises.writeFile(
        path.join(simBinsDir, 'userdel'),
        `#!/bin/sh\nprintf '%s\\n' "$*" >> "${userdelLog}"\n`,
        { mode: 0o755 },
      );

      const localReconcileScript = rawReconcileScript
        .replace(
          'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
          `export PATH="${simBinsDir}:/usr/bin:/bin"`,
        )
        .replaceAll('/var/lib/claudedeck', simClaudedeckDir)
        .replaceAll('/etc/sudoers.d', simSudoersDir)
        .replaceAll('/etc/passwd', simPasswdPath)
        .replaceAll('"/home/${pw_user}"', `"${simHomeDir}/\${pw_user}"`);
      const localReconcilePath = path.join(simGuestRoot, 'reconcile-users.sh');
      await fs.promises.writeFile(localReconcilePath, `${localReconcileScript}\n`, { mode: 0o755 });

      await execFileAsync('bash', [localReconcilePath, 'dev_kept', 'web_kept'], {
        env: { SUDO_USER: 'hostmac', PATH: `${simBinsDir}:${process.env.PATH ?? '/usr/bin:/bin'}` },
      });

      const deletedUsers = fs
        .readFileSync(userdelLog, 'utf8')
        .trim()
        .split(/\r?\n/)
        .filter(Boolean);
      expect(deletedUsers).toEqual(['-f dev_orphan', '-f web_orphan']);
      expect(fs.existsSync(path.join(simHomeDir, 'dev_orphan'))).toBe(false);
      expect(fs.existsSync(path.join(simHomeDir, 'dev_stopped'))).toBe(true);

      await manager2.stopAll({ stopBaseVm: true });
    } finally {
      await portReservations.releaseAll();
      for (const port of Array.from(perPortVncServers.keys())) {
        await closeSimVncPort(port);
      }
    }
  });

  it('inspects and prunes VM & Lima storage footprint accurately (lstat non-symlink, hardlink dedup, zero cold-boot, preserving active/known homes)', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-storage-inspector-root');
    const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
    const macDownloadDir = path.join(fakeLimaRoot, 'Library', 'Caches', 'lima', 'download');
    const macMiscCacheDir = path.join(fakeLimaRoot, 'Library', 'Caches', 'lima', 'misc');
    const externalLargeFile = path.join(tempRoot, 'external-large-secret.bin');
    await fs.promises.writeFile(externalLargeFile, Buffer.alloc(128 * 1024, 0xee));

    // 1. Unavailable when limactl binary is not installed
    const unavailMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      limactlBinaryOverride: null,
      verifyEgress: async () => createVerifiedEgress(),
    });
    const unavailFootprint: VmStorageFootprint = await unavailMgr.inspectStorageFootprint();
    expect(unavailFootprint.vmStatus).toBe('unavailable');
    expect(unavailFootprint.guestRootUsedBytes).toBeNull();
    expect(unavailFootprint.guestRootTotalBytes).toBeNull();
    expect(unavailFootprint.statusNote).toMatch(/not installed/i);

    // 2. Not-created before claudedeck-base directory exists
    const notCreatedMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
    });
    const notCreatedFootprint = await notCreatedMgr.inspectStorageFootprint();
    expect(notCreatedFootprint.vmStatus).toBe('not-created');
    expect(notCreatedFootprint.vmAllocatedBytes).toBe(0);
    expect(notCreatedFootprint.vmLogicalBytes).toBe(0);
    expect(notCreatedFootprint.guestRootUsedBytes).toBeNull();

    // Populate VM diffdisk + hardlinked file + symlink escape + Lima download & misc cache blobs
    await Promise.all([
      fs.promises.mkdir(instanceDir, { recursive: true }),
      fs.promises.mkdir(macDownloadDir, { recursive: true }),
      fs.promises.mkdir(macMiscCacheDir, { recursive: true }),
    ]);

    const diffDiskPath = path.join(instanceDir, 'diffdisk');
    const diffDiskHardlinkPath = path.join(instanceDir, 'diffdisk.hardlink');
    await fs.promises.writeFile(diffDiskPath, Buffer.alloc(64 * 1024, 0x41));
    await fs.promises.link(diffDiskPath, diffDiskHardlinkPath);
    await fs.promises.symlink(externalLargeFile, path.join(instanceDir, 'external.symlink'));

    const dlBlobPath = path.join(macDownloadDir, 'debian-13-qcow2.blob');
    const dlBlobHardlinkPath = path.join(macDownloadDir, 'debian-13-qcow2.hardlink');
    await fs.promises.writeFile(dlBlobPath, Buffer.alloc(48 * 1024, 0x42));
    await fs.promises.link(dlBlobPath, dlBlobHardlinkPath);
    await fs.promises.symlink(externalLargeFile, path.join(macDownloadDir, 'external-dl.symlink'));

    const miscBlobPath = path.join(macMiscCacheDir, ' lima-meta.json');
    await fs.promises.writeFile(miscBlobPath, Buffer.alloc(8 * 1024, 0x43));

    const singleDiffDiskStat = await fs.promises.lstat(diffDiskPath);
    const expectedVmAllocated =
      process.platform === 'win32'
        ? singleDiffDiskStat.size
        : typeof singleDiffDiskStat.blocks === 'number'
          ? singleDiffDiskStat.blocks * 512
          : singleDiffDiskStat.size;

    const singleDlBlobStat = await fs.promises.lstat(dlBlobPath);
    const expectedDlAllocated =
      process.platform === 'win32'
        ? singleDlBlobStat.size
        : typeof singleDlBlobStat.blocks === 'number'
          ? singleDlBlobStat.blocks * 512
          : singleDlBlobStat.size;

    let vmRunning = false;
    let guestUsedBytes = 4_200_000_000;
    const guestTotalBytes = 32_000_000_000;
    let guestReclaimableBytes = 2_050_000_000;
    const activeKnownId = '11111111-1111-4111-8111-111111111111';
    const stoppedKnownId = '22222222-2222-4222-8222-222222222222';
    const orphanGuestId = '88888888-8888-4888-8888-888888888888';
    const limaCalls: Array<{ args: string[] }> = [];

    const storageMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        limaCalls.push({ args: argv });

        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
            stderr: '',
          };
        }

        if (argv.some((a) => a.includes('CLAUDEVM_STORAGE'))) {
          return {
            stdout: `CLAUDEVM_STORAGE\t${guestUsedBytes}\t${guestTotalBytes}\t${guestReclaimableBytes}\n`,
            stderr: '',
          };
        }

        // Orphan directory scan inside /var/lib/claudedeck during pruneStorageCaches
        if (argv.some((a) => a.includes('KEEP="${NL}"') && a.includes('for d in /var/lib/claudedeck/*'))) {
          const keepSet = new Set(argv.slice(argv.lastIndexOf('--') + 1));
          const allGuestDirs = [activeKnownId, stoppedKnownId, orphanGuestId];
          const orphans = allGuestDirs.filter((id) => !keepSet.has(id));
          return {
            stdout: orphans.length > 0 ? `${orphans.join('\n')}\n` : '',
            stderr: '',
          };
        }

        if (argv.some((a) => a.includes('KEEP_STAGE="${NL}"'))) {
          guestUsedBytes = 2_150_000_000;
          guestReclaimableBytes = 0;
          return { stdout: 'compacted', stderr: '' };
        }

        return { stdout: '', stderr: '' };
      },
    });

    // 3. Stopped VM inspection: NEVER cold-boots or shells into VM, deduplicates hardlinks, ignores symlinks!
    const stoppedFootprint = await storageMgr.inspectStorageFootprint([
      activeKnownId,
      stoppedKnownId,
    ]);
    expect(stoppedFootprint.vmStatus).toBe('stopped');
    expect(stoppedFootprint.vmLogicalBytes).toBe(64 * 1024); // Hardlink counted ONCE, symlink ignored!
    expect(stoppedFootprint.vmAllocatedBytes).toBe(expectedVmAllocated);
    expect(stoppedFootprint.limaCacheReclaimableBytes).toBe(expectedDlAllocated);
    expect(stoppedFootprint.limaCacheAllocatedBytes).toBeGreaterThanOrEqual(expectedDlAllocated);
    expect(stoppedFootprint.guestRootUsedBytes).toBeNull();
    expect(stoppedFootprint.guestRootTotalBytes).toBeNull();
    expect(stoppedFootprint.vmReclaimableBytes).toBe(0);
    expect(limaCalls.some((c) => c.args[0] === 'start' || c.args[0] === 'shell')).toBe(false);

    // 4. Pruning while VM is stopped: prunes Lima download cache, skips guest VM without cold-booting, preserves symlink target!
    const stoppedPrune: VmStoragePruneSummary = await storageMgr.pruneStorageCaches({
      knownProfileIds: [activeKnownId, stoppedKnownId],
    });
    expect(stoppedPrune.limaStatus).toBe('pruned');
    expect(stoppedPrune.limaReclaimedBytes).toBe(expectedDlAllocated);
    expect(stoppedPrune.guestStatus).toBe('skipped');
    expect(stoppedPrune.guestReclaimedBytes).toBe(0);
    expect(fs.existsSync(dlBlobPath)).toBe(false);
    expect(fs.existsSync(dlBlobHardlinkPath)).toBe(false);
    expect(fs.existsSync(miscBlobPath)).toBe(true); // Non-download Lima cache preserved
    expect(fs.existsSync(externalLargeFile)).toBe(true); // Symlink target preserved!
    expect(limaCalls.some((c) => c.args[0] === 'start')).toBe(false);

    // 5. Running VM inspection & prune: reports live guest df + reclaimable bytes, purges orphanGuestId,
    //    NEVER purges activeKnownId or stoppedKnownId (homes/{ws,br} untouched!), and reclaims ~2.05 GB!
    vmRunning = true;
    const runningFootprint = await storageMgr.inspectStorageFootprint([
      activeKnownId,
      stoppedKnownId,
    ]);
    expect(runningFootprint.vmStatus).toBe('running');
    expect(runningFootprint.guestRootUsedBytes).toBe(4_200_000_000);
    expect(runningFootprint.guestRootTotalBytes).toBe(32_000_000_000);
    expect(runningFootprint.vmReclaimableBytes).toBe(2_050_000_000);
    expect(runningFootprint.statusNote).toBeNull();

    const callsBeforeRunningPrune = limaCalls.length;
    const runningPrune = await storageMgr.pruneStorageCaches({
      limaDownloadCache: false,
      guestVmCaches: true,
      knownProfileIds: [activeKnownId, stoppedKnownId],
    });
    expect(runningPrune.limaStatus).toBe('skipped');
    expect(runningPrune.limaReclaimedBytes).toBe(0);
    expect(runningPrune.guestStatus).toBe('pruned');
    expect(runningPrune.guestReclaimedBytes).toBe(2_050_000_000);

    const pruneCalls = limaCalls.slice(callsBeforeRunningPrune);
    const purgedProfileIds = pruneCalls
      .filter((c) =>
        c.args.some((a) =>
          a.includes('rm -rf --one-file-system -- "/var/lib/claudedeck/${PROFILE_ID}"'),
        ),
      )
      .map((c) => c.args[c.args.length - 3]);
    expect(purgedProfileIds).toEqual([orphanGuestId]);
    expect(purgedProfileIds).not.toContain(activeKnownId);
    expect(purgedProfileIds).not.toContain(stoppedKnownId);
  });

  it('stops multiple running profile runtimes in parallel during stopAll({ stopBaseVm: true }) before stopping claudedeck-base', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-parallel-stopall-root');
    const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });

    const p1 = createValidTestProfile({
      name: 'Parallel-Stop-1',
      runtimeMode: 'local-container',
      proxy: {
        mode: 'node',
        targetId: 'node-ps-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24501,
        dedicatedDnsPort: 34501,
      },
    });
    const p2 = createValidTestProfile({
      name: 'Parallel-Stop-2',
      runtimeMode: 'local-container',
      proxy: {
        mode: 'node',
        targetId: 'node-ps-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24502,
        dedicatedDnsPort: 34502,
      },
    });
    const p3 = createValidTestProfile({
      name: 'Parallel-Stop-3',
      runtimeMode: 'local-container',
      proxy: {
        mode: 'node',
        targetId: 'node-ps-3',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24503,
        dedicatedDnsPort: 34503,
      },
    });

    const events: string[] = [];
    let vmRunning = true;
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        if (args[0] === 'list' && args[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
            stderr: '',
          };
        }
        if (args[0] === 'stop' && args[1] === 'claudedeck-base') {
          events.push('base-vm-stop');
          vmRunning = false;
          return { stdout: 'stopped', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });

    await mgr.start(p1);
    await mgr.start(p2);
    await mgr.start(p3);

    const origStop = mgr.stop.bind(mgr);
    let inFlightStops = 0;
    let maxConcurrentStops = 0;
    let releaseBarrier!: () => void;
    const allThreeEntered = new Promise<void>((resolve) => {
      releaseBarrier = resolve;
    });
    let enteredCount = 0;

    vi.spyOn(mgr, 'stop').mockImplementation(async (profileId: string) => {
      inFlightStops += 1;
      maxConcurrentStops = Math.max(maxConcurrentStops, inFlightStops);
      events.push(`enter:${profileId}`);
      enteredCount += 1;
      if (enteredCount === 3) {
        releaseBarrier();
      }
      await allThreeEntered;
      try {
        const res = await origStop(profileId);
        events.push(`done:${profileId}`);
        return res;
      } finally {
        inFlightStops -= 1;
      }
    });

    await mgr.stopAll({ stopBaseVm: true });

    expect(maxConcurrentStops).toBe(3);
    expect(vmRunning).toBe(false);
    expect(events[events.length - 1]).toBe('base-vm-stop');
  });

  it('treats already-stopped Lima VM during stop() as cleanly stopped and strips multi-line guest scripts from Lima error messages', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-stopped-vm-stop-root');
    const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });

    const portReservations = await reserveDistinctFreeMixedPorts(2, 195);
    const [portA, portB] = portReservations.mixedPorts as [number, number];

    const profileA = createValidTestProfile({
      name: 'Stopped-VM-Profile-A',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-stop-a',
        expectedCountryCode: 'US',
        dedicatedMixedPort: portA,
        dedicatedDnsPort: portA + 1000,
      },
    });
    const profileB = createValidTestProfile({
      name: 'Running-VM-Stop-Fail-B',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-stop-b',
        expectedCountryCode: 'US',
        dedicatedMixedPort: portB,
        dedicatedDnsPort: portB + 1000,
      },
    });

    let simulateVmExternallyStopped = false;
    let simulateUnexpectedShellFailure = false;
    const simVncServers: net.Server[] = [];
    const bindVncStub = async (vncPort: number): Promise<void> => {
      const srv = net.createServer((sock) => {
        sock.write('RFB 003.008\n');
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(vncPort, '127.0.0.1', () => resolve());
      });
      simVncServers.push(srv);
    };

    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (bin, args) => {
        if (args[0] === 'list' && args[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: simulateVmExternallyStopped ? 'Stopped' : 'Running' })}\n`,
            stderr: '',
          };
        }
        if (args.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
          const envArg = args[args.indexOf('--env-file') + 1] ?? '';
          const matchId = /\/var\/lib\/claudedeck\/([^/]+)\/bootstrap\.env$/.exec(envArg);
          const prof = [profileA, profileB].find((p) => p.id === matchId?.[1]);
          if (prof) {
            await bindVncStub(
              deriveProfileNetworkAllocation(prof.proxy.dedicatedMixedPort).workspaceVncPort,
            );
          }
          return { stdout: 'namespace started', stderr: '' };
        }
        if (args[0] === 'shell' && args.includes('/bin/bash') && String(args.at(-1) ?? '').startsWith('vh_')) {
          if (simulateVmExternallyStopped) {
            const rawCmd = `${bin} ${args.join(' ')}`;
            const stderr =
              'time="2026-12-06T06:17:31Z" level=fatal msg="instance `claudedeck-base` is stopped, run `limactl start claudedeck-base` to start the instance"';
            throw Object.assign(new Error(`Command failed: ${rawCmd}\n${stderr}`), { stderr });
          }
          if (simulateUnexpectedShellFailure) {
            const rawCmd = `${bin} ${args.join(' ')}`;
            const stderr = 'sudo: a password is required';
            throw Object.assign(new Error(`Command failed: ${rawCmd}\n${stderr}`), { stderr });
          }
        }
        if (args.some((a) => a.includes('READY_NEEDS_COMPACT'))) {
          return { stdout: 'READY\n', stderr: '' };
        }
        if (args.some((a) => a.includes('workspace.vncsecret'))) {
          return { stdout: '12345678\n', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });

    await portReservations.releaseAll();
    await mgr.start(profileA);
    await mgr.start(profileB);

    // 1. Base VM stopped externally -> stop(profileA.id) must succeed cleanly with status='stopped' (NOT error!)
    simulateVmExternallyStopped = true;
    const stoppedA = await mgr.stop(profileA.id);
    expect(stoppedA.status).toBe('stopped');
    expect(mgr.getStatus(profileA.id)?.status).toBe('stopped');

    // 2. Genuine shell failure while VM is running -> rejects with sanitized concise message (NEVER leaking STOP_NAMESPACE_GUEST_SCRIPT)
    simulateVmExternallyStopped = false;
    simulateUnexpectedShellFailure = true;
    let capturedErr: Error | null = null;
    try {
      await mgr.stop(profileB.id);
    } catch (err) {
      capturedErr = err as Error;
    }
    expect(capturedErr).not.toBeNull();
    expect(capturedErr!.message).toContain('sudo: a password is required');
    expect(capturedErr!.message).not.toContain('TERM_PIDS=()');
    expect(capturedErr!.message).not.toContain('MATCH_SCOPED_PID');
    await portReservations.releaseAll();
    for (const s of simVncServers) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it('reconciles live guest VNC two-strike drops and unexpected Lima Stopped transitions via onRuntimeUnexpectedExit without calling real limactl when autoExecLima is false', async () => {
    // 1. autoExecLima: false NEVER invokes real limactl even when reconcileRunningRuntimesOnce() runs
    const unexpectedNoLima: Array<{ profileId: string; reason: string }> = [];
    const rfbLocal = await startMockRfbServer();
    activeRfbServers.push(rfbLocal);

    const noLimaMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: false,
      verifyEgress: async () => createVerifiedEgress(),
      vncTargetPortOverride: () => rfbLocal.port,
      onRuntimeUnexpectedExit: (profileId, reason) => {
        unexpectedNoLima.push({ profileId, reason });
      },
      healthMonitorIntervalMs: 0,
    });
    activeManagers.push(noLimaMgr);

    const localProf = createValidTestProfile({ name: 'Local VNC Watched Profile' });
    await noLimaMgr.start(localProf);
    expect(await noLimaMgr.reconcileRunningRuntimesOnce()).toEqual([]);
    expect(unexpectedNoLima).toHaveLength(0);

    // Close mock RFB server: strike 1 keeps status='running'; strike 2 transitions to 'error' and fires callback!
    await rfbLocal.close();
    activeRfbServers.pop();

    expect(await noLimaMgr.reconcileRunningRuntimesOnce()).toEqual([]);
    expect(noLimaMgr.getStatus(localProf.id)?.status).toBe('running');
    expect(unexpectedNoLima).toHaveLength(0);

    expect(await noLimaMgr.reconcileRunningRuntimesOnce()).toEqual([localProf.id]);
    expect(noLimaMgr.getStatus(localProf.id)?.status).toBe('error');
    expect(unexpectedNoLima).toHaveLength(1);
    expect(unexpectedNoLima[0]!.profileId).toBe(localProf.id);
    expect(unexpectedNoLima[0]!.reason).toMatch(/refused connections twice/i);

    // Subsequent stop() cleanly transitions from 'error' -> 'stopped' without firing callback again
    const cleanStopped = await noLimaMgr.stop(localProf.id);
    expect(cleanStopped.status).toBe('stopped');
    expect(unexpectedNoLima).toHaveLength(1);

    // 2. autoExecLima: true with spaced LIMA_HOME quotes claudeCodeLaunchCmd, runs READY_NEEDS_DESKTOP,
    //    and periodic monitor detects unexpected Lima VM Stopped transition!
    const spacedLimaRoot = path.join(tempRoot, 'Application Support', 'Claude-VM Lima');
    const instanceDir = path.join(spacedLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });

    const portReservations = await reserveDistinctFreeMixedPorts(2, 210);
    const [port1, port2] = portReservations.mixedPorts as [number, number];
    const vmProfWatch = createValidTestProfile({
      name: 'VM Crash Watched Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-watch-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: port1,
        dedicatedDnsPort: port1 + 1000,
      },
    });
    const vmProfGraceful = createValidTestProfile({
      name: 'VM Graceful Stop Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-watch-2',
        expectedCountryCode: 'US',
        dedicatedMixedPort: port2,
        dedicatedDnsPort: port2 + 1000,
      },
    });

    let vmRunning = true;
    let needsDesktopCheck = true;
    let ensureDesktopCalls = 0;
    const unexpectedVmEvents: Array<{ profileId: string; reason: string }> = [];
    let notifyUnexpectedVmExit!: () => void;
    const unexpectedVmExitPromise = new Promise<void>((resolve) => {
      notifyUnexpectedVmExit = resolve;
    });
    const simVncServers = new Map<number, { srv: net.Server; sockets: Set<net.Socket> }>();

    const bindVnc = async (port: number): Promise<void> => {
      await portReservations.releaseForVncPort(port);
      if (simVncServers.has(port)) return;
      const sockets = new Set<net.Socket>();
      const srv = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => sock.destroy());
        sock.write('RFB 003.008\n');
      });
      await new Promise<void>((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(port, '127.0.0.1', () => resolve());
      });
      simVncServers.set(port, { srv, sockets });
    };

    try {
      const vmMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: spacedLimaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        healthMonitorIntervalMs: 35,
        verifyEgress: async () => createVerifiedEgress(),
        onRuntimeUnexpectedExit: (profileId, reason) => {
          unexpectedVmEvents.push({ profileId, reason });
          if (profileId === vmProfWatch.id) {
            notifyUnexpectedVmExit();
          }
        },
        limaCommandRunner: async (_bin, args) => {
          if (args[0] === 'list' && args[1] === '--json') {
            return {
              stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmRunning ? 'Running' : 'Stopped' })}\n`,
              stderr: '',
            };
          }
          if (args.some((a) => a.includes('echo READY'))) {
            if (needsDesktopCheck) {
              return { stdout: 'READY_NEEDS_DESKTOP\n', stderr: '' };
            }
            return { stdout: 'READY\n', stderr: '' };
          }
          if (
            args.includes('/opt/claudedeck/guest/install-claude-guest.sh') &&
            args.includes('--ensure-claude-desktop')
          ) {
            ensureDesktopCalls += 1;
            needsDesktopCheck = false;
            return { stdout: 'ensured claude-desktop', stderr: '' };
          }
          if (args.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
            const envArg = args[args.indexOf('--env-file') + 1] ?? '';
            const matchId = /\/var\/lib\/claudedeck\/([^/]+)\/bootstrap\.env$/.exec(envArg);
            const prof = [vmProfWatch, vmProfGraceful].find((p) => p.id === matchId?.[1]);
            if (prof) {
              await bindVnc(
                deriveProfileNetworkAllocation(prof.proxy.dedicatedMixedPort).workspaceVncPort,
              );
            }
            return { stdout: 'started', stderr: '' };
          }
          if (args.some((a) => a.includes('workspace.vncsecret'))) {
            return { stdout: 'Sec12345\n', stderr: '' };
          }
          if (args.some((a) => a.includes('socat-dns-udp.pid'))) {
            const profId = args[args.length - 3] ?? '';
            const matchingProf = [vmProfWatch, vmProfGraceful].find((p) => p.id === profId);
            if (matchingProf) {
              const vPort = deriveProfileNetworkAllocation(
                matchingProf.proxy.dedicatedMixedPort,
              ).workspaceVncPort;
              await portReservations.releaseForVncPort(vPort);
              const existingSrv = simVncServers.get(vPort);
              if (existingSrv) {
                simVncServers.delete(vPort);
                for (const s of existingSrv.sockets) s.destroy();
                existingSrv.sockets.clear();
                await new Promise<void>((resolve) => existingSrv.srv.close(() => resolve()));
              }
            }
          }
          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(vmMgr);

      const startedGraceful = await vmMgr.start(vmProfGraceful);
      expect(ensureDesktopCalls).toBe(1);
      expect(startedGraceful.claudeCodeLaunchCmd).toContain(
        `env LIMA_HOME='${path.join(spacedLimaRoot, 'lima')}' '/opt/homebrew/bin/limactl' shell --workdir / claudedeck-base -- sudo -n`,
      );

      // Verify manager.launchHostTerminal delegates with isolated 0o700 .command script
      const openedPaths: string[] = [];
      const termLaunch = await vmMgr.launchHostTerminal(vmProfGraceful.id, {
        profileName: vmProfGraceful.name,
        platform: 'darwin',
        execFileImpl: async (_file, args) => {
          openedPaths.push(args[0] ?? '');
        },
      });
      expect(termLaunch.launched).toBe(true);
      expect(openedPaths).toEqual([termLaunch.launcherPath!]);

      // Deliberate stop() must NOT trigger onRuntimeUnexpectedExit
      await vmMgr.stop(vmProfGraceful.id);
      expect(unexpectedVmEvents).toHaveLength(0);

      // Start vmProfWatch, then simulate external `limactl stop claudedeck-base` crash
      await vmMgr.start(vmProfWatch);
      vmRunning = false;

      await Promise.race([
        unexpectedVmExitPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Timed out waiting for unexpected Lima exit detection')), 2_500),
        ),
      ]);

      expect(vmMgr.getStatus(vmProfWatch.id)?.status).toBe('error');
      expect(unexpectedVmEvents).toHaveLength(1);
      expect(unexpectedVmEvents[0]!.profileId).toBe(vmProfWatch.id);
      expect(unexpectedVmEvents[0]!.reason).toMatch(/claudedeck-base.*Stopped/i);
    } finally {
      await portReservations.releaseAll();
      for (const entry of simVncServers.values()) {
        for (const s of entry.sockets) s.destroy();
        await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
      }
    }
  });

  it('compacts stopped-profile Chromium/Electron regenerate-on-demand caches via pruneLimaGuestCaches while preserving Cookies, Local Storage, IndexedDB, .claude, keyrings, and unlisted/running profiles', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'lima-stopped-cache-prune-root');
    const instanceDir = path.join(fakeLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });

    const runningProfile = createValidTestProfile({
      name: 'Running Profile Protected From Cache Prune',
      runtimeMode: 'local-container',
    });
    const stoppedPruneId = '33333333-3333-4333-8333-333333333333';
    const stoppedUnlistedId = '44444444-4444-4444-8444-444444444444';

    // Build realistic guest /var/lib/claudedeck/<id>/homes/{ws,br} hierarchy on temp filesystem
    const simClaudedeckRoot = path.join(tempRoot, 'sim-guest-var-lib-claudedeck');
    const outsideSecretDir = path.join(tempRoot, 'outside-symlink-cache-target');
    await fs.promises.mkdir(outsideSecretDir, { recursive: true });
    await fs.promises.writeFile(
      path.join(outsideSecretDir, 'do-not-delete.txt'),
      'PROTECTED_OUTSIDE_DATA\n',
      'utf8',
    );

    const stoppedWsClaude = path.join(
      simClaudedeckRoot,
      stoppedPruneId,
      'homes',
      'ws',
      '.config',
      'Claude',
    );
    const stoppedWsOauth = path.join(
      simClaudedeckRoot,
      stoppedPruneId,
      'homes',
      'ws',
      '.config',
      'chromium-oauth',
    );
    const stoppedBrChromium = path.join(
      simClaudedeckRoot,
      stoppedPruneId,
      'homes',
      'br',
      '.config',
      'chromium',
    );
    const unlistedBrCache = path.join(
      simClaudedeckRoot,
      stoppedUnlistedId,
      'homes',
      'br',
      '.config',
      'chromium',
      'Default',
      'Cache',
    );
    const runningWsCache = path.join(
      simClaudedeckRoot,
      runningProfile.id,
      'homes',
      'ws',
      '.config',
      'Claude',
      'Cache',
    );

    const cacheDirsExpectedDeleted = [
      path.join(stoppedWsClaude, 'Cache'),
      path.join(stoppedWsClaude, 'Code Cache'),
      path.join(stoppedWsClaude, 'GPUCache'),
      path.join(stoppedWsClaude, 'DawnGraphiteCache'),
      path.join(stoppedWsClaude, 'DawnWebGPUCache'),
      path.join(stoppedWsClaude, 'Partitions', 'main', 'Cache'),
      path.join(stoppedWsOauth, 'Default', 'Cache'),
      path.join(stoppedWsOauth, 'Default', 'Code Cache'),
      path.join(stoppedWsOauth, 'GPUCache'),
      path.join(stoppedBrChromium, 'Default', 'Cache'),
      path.join(stoppedBrChromium, 'Default', 'Code Cache'),
      path.join(stoppedBrChromium, 'Default', 'GPUCache'),
      path.join(stoppedBrChromium, 'Default', 'DawnGraphiteCache'),
      path.join(stoppedBrChromium, 'Default', 'DawnWebGPUCache'),
    ];

    for (const dirPath of [
      ...cacheDirsExpectedDeleted,
      unlistedBrCache,
      runningWsCache,
      path.join(stoppedWsClaude, 'Local Storage', 'leveldb'),
      path.join(stoppedWsClaude, 'IndexedDB', 'https_claude.ai_0.indexeddb.leveldb'),
      path.join(stoppedWsOauth, 'Default', 'Local Storage'),
      path.join(stoppedBrChromium, 'Default', 'Local Storage'),
      path.join(stoppedBrChromium, 'Default', 'IndexedDB'),
      path.join(simClaudedeckRoot, stoppedPruneId, 'homes', 'ws', '.claude'),
      path.join(simClaudedeckRoot, stoppedPruneId, 'homes', 'ws', '.local', 'share', 'keyrings'),
      path.join(simClaudedeckRoot, stoppedPruneId, 'homes', 'ws', 'workspace'),
    ]) {
      await fs.promises.mkdir(dirPath, { recursive: true });
      await fs.promises.writeFile(path.join(dirPath, 'blob.bin'), Buffer.alloc(4096, 0x7a));
    }

    // Populate sensitive auth & session files that MUST NEVER be deleted
    const preservedFiles = [
      path.join(stoppedWsClaude, 'Cookies'),
      path.join(stoppedWsClaude, 'Local Storage', 'leveldb', '000003.log'),
      path.join(stoppedWsClaude, 'IndexedDB', 'https_claude.ai_0.indexeddb.leveldb', 'CURRENT'),
      path.join(stoppedWsOauth, 'Default', 'Cookies'),
      path.join(stoppedBrChromium, 'Default', 'Cookies'),
      path.join(simClaudedeckRoot, stoppedPruneId, 'homes', 'ws', '.claude', '.credentials.json'),
      path.join(
        simClaudedeckRoot,
        stoppedPruneId,
        'homes',
        'ws',
        '.local',
        'share',
        'keyrings',
        'login.keyring',
      ),
      path.join(simClaudedeckRoot, stoppedPruneId, 'homes', 'ws', 'workspace', 'keep.txt'),
      path.join(unlistedBrCache, 'blob.bin'),
      path.join(runningWsCache, 'blob.bin'),
    ];
    for (const fPath of preservedFiles) {
      await fs.promises.writeFile(fPath, 'SENSITIVE_AUTH_STATE\n', 'utf8');
    }

    // Plant a symlink named "GPUCache" inside Profile 1 pointing to outsideSecretDir -> must NOT delete target!
    const symlinkProfileDir = path.join(stoppedBrChromium, 'Profile 1');
    await fs.promises.mkdir(symlinkProfileDir, { recursive: true });
    await fs.promises.symlink(outsideSecretDir, path.join(symlinkProfileDir, 'GPUCache'));

    let capturedPruneArgs: string[] = [];
    let guestUsed = 3_000_000_000;

    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: false,
      enableLimaGuestCleanup: true,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Running' })}\n`,
            stderr: '',
          };
        }
        if (argv.some((a) => a.includes('CLAUDEVM_STORAGE'))) {
          return {
            stdout: `CLAUDEVM_STORAGE\t${guestUsed}\t32000000000\t65536\n`,
            stderr: '',
          };
        }
        if (argv.some((a) => a.includes('STOPPED_PRUNE_CSV="$1"'))) {
          capturedPruneArgs = argv;
          const rawScript = argv[argv.indexOf('-c') + 1]!;
          const tailArgs = argv.slice(argv.lastIndexOf('--') + 1);
          const localScript = rawScript
            .replaceAll('/var/lib/claudedeck', simClaudedeckRoot)
            .replaceAll('/run/claudedeck', path.join(tempRoot, 'sim-empty-run'))
            .replaceAll('--one-file-system ', '')
            .replaceAll('fstrim / 2>/dev/null || true', ':')
            .replaceAll('/etc/claude-vm', path.join(tempRoot, 'sim-etc-claude-vm'))
            .replaceAll('/root/.npm', path.join(tempRoot, 'sim-root-npm'))
            .replaceAll('/root/.cache', path.join(tempRoot, 'sim-root-cache'));
          const scriptPath = path.join(tempRoot, 'exec-stopped-cache-prune.sh');
          await fs.promises.writeFile(scriptPath, `${localScript}\n`, { mode: 0o755 });
          await execFileAsync('bash', [scriptPath, ...tailArgs]);
          guestUsed -= 65_536;
          return { stdout: 'compacted', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    await mgr.start(runningProfile);

    // Pass BOTH stoppedPruneId AND runningProfile.id in stoppedProfileIds (omitting stoppedUnlistedId):
    // runningProfile.id MUST be excluded automatically because it is currently running!
    const summary = await mgr.pruneLimaGuestCaches({
      knownProfileIds: [runningProfile.id, stoppedPruneId, stoppedUnlistedId],
      stoppedProfileIds: [stoppedPruneId, runningProfile.id],
    });
    expect(summary.guestStatus).toBe('pruned');
    expect(summary.guestReclaimedBytes).toBeGreaterThan(0);

    const stoppedCsvArg = capturedPruneArgs[capturedPruneArgs.lastIndexOf('--') + 1];
    expect(stoppedCsvArg).toBe(stoppedPruneId);

    for (const deletedDir of cacheDirsExpectedDeleted) {
      expect(fs.existsSync(deletedDir)).toBe(false);
    }
    for (const keptFile of preservedFiles) {
      expect(fs.existsSync(keptFile)).toBe(true);
    }
    expect(fs.readFileSync(path.join(outsideSecretDir, 'do-not-delete.txt'), 'utf8')).toBe(
      'PROTECTED_OUTSIDE_DATA\n',
    );
  });

  it('discovers managed limactl via extraBinDirs (including under hostHomeDir) across inspectBaseVmStatus, inspectStorageFootprint, and buildCleanLimaEnv without tripping assertZeroHostEnvLeak', async () => {
    const managedLimaBinDir = path.join(
      fakeHomeDir,
      'Library',
      'Application Support',
      'Claude-VM',
      'lima',
      'bin',
    );
    await fs.promises.mkdir(managedLimaBinDir, { recursive: true });
    const managedLimactlPath = path.join(
      managedLimaBinDir,
      process.platform === 'win32' ? 'limactl.exe' : 'limactl',
    );
    await fs.promises.writeFile(managedLimactlPath, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

    // Also verify detectLimactlBinary supports extraBinDirs directly
    expect(
      detectLimactlBinary({
        extraBinDirs: [managedLimaBinDir],
        searchPaths: [],
      }),
    ).toBe(managedLimactlPath);

    // Verify POSIX 0o022 group/world-writable extraBinDirs guard skips 0o777 / 0o775 directories!
    if (process.platform !== 'win32') {
      const worldWritableBinDir = path.join(tempRoot, 'insecure-world-writable-bin');
      await fs.promises.mkdir(worldWritableBinDir, { recursive: true });
      const insecureLimactl = path.join(worldWritableBinDir, 'limactl');
      await fs.promises.writeFile(insecureLimactl, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      await fs.promises.chmod(worldWritableBinDir, 0o777);

      expect(
        detectLimactlBinary({
          extraBinDirs: [worldWritableBinDir],
          searchPaths: [],
        }),
      ).toBeNull();
      expect(
        detectHostRuntimeCapabilities({
          extraBinDirs: [worldWritableBinDir],
          standardBinDirs: [],
        }).limactlPath,
      ).toBeNull();

      await fs.promises.chmod(worldWritableBinDir, 0o775);
      expect(
        detectHostRuntimeCapabilities({
          extraBinDirs: [worldWritableBinDir],
          standardBinDirs: [],
        }).limactlPath,
      ).toBeNull();

      // Tightening to 0o755 restores discovery immediately
      await fs.promises.chmod(worldWritableBinDir, 0o755);
      expect(
        detectHostRuntimeCapabilities({
          extraBinDirs: [worldWritableBinDir],
          standardBinDirs: [],
        }).limactlPath,
      ).toBe(insecureLimactl);
    }

    // 1. Missing limactl -> 'unavailable'
    const missingMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: true,
      limactlBinaryOverride: null,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(missingMgr);
    expect(await missingMgr.inspectBaseVmStatus()).toEqual({
      vmName: 'claudedeck-base',
      vmStatus: 'unavailable',
      limactlPath: null,
    });

    // 2. autoExecLima: false -> 'unavailable' while reporting discovered managed limactlPath
    const previewMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: false,
      extraBinDirs: [managedLimaBinDir],
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(previewMgr);
    expect(await previewMgr.inspectBaseVmStatus()).toEqual({
      vmName: 'claudedeck-base',
      vmStatus: 'unavailable',
      limactlPath: managedLimactlPath,
    });

    // 3. No limaHome on disk yet (without limaCommandRunner) -> 'not-created' without creating directories
    const uncreatedLimaRoot = path.join(tempRoot, 'uncreated-lima-root');
    const uncreatedMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: uncreatedLimaRoot,
      autoExecLima: true,
      extraBinDirs: [managedLimaBinDir],
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(uncreatedMgr);
    expect(await uncreatedMgr.inspectBaseVmStatus()).toEqual({
      vmName: 'claudedeck-base',
      vmStatus: 'not-created',
      limactlPath: managedLimactlPath,
    });
    expect(fs.existsSync(uncreatedLimaRoot)).toBe(false);

    // 4. Live status mapping ('Running' -> 'running', 'Stopped' -> 'stopped', missing -> 'not-created') & clean env check
    let reportedStatus: string | null = 'Running';
    let capturedBin = '';
    let capturedEnv: Record<string, string> = {};
    const liveLimaRoot = path.join(tempRoot, 'live-lima-status-root');

    const liveMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      hostUsername: 'simulated_host_user',
      limaHomeDir: liveLimaRoot,
      autoExecLima: true,
      extraBinDirs: [managedLimaBinDir],
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (bin, args, opts) => {
        capturedBin = bin;
        capturedEnv = opts.env;
        if (args[0] === 'list' && args[1] === '--json') {
          if (reportedStatus === null) {
            return { stdout: '', stderr: '' };
          }
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: reportedStatus })}\n`,
            stderr: '',
          };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(liveMgr);

    expect(await liveMgr.inspectBaseVmStatus()).toEqual({
      vmName: 'claudedeck-base',
      vmStatus: 'running',
      limactlPath: managedLimactlPath,
    });
    expect(capturedBin).toBe(managedLimactlPath);
    expect(capturedEnv.PATH).toContain(managedLimaBinDir);
    expect(capturedEnv.HOME).toBe(liveLimaRoot);
    expect(capturedEnv.USER).toBe('claudedeck');

    reportedStatus = 'Stopped';
    expect((await liveMgr.inspectBaseVmStatus()).vmStatus).toBe('stopped');
    expect((await liveMgr.inspectStorageFootprint()).vmStatus).toBe('stopped');

    reportedStatus = null;
    expect((await liveMgr.inspectBaseVmStatus()).vmStatus).toBe('not-created');
  });

  it('prepares Debian 13 base VM via prepareBaseVm (fail-closed without Lima, preview mode, fresh warmup + guest package install, idempotent re-run, and preserving existing mounts without restarting running VM)', async () => {
    // 1. Fails closed when limactl is missing
    const noLimaMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: true,
      limactlBinaryOverride: null,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(noLimaMgr);
    await expect(noLimaMgr.prepareBaseVm()).rejects.toThrow(
      /Cannot prepare Debian 13 base VM because Lima \(limactl\) is not installed/i,
    );

    // 2. Preview mode (autoExecLima: false) when limactl IS available
    const previewMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      autoExecLima: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(previewMgr);
    const previewRes = await previewMgr.prepareBaseVm();
    expect(previewRes).toMatchObject({
      ready: true,
      vmName: 'claudedeck-base',
      vmStatus: 'running',
      guestPackagesReady: true,
      detail: 'Preview mode (autoExecLima disabled): base VM warmup simulated.',
    });

    // 3. Full warmup lifecycle: creates VM -> syncs /opt/claudedeck/guest/* -> comprehensive readiness probe -> runs install-claude-guest.sh -> prunes host Lima download cache
    const warmupLimaRoot = path.join(tempRoot, 'warmup-lima-root');
    const warmupDlCacheDir = path.join(warmupLimaRoot, 'Library', 'Caches', 'lima', 'download');
    await fs.promises.mkdir(warmupDlCacheDir, { recursive: true });
    const cachedImageBlob = path.join(warmupDlCacheDir, 'debian-13-warmup-cached.qcow2');
    await fs.promises.writeFile(cachedImageBlob, Buffer.alloc(4096, 0xab));

    const executedCommands: string[][] = [];
    let vmState: 'missing' | 'Stopped' | 'Running' = 'missing';
    let guestInstalled = false;

    const warmupMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: warmupLimaRoot,
      autoExecLima: true,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        executedCommands.push(argv);

        if (argv[0] === 'list' && argv[1] === '--json') {
          if (vmState === 'missing') {
            return { stdout: '', stderr: '' };
          }
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmState })}\n`,
            stderr: '',
          };
        }
        if (argv[0] === 'start') {
          vmState = 'Running';
          return { stdout: 'started\n', stderr: '' };
        }
        if (
          argv[0] === 'shell' &&
          argv.some(
            (a) =>
              a.includes('command -v Xvnc') &&
              a.includes('command -v nft') &&
              a.includes('/etc/claude-vm/guest-provisioned'),
          )
        ) {
          return { stdout: guestInstalled ? 'READY\n' : 'MISSING\n', stderr: '' };
        }
        if (
          argv[0] === 'shell' &&
          argv.includes('sudo') &&
          argv.includes('/opt/claudedeck/guest/install-claude-guest.sh') &&
          !argv.includes('--compact-caches') &&
          !argv.includes('--ensure-claude-desktop')
        ) {
          guestInstalled = true;
          return { stdout: 'provisioned\n', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(warmupMgr);

    const firstPrep = await warmupMgr.prepareBaseVm({ installGuestPackages: true });
    expect(firstPrep.ready).toBe(true);
    expect(firstPrep.vmStatus).toBe('running');
    expect(firstPrep.guestPackagesReady).toBe(true);

    // Confirm VM start, guest script sync to /opt/claudedeck/guest (0755 root:root), comprehensive probe, installer run, and host download prune occurred
    expect(
      executedCommands.some((cmd) => cmd[0] === 'start' && cmd.includes('--name=claudedeck-base')),
    ).toBe(true);
    expect(
      executedCommands.some(
        (cmd) =>
          cmd[0] === 'copy' &&
          cmd[2] === 'claudedeck-base:/tmp/claudedeck-profile-netns-init.sh' &&
          fs.existsSync(cmd[1]!),
      ),
    ).toBe(true);
    expect(
      executedCommands.some(
        (cmd) =>
          cmd[0] === 'copy' &&
          cmd[2] === 'claudedeck-base:/tmp/claudedeck-install-claude-guest.sh' &&
          fs.existsSync(cmd[1]!),
      ),
    ).toBe(true);
    expect(
      executedCommands.some(
        (cmd) =>
          cmd[0] === 'shell' &&
          cmd.some((a) =>
            a.includes(
              'install -m 0755 -o root -g root /tmp/claudedeck-install-claude-guest.sh /opt/claudedeck/guest/install-claude-guest.sh',
            ),
          ),
      ),
    ).toBe(true);
    expect(
      executedCommands.some(
        (cmd) =>
          cmd[0] === 'shell' &&
          cmd.includes('sudo') &&
          cmd.includes('/opt/claudedeck/guest/install-claude-guest.sh'),
      ),
    ).toBe(true);
    expect(executedCommands.some((cmd) => cmd[0] === 'prune')).toBe(true);
    expect(fs.existsSync(cachedImageBlob)).toBe(false);

    // Seed an existing mount in lima.yaml while VM is Running and re-run prepareBaseVm:
    // MUST NOT stop/restart the running VM, MUST preserve lima.yaml mounts, and MUST skip re-running installer!
    const instanceDir = path.join(warmupLimaRoot, 'lima', 'claudedeck-base');
    await fs.promises.mkdir(instanceDir, { recursive: true });
    const instanceYamlPath = path.join(instanceDir, 'lima.yaml');
    const preservedYaml = [
      'vmType: vz',
      'mounts:',
      `  - location: ${projectDir}`,
      '    mountPoint: /var/lib/claudedeck/mounts/existing/proj',
      '    writable: true',
      '',
    ].join('\n');
    await fs.promises.writeFile(instanceYamlPath, preservedYaml, 'utf8');

    executedCommands.length = 0;
    const secondPrep = await warmupMgr.prepareBaseVm();
    expect(secondPrep.ready).toBe(true);
    expect(secondPrep.guestPackagesReady).toBe(true);
    expect(executedCommands.some((cmd) => cmd[0] === 'stop')).toBe(false);
    expect(executedCommands.some((cmd) => cmd[0] === 'start')).toBe(false);
    expect(
      executedCommands.some(
        (cmd) =>
          cmd[0] === 'shell' &&
          cmd.includes('sudo') &&
          cmd.includes('/opt/claudedeck/guest/install-claude-guest.sh'),
      ),
    ).toBe(false);
    expect(await fs.promises.readFile(instanceYamlPath, 'utf8')).toBe(preservedYaml);

    // Verify installGuestPackages: false boots a Stopped VM and syncs /opt/claudedeck/guest/* without running guest package probes/installs
    vmState = 'Stopped';
    executedCommands.length = 0;
    const noPkgPrep = await warmupMgr.prepareBaseVm({ installGuestPackages: false });
    expect(noPkgPrep.ready).toBe(true);
    expect(noPkgPrep.vmStatus).toBe('running');
    expect(noPkgPrep.guestPackagesReady).toBe(false);
    expect(executedCommands.some((cmd) => cmd[0] === 'start')).toBe(true);
    expect(
      executedCommands.some((cmd) => cmd.some((a) => a.includes('command -v Xvnc'))),
    ).toBe(false);
    expect(
      executedCommands.some((cmd) =>
        cmd.includes('/opt/claudedeck/guest/install-claude-guest.sh'),
      ),
    ).toBe(false);
  });

  it('resolves .asar-safe guestScriptsDir (preferring explicit non-asar -> process.resourcesPath/guest -> repo fallback) and stops idle base VM via stopBaseVmIfIdle', async () => {
    const customResourcesDir = path.join(tempRoot, 'packaged-resources');
    const customResourcesGuestDir = path.join(customResourcesDir, 'guest');
    await fs.promises.mkdir(customResourcesGuestDir, { recursive: true });
    await fs.promises.writeFile(
      path.join(customResourcesGuestDir, 'profile-netns-init.sh'),
      '#!/bin/bash\n',
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(customResourcesGuestDir, 'install-claude-guest.sh'),
      '#!/bin/bash\n',
      { mode: 0o755 },
    );

    const explicitGuestDir = path.join(tempRoot, 'explicit-guest');
    await fs.promises.mkdir(explicitGuestDir, { recursive: true });
    await fs.promises.writeFile(
      path.join(explicitGuestDir, 'profile-netns-init.sh'),
      '#!/bin/bash\n',
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(explicitGuestDir, 'install-claude-guest.sh'),
      '#!/bin/bash\n',
      { mode: 0o755 },
    );

    const procWithRes = process as NodeJS.Process & { resourcesPath?: string };
    const hadResourcesPath = Object.prototype.hasOwnProperty.call(procWithRes, 'resourcesPath');
    const prevResourcesPath = procWithRes.resourcesPath;

    try {
      procWithRes.resourcesPath = customResourcesDir;

      // 1. Explicit non-.asar guestScriptsDir wins over process.resourcesPath/guest
      const explicitMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        guestScriptsDir: explicitGuestDir,
        verifyEgress: async () => createVerifiedEgress(),
      });
      expect(explicitMgr.resolveHostGuestScriptsDir()).toBe(path.resolve(explicitGuestDir));

      // 2. .asar path in guestScriptsDir is rejected -> falls back to process.resourcesPath/guest BEFORE import.meta.url!
      const asarMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        guestScriptsDir: path.join(customResourcesDir, 'app.asar', 'guest'),
        verifyEgress: async () => createVerifiedEgress(),
      });
      expect(asarMgr.resolveHostGuestScriptsDir()).toBe(path.resolve(customResourcesGuestDir));

      // 3. Without guestScriptsDir or process.resourcesPath, falls back to repo guest/ via import.meta.url
      delete procWithRes.resourcesPath;
      const repoFallbackMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        verifyEgress: async () => createVerifiedEgress(),
      });
      expect(repoFallbackMgr.resolveHostGuestScriptsDir()).toBe(
        path.resolve(__dirname, '../../../guest'),
      );
    } finally {
      if (hadResourcesPath) {
        procWithRes.resourcesPath = prevResourcesPath;
      } else {
        delete procWithRes.resourcesPath;
      }
    }

    // 4. Verify stopBaseVmIfIdle stops Running claudedeck-base ONLY when zero profile runtimes are active
    let vmState: 'Running' | 'Stopped' = 'Running';
    const stopCalls: string[][] = [];
    const idleLimaRoot = path.join(tempRoot, 'idle-stop-lima-root');
    const idleMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: idleLimaRoot,
      autoExecLima: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: vmState })}\n`,
            stderr: '',
          };
        }
        if (argv[0] === 'stop') {
          stopCalls.push(argv);
          vmState = 'Stopped';
          return { stdout: 'stopped\n', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(idleMgr);

    // While a profile runtime is running -> stopBaseVmIfIdle returns false without stopping claudedeck-base!
    const activeProfile = createValidTestProfile({ runtimeMode: 'preview-sandbox' });
    await idleMgr.start(activeProfile);
    expect(await idleMgr.stopBaseVmIfIdle()).toBe(false);
    expect(stopCalls).toHaveLength(0);
    expect(vmState).toBe('Running');

    // Once profile runtime is stopped -> stopBaseVmIfIdle stops claudedeck-base and returns true!
    await idleMgr.stop(activeProfile.id);
    expect(await idleMgr.stopBaseVmIfIdle()).toBe(true);
    expect(stopCalls).toEqual([['stop', 'claudedeck-base']]);
    expect(vmState).toBe('Stopped');

    // Subsequent call when already Stopped returns false without invoking stop again
    expect(await idleMgr.stopBaseVmIfIdle()).toBe(false);
    expect(stopCalls).toHaveLength(1);
  });
});
