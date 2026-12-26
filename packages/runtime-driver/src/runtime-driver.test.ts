import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import vm from 'node:vm';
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
  GUEST_PTY_RELAY_PYTHON_SCRIPT,
  PreflightGateError,
  ProfileRuntimeManager,
  RuntimeManager,
  buildGuestOAuthDeliverLimaCommand,
  buildGuestPtyRelayLimaCommand,
  deriveProfileNetworkAllocation,
  detectHostRuntimeCapabilities,
  detectLimactlBinary,
  materializeProfileBundle,
  renderFailClosedNftables,
  runProfilePreflightGate,
  type GuestOpenUrlEvent,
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

  describe('guest security policy', () => {
    const guestDir = path.resolve(__dirname, '../../../guest');
    const initPath = path.join(guestDir, 'profile-netns-init.sh');
    const init = fs.readFileSync(initPath, 'utf8').replaceAll('\r\n', '\n');
    const installer = fs.readFileSync(path.join(guestDir, 'install-claude-guest.sh'), 'utf8');
    const posix = it.skipIf(process.platform === 'win32');

    function payload(marker: string) {
      const body = init.split(`<<'${marker}'\n`)[1]?.split(`\n${marker}\n`)[0];
      expect(body, marker).toBeTruthy();
      return body!;
    }

    it('uses a single root-owned Desktop executable for startup and validated URI delivery', () => {
      const helper = payload('DESKTOP_EXEC_EOF');
      expect(helper).not.toMatch(/--(?:proxy-server|user-data-dir|use-mock-keychain|password-store)/);
      expect(helper).toContain('unset ELECTRON_RUN_AS_NODE');
      expect(init).not.toMatch(/(?:^|\s)claude-desktop\s+--/m);
      expect(init).toContain('nohup "${DESKTOP_EXEC}" "\\${TARGET_URI}"');
      expect(payload('LAUNCHER_EOF')).toContain('"${DESKTOP_EXEC}" &');
      expect(init).toContain('chmod 0755 "${DESKTOP_EXEC}"');
      expect(installer).toContain('dpkg-query -L claude-desktop');
      expect(installer).toContain('os.fchown(fd, 0, 0)');
      expect(installer).toContain('os.fchmod(fd, 0o4755)');
      expect(installer).toContain('os.O_NOFOLLOW');
      expect(installer.match(/^  +ensure_desktop_sandbox$/gm)).toHaveLength(3);
    });

    posix('probes user namespaces as the launch user and keeps the URI a single argument', async () => {
      const exec = payload('DESKTOP_EXEC_EOF');
      const uri = 'claude://callback?a=1&b=2';
      const run = async (userns: boolean, allow: boolean, gpu: boolean, scale: number, suid = false, arg = uri) => {
        const { stdout } = await execFileAsync('bash', ['-c', `
          unshare() { [[ "$*" = "-Ur true" ]] && return ${userns ? 0 : 1}; return 1; }
          test_sandbox() { return ${suid ? 0 : 1}; }
          claude-desktop() { [[ -z "\${ELECTRON_RUN_AS_NODE+x}" ]] || exit 9; printf '%s\\n' "$@"; }
          ${exec.replace('exec claude-desktop', 'claude-desktop')
            .replace(/valid_suid_sandbox\(\) \{[\s\S]*?\n\}/, 'valid_suid_sandbox() { test_sandbox; }')}
        `, 'desktop', arg], { env: {
          PATH: '/usr/bin:/bin', ELECTRON_RUN_AS_NODE: '1',
          CLAUDE_DESKTOP_ALLOW_NO_SANDBOX: allow ? '1' : '0',
          CLAUDE_DESKTOP_DISABLE_GPU: gpu ? '1' : '0', SCREEN_SCALE: String(scale),
        } });
        return stdout.trimEnd().split('\n').filter((arg) => arg !== '--disable-dev-shm-usage');
      };
      expect(await run(true, false, false, 1)).toEqual([uri]);
      expect(await run(false, false, false, 1, true)).toEqual([uri]);
      expect(await run(false, false, false, 1)).toEqual(['--no-sandbox', uri]);
      expect(await run(true, true, true, 2)).toEqual([
        '--no-sandbox', '--disable-gpu', '--force-device-scale-factor=2', uri,
      ]);
      await expect(run(true, false, false, 1, false, '--proxy-server=invalid')).rejects.toMatchObject({ code: 2 });
    });

    posix('only grants setuid to an unchanged, single-link package helper', async () => {
      const body = installer.split("<<'SANDBOX_EOF'\n")[1]?.split('\nSANDBOX_EOF')[0];
      expect(body).toBeTruthy();
      const candidate = path.join(tempRoot, 'chrome-sandbox');
      fs.writeFileSync(candidate, 'fixture');
      const harness = `
import hashlib, os, pathlib, stat, sys, types
from unittest.mock import patch
path = pathlib.Path(sys.argv[1])
trusted = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
digest = hashlib.md5(b"fixture").hexdigest()
sums = f"{digest}  {path.relative_to('/')}\\n"
for links, mode, manifest, ok in [(1, 0o755, sums, True), (2, 0o755, sums, False),
                                  (1, 0o777, sums, False), (1, 0o755, "", False)]:
    info = types.SimpleNamespace(st_uid=0, st_gid=0, st_nlink=links, st_mode=stat.S_IFREG | mode)
    with patch.object(pathlib.Path, "lstat", return_value=trusted), patch("os.fstat", return_value=info), \\
         patch("subprocess.check_output", return_value=manifest), patch("os.fchown") as owner, patch("os.fchmod") as chmod:
        try:
            exec(${JSON.stringify(body)})
        except SystemExit as exc:
            assert exc.code and not ok
        assert owner.called == chmod.called == ok
        if ok:
            owner.assert_called_once_with(fd, 0, 0)
            chmod.assert_called_once_with(fd, 0o4755)
`;
      await execFileAsync('python3', ['-I', '-c', harness, candidate]);
      expect(fs.statSync(candidate).mode & 0o4000).toBe(0);
    });

    it('bridges a private VNC directory across mount namespaces and confines TCP to legacy Xvnc', () => {
      expect(init).toContain('mount --bind "${VNC_SHARED_DIR}" "${SESSION_RUN_DIR}/vnc"');
      expect(init).toContain('-rfbunixpath "${VNC_UNIX_SOCK}" -rfbunixmode 0600 -rfbport -1');
      expect(init).toContain('-interface "${GUEST_IP}" -rfbport "${VNC_PORT}"');
      expect(init).toContain('UNIX-CONNECT:${VNC_UNIX_SOCK}');
      expect(init).toContain('TCP-LISTEN:${VNC_PORT},bind=127.0.0.1,reuseaddr,fork');
      expect(init).toContain('rm -f -- "${VNC_UNIX_SOCK}"');
      expect(init).not.toContain('wait_for_x11_socket "${VNC_DISPLAY}" || true');
      expect(init).toContain('-S "${VNC_UNIX_SOCK}"');
      const teardown = fs.readFileSync(path.join(__dirname, 'platform-drivers.ts'), 'utf8');
      expect(teardown).toContain('UNIX-CONNECT:/run/claudedeck/${PROFILE_ID}/vnc/xvnc.sock');
    });

    posix('accepts split RFB banners over AF_UNIX and rejects truncated or invalid data', async () => {
      const check = payload('RFB_PROBE_EOF');
      const harness = `
import socket, sys, threading, time
from unittest.mock import patch

response = sys.argv[1].encode()
left, right = socket.socketpair(socket.AF_UNIX)
def send_banner():
    with right:
        right.sendall(b"RFB ")
        time.sleep(0.01)
        right.sendall(response)
threading.Thread(target=send_banner).start()
with left, patch.object(socket.socket, "connect") as connect, patch.object(socket, "socket", return_value=left):
    sys.argv = ["probe", "/private/rfb", "", "0"]
    try:
        exec(${JSON.stringify(check)})
    finally:
        connect.assert_called_once_with("/private/rfb")
`;
      const probe = (response: string) => execFileAsync('python3', ['-I', '-c', harness, response]);
      await expect(probe('003.008\n')).resolves.toMatchObject({ stderr: '' });
      await expect(probe('bad.bad\n')).rejects.toMatchObject({ code: 1, stderr: '' });
      await expect(probe('003.')).rejects.toMatchObject({ code: 1, stderr: '' });
    });

    posix('selects the Xvnc transport from its help and fails closed on an unknown probe', async () => {
      const policy = init.slice(init.indexOf('HAS_XVNC=0'), init.indexOf('ip netns add "${NETNS_NAME}"'));
      const probe = (help: string) => execFileAsync('bash', ['-c', `
        set -euo pipefail
        Xvnc() { echo "$1 $HELP" >&2; return 1; }
        socat() { :; }
        install() { :; }
        ${policy}
        echo "$VNC_USE_UNIX"
      `], { env: { HELP: help, PATH: '/usr/bin:/bin', WORKSPACE_USER: 'dev', VNC_SHARED_DIR: tempRoot } });
      await expect(probe('-rfbunixpath path -rfbport port')).resolves.toMatchObject({ stdout: '1\n' });
      await expect(probe('rfbUnixPath   - socket')).resolves.toMatchObject({ stdout: '1\n' });
      await expect(probe('-rfbport port')).resolves.toMatchObject({ stdout: '0\n' });
      await expect(probe('unavailable')).rejects.toMatchObject({ code: 1 });
    });

    it('restricts DMI serials and UUIDs to root and rejects writable bind mounts', () => {
      expect(init).toContain('product_serial|product_uuid|board_serial|chassis_serial)');
      expect(init).toContain('mount -o remount,ro,bind "${dmi_target}"');
      expect(init).not.toMatch(/mount -o remount,ro,bind .*dmi_target.*\|\| true/);
      expect(init).toContain('! -L "${dmi_target}"');
    });

    posix('writes only loopback hosts entries and rejects failed hosts isolation', async () => {
      const command = init.split('\n').find((line) => line.endsWith('> "${ETC_OVERLAY_DIR}/hosts"'))!;
      await execFileAsync('bash', ['-c', command], {
        env: { ETC_OVERLAY_DIR: tempRoot, GUEST_HOSTNAME: 'dev-box' },
      });
      expect(fs.readFileSync(path.join(tempRoot, 'hosts'), 'utf8')).toBe(
        '127.0.0.1 localhost\n127.0.1.1 dev-box\n::1 localhost ip6-localhost ip6-loopback\n',
      );
      expect(init).toContain('cmp -s "${ETC_OVERLAY_DIR}/hosts" /etc/hosts');
    });

    it('derives reproducible local Git defaults that differ even across copied workspaces', async () => {
      const profile = createValidTestProfile();
      const geo = resolveAlignedGeoLocale({ timezone: 'America/New_York', countryCode: 'US' }, 'en_US');
      const gitDefaults = async (p: Profile) => {
        const bundle = await materializeProfileBundle(workRootDir, p, geo, {}, { hostHomeDir: fakeHomeDir });
        const env = fs.readFileSync(bundle.bootstrapEnvPath, 'utf8');
        const name = env.match(/^GUEST_GIT_USER_NAME=(.+)$/m)?.[1];
        const email = env.match(/^GUEST_GIT_USER_EMAIL=(.+)$/m)?.[1];
        expect(name).toMatch(/^Workspace [a-f0-9]{16}$/);
        expect(email).toMatch(/^dev_alex\.[a-f0-9]{16}@users\.noreply\.local$/);
        expect(email).not.toContain(p.fingerprint.machineId);
        return { name, email };
      };
      const first = await gitDefaults(profile);
      expect(await gitDefaults(profile)).toEqual(first);
      expect(await gitDefaults({ ...profile, id: crypto.randomUUID() })).not.toEqual(first);
      expect(await gitDefaults({ ...profile, fingerprint: { ...profile.fingerprint, machineId: 'b'.repeat(32) } })).not.toEqual(first);
      if (process.platform !== 'win32') {
        const envFile = path.join(workRootDir, 'runtimes', profile.id, 'bootstrap.env');
        const valid = fs.readFileSync(envFile, 'utf8');
        for (const bad of ['GUEST_GIT_USER_NAME=$(id)', 'GUEST_GIT_USER_EMAIL=a@b;id', 'GUEST_GIT_USER_NAME=bad\tname']) {
          fs.writeFileSync(envFile, valid + bad + '\n');
          await expect(execFileAsync('bash', [initPath, '--env-file', envFile])).rejects.toMatchObject({ code: 2 });
        }
      }
    });

    posix('creates a private Git config once without following home or config symlinks', async () => {
      const seed = payload('GIT_CONFIG_EOF');
      const config = path.join(fakeHomeDir, '.gitconfig');
      const apply = (home = fakeHomeDir) => execFileAsync('python3', [
        '-I', '-c', seed, home, 'Workspace abcdef1234567890', 'dev.abcdef1234567890@users.noreply.local',
      ]);
      await apply();
      expect(fs.statSync(config).mode & 0o777).toBe(0o600);
      expect(fs.statSync(config).uid).toBe(process.getuid!());
      expect(fs.readFileSync(config, 'utf8')).toContain('email = dev.abcdef1234567890@users.noreply.local');
      fs.writeFileSync(config, 'custom');
      await apply();
      expect(fs.readFileSync(config, 'utf8')).toBe('custom');
      fs.unlinkSync(config);
      const target = path.join(tempRoot, 'outside');
      fs.symlinkSync(target, config);
      await apply();
      expect(fs.existsSync(target)).toBe(false);
      expect(fs.lstatSync(config).isSymbolicLink()).toBe(true);
      const linked = path.join(tempRoot, 'linked');
      fs.symlinkSync(projectDir, linked);
      await expect(apply(linked)).rejects.toThrow();
      expect(fs.existsSync(path.join(projectDir, '.gitconfig'))).toBe(false);
    });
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
    expect(initScriptContent.match(/-interface "\$\{GUEST_IP\}"/g)?.length).toBe(1);
    expect(initScriptContent).not.toMatch(/\s-localhost\b/);
    expect(initScriptContent).toContain('GUEST_IP="${GUEST_IP}"');
    expect(initScriptContent).toContain('-rfbauth "${WS_VNC_PASS}"');
    expect(initScriptContent).not.toContain('-rfbauth "${BR_VNC_PASS}"');
    expect(initScriptContent).not.toContain('xvnc-br.log');
    expect(initScriptContent).not.toContain('chromium-br.log');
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
            const transport = profId === vmProfile1.id ? 'unix' : 'tcp';
            return { stdout: `namespace started\nXVNC_TRANSPORT=${transport}\n`, stderr: '' };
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
      expect(manager.getGuestVncTransport(vmProfile1.id)).toBe('unix');
      const manifest1 = await fs.promises.readFile(
        path.join(info1.bundleDir!, 'mounts.manifest'),
        'utf8',
      );
      expect(manifest1).toBe('alpha-svc\trw\n');

      // 2. Start vmProfile2 (with readOnly mountB) while vmProfile1 is RUNNING:
      //    Must reuse shared VirtioFS mount in lima.yaml and NEVER invoke `limactl stop`!
      const info2 = await manager.start(vmProfile2);
      expect(info2.status).toBe('running');
      expect(manager.getGuestVncTransport(vmProfile2.id)).toBe('tcp');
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
    expect(executedCommands.some((cmd) => cmd.some((arg) =>
      arg.includes('dpkg-query -L claude-desktop') && arg.includes('READY_NEEDS_DESKTOP'),
    ))).toBe(true);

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

  it('materializes SMBIOS dmi-id/* and deterministic MV3 MAIN-world chromium-ext/*, enforces -AcceptSetDesktopSize=1 only on :2, WebGL policy gating, and live :2 RandR clamping in dropFilesToGuestVnc', async () => {
    const profileA = createValidTestProfile({
      fingerprint: {
        ...createValidTestProfile().fingerprint,
        machineId: '11223344556677889900aabbccddeeff',
        hardwareUuid: '123e4567-e89b-12d3-a456-426614174000',
        smbios: {
          vendor: 'LENOVO',
          productModel: 'ThinkStation P3 Tower',
          systemSerial: 'SN9988776655',
          boardSerial: 'MB1HF39B01AB',
          chassisSerial: 'CH9988776655',
        },
        browserPolicy: {
          webgl: 'native',
          canvas: 'block-readback',
          graphicsBackend: 'angle-opengl',
          extensionName: 'Display Metrics Shield',
          extensionId: 'abcdefghijklmnopabcdefghijklmnop',
        },
      },
    });
    const profileB = createValidTestProfile({
      fingerprint: {
        ...profileA.fingerprint,
        machineId: 'ffeeddccbbaa00998877665544332211',
        browserPolicy: {
          ...profileA.fingerprint.browserPolicy,
          canvas: 'native',
        },
      },
    });

    const alignedGeo = resolveAlignedGeoLocale(
      { timezone: 'America/New_York', countryCode: 'US' },
      'en_US',
    );
    const bundleA1 = await materializeProfileBundle(workRootDir, profileA, alignedGeo, {}, {
      hostHomeDir: fakeHomeDir,
    });
    const bundleA2 = await materializeProfileBundle(workRootDir, profileA, alignedGeo, {}, {
      hostHomeDir: fakeHomeDir,
    });
    const bundleB = await materializeProfileBundle(workRootDir, profileB, alignedGeo, {}, {
      hostHomeDir: fakeHomeDir,
    });

    // 1. Verify dmi-id/* single-line SMBIOS + hardwareUuid mapping
    const readDmi = (file: string) =>
      fs.readFileSync(path.join(bundleA1.dmiIdDir, file), 'utf8');
    expect(readDmi('sys_vendor')).toBe('LENOVO\n');
    expect(readDmi('board_vendor')).toBe('LENOVO\n');
    expect(readDmi('chassis_vendor')).toBe('LENOVO\n');
    expect(readDmi('product_name')).toBe('ThinkStation P3 Tower\n');
    expect(readDmi('board_name')).toBe('ThinkStation P3 Tower\n');
    expect(readDmi('product_serial')).toBe('SN9988776655\n');
    expect(readDmi('board_serial')).toBe('MB1HF39B01AB\n');
    expect(readDmi('chassis_serial')).toBe('CH9988776655\n');
    expect(readDmi('product_uuid')).toBe('123e4567-e89b-12d3-a456-426614174000\n');

    const bootEnvText = fs.readFileSync(bundleA1.bootstrapEnvPath, 'utf8');
    expect(bootEnvText).toContain('WEBGL_POLICY=native\n');

    // 2. Verify MV3 manifest.json, managed policy JSON, and deterministic MAIN-world inject-main.js execution
    const managedPolicy = JSON.parse(
      fs.readFileSync(bundleA1.chromiumManagedPolicyPath, 'utf8'),
    ) as Record<string, unknown>;
    expect(managedPolicy.QuicAllowed).toBe(false);
    expect(managedPolicy.WebRtcIPHandling).toBe('disable_non_proxied_udp');
    expect(managedPolicy.DnsOverHttpsMode).toBe('off');

    const manifest = JSON.parse(
      fs.readFileSync(path.join(bundleA1.chromiumExtDir, 'manifest.json'), 'utf8'),
    ) as {
      manifest_version: number;
      name: string;
      description?: string;
      version: string;
      content_scripts: Array<{
        matches: string[];
        js: string[];
        run_at: string;
        all_frames: boolean;
        match_about_blank?: boolean;
        world: string;
      }>;
    };
    expect(manifest).toEqual({
      manifest_version: 3,
      name: 'Display Metrics Shield',
      description: 'Display Metrics Shield',
      version: '1.0.0',
      content_scripts: [
        {
          matches: ['<all_urls>'],
          js: ['inject-main.js'],
          run_at: 'document_start',
          all_frames: true,
          match_about_blank: true,
          world: 'MAIN',
        },
      ],
    });

    const injectA1 = fs.readFileSync(
      path.join(bundleA1.chromiumExtDir, 'inject-main.js'),
      'utf8',
    );
    const injectA2 = fs.readFileSync(
      path.join(bundleA2.chromiumExtDir, 'inject-main.js'),
      'utf8',
    );
    const injectB = fs.readFileSync(
      path.join(bundleB.chromiumExtDir, 'inject-main.js'),
      'utf8',
    );
    expect(injectA1).toBe(injectA2);
    expect(injectA1).not.toBe(injectB);
    // Wave 1C cross-realm WeakMap probe uses Symbol.for locally without ever attaching Symbol properties onto window/globalThis
    expect(injectA1).not.toMatch(/(?:window|globalThis|self|g|G)\s*\[\s*(?:Symbol\.for|SHARED_SYM|CD_WM_SYM)[^\]]*\]\s*=/);
    expect(injectB).not.toMatch(/(?:window|globalThis|self|g|G)\s*\[\s*(?:Symbol\.for|SHARED_SYM|CD_WM_SYM)[^\]]*\]\s*=/);

    // Execute inject-main.js inside an isolated VM sandbox and verify runtime overrides
    class FakeDOMRect {
      public x: number;
      public y: number;
      public width: number;
      public height: number;
      constructor(x = 0, y = 0, width = 0, height = 0) {
        this.x = x;
        this.y = y;
        this.width = width;
        this.height = height;
      }
    }
    const navProto: Record<string, unknown> = {};
    function FakeNavigator() {}
    FakeNavigator.prototype = navProto;

    const fontProto = {
      check: (_font: string) => true,
    };
    function FakeFontFaceSet() {}
    FakeFontFaceSet.prototype = fontProto;

    const elemProto = {
      getBoundingClientRect: () => new FakeDOMRect(10, 20, 200, 50),
      getClientRects: () => [new FakeDOMRect(10, 20, 200, 50)],
    };
    function FakeElement() {}
    FakeElement.prototype = elemProto;

    const ctx2dProto = {
      getImageData: () => ({
        width: 8,
        height: 8,
        data: new Uint8ClampedArray(8 * 8 * 4).fill(120),
      }),
      measureText: (txt: string) => ({ width: txt.length * 10 }),
    };
    function FakeCanvas2D() {}
    FakeCanvas2D.prototype = ctx2dProto;

    const audioProto = {
      getChannelData: function (this: { _buf: Float32Array }) {
        return this._buf;
      },
    };
    function FakeAudioBuffer() {}
    FakeAudioBuffer.prototype = audioProto;

    const sandbox: Record<string, unknown> = {
      Navigator: FakeNavigator,
      Intl: { DateTimeFormat: Intl.DateTimeFormat },
      FontFaceSet: FakeFontFaceSet,
      Element: FakeElement,
      DOMRect: FakeDOMRect,
      CanvasRenderingContext2D: FakeCanvas2D,
      AudioBuffer: FakeAudioBuffer,
    };
    sandbox.globalThis = sandbox;
    sandbox.window = sandbox;
    sandbox.self = sandbox;
    vm.runInNewContext(injectA1, sandbox);

    // Zero Symbol / Symbol.for markers on window / globalThis + native-code WeakMap toString cloaking
    expect(vm.runInNewContext('Object.getOwnPropertySymbols(window).length', sandbox)).toBe(0);
    expect(
      vm.runInNewContext('CanvasRenderingContext2D.prototype.getImageData.toString()', sandbox),
    ).toBe('function getImageData() { [native code] }');
    expect(vm.runInNewContext('Function.prototype.toString.toString()', sandbox)).toBe(
      'function toString() { [native code] }',
    );

    const navInst = Object.create(navProto) as {
      hardwareConcurrency: number;
      language: string;
      languages: readonly string[];
    };
    expect([4, 8, 12, 16, 24]).toContain(navInst.hardwareConcurrency);
    expect(navInst.language).toBe('en-US');
    expect(navInst.languages[0]).toBe('en-US');

    const wrappedDTF = (sandbox.Intl as { DateTimeFormat: typeof Intl.DateTimeFormat }).DateTimeFormat;
    expect(new wrappedDTF().resolvedOptions().timeZone).toBe('America/New_York');

    const fontSet = Object.create(fontProto) as { check: (f: string) => boolean };
    expect(fontSet.check('14px "DejaVu Sans"')).toBe(true);
    expect(fontSet.check('14px "Noto Sans CJK SC"')).toBe(true);
    expect(fontSet.check('14px "SF Pro Display"')).toBe(false);
    expect(fontSet.check('14px "Segoe UI"')).toBe(false);

    const elemInst = Object.create(elemProto) as {
      getBoundingClientRect: () => FakeDOMRect;
    };
    const rect1 = elemInst.getBoundingClientRect();
    const rect2 = elemInst.getBoundingClientRect();
    expect(rect1.width).toBe(rect2.width);
    expect(rect1.width).not.toBe(200);
    expect(Math.abs(rect1.width - 200)).toBeLessThan(0.005);

    // profileA uses canvas: 'block-readback' -> readback pixels are strictly zeroed
    const ctxInst = Object.create(ctx2dProto) as {
      getImageData: () => { data: Uint8ClampedArray };
      measureText: (t: string) => { width: number };
    };
    const imgDataBlocked = ctxInst.getImageData().data;
    expect(Array.from(imgDataBlocked).every((v) => v === 0)).toBe(true);
    expect(ctxInst.measureText('hello').width).not.toBe(50);

    // profileB uses canvas: 'native' -> edge-safe deterministic micro-noise (solid fills untouched, color edges perturbed) & zero window Symbols
    const makeEdgedCanvasPixels = (): Uint8ClampedArray => {
      const buf = new Uint8ClampedArray(8 * 8 * 4).fill(120);
      for (let y = 2; y < 6; y += 1) {
        for (let x = 2; x < 6; x += 1) {
          const idx = (y * 8 + x) * 4;
          buf[idx] = 200;
          buf[idx + 1] = 80;
          buf[idx + 2] = 40;
          buf[idx + 3] = 255;
        }
      }
      return buf;
    };
    const nativeCtx2dProto = {
      getImageData: () => ({
        width: 8,
        height: 8,
        data: makeEdgedCanvasPixels(),
      }),
      measureText: (txt: string) => ({ width: txt.length * 10 }),
    };
    function FakeNativeCanvas2D() {}
    FakeNativeCanvas2D.prototype = nativeCtx2dProto;
    const sandboxNative: Record<string, unknown> = {
      CanvasRenderingContext2D: FakeNativeCanvas2D,
    };
    sandboxNative.globalThis = sandboxNative;
    sandboxNative.window = sandboxNative;
    sandboxNative.self = sandboxNative;
    vm.runInNewContext(injectB, sandboxNative);
    expect(
      vm.runInNewContext('Object.getOwnPropertySymbols(window).length', sandboxNative),
    ).toBe(0);
    const nativeCtxInst = Object.create(nativeCtx2dProto) as {
      getImageData: () => { data: Uint8ClampedArray };
    };
    const baselineNative = Array.from(makeEdgedCanvasPixels());
    const imgDataNative1 = Array.from(nativeCtxInst.getImageData().data);
    const imgDataNative2 = Array.from(nativeCtxInst.getImageData().data);
    expect(imgDataNative1).toEqual(imgDataNative2);
    expect(imgDataNative1.some((v, idx) => v !== baselineNative[idx])).toBe(true);
    expect(imgDataNative1.some((v) => v !== 0)).toBe(true);

    const chBuf = new Float32Array(128).fill(0.25);
    const audioInst = Object.assign(Object.create(audioProto), { _buf: chBuf }) as {
      getChannelData: (c: number) => Float32Array;
    };
    const afterOnce = Float32Array.from(audioInst.getChannelData(0));
    const afterTwice = Float32Array.from(audioInst.getChannelData(0));
    expect(Array.from(afterOnce)).toEqual(Array.from(afterTwice));
    expect(Array.from(afterOnce).some((v) => v !== 0.25)).toBe(true);

    // 3. Verify guest/profile-netns-init.sh DMI bind-mount, 0555 chromium-ext, managed policy, WebGL policy, :2 AcceptSetDesktopSize=1, and dead 9229 watcher/rule removal
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const installScriptPath = path.resolve(__dirname, '../../../guest/install-claude-guest.sh');
    if (process.platform !== 'win32') {
      const [initSyn, installSyn] = await Promise.all([
        execFileAsync('bash', ['-n', initScriptPath]),
        execFileAsync('bash', ['-n', installScriptPath]),
      ]);
      expect(initSyn.stderr).toBe('');
      expect(installSyn.stderr).toBe('');
    }

    const initContent = await fs.promises.readFile(initScriptPath, 'utf8');
    expect(initContent.match(/-AcceptSetDesktopSize=1/g)?.length).toBe(1);
    expect(initContent).toContain('Xvnc "${VNC_DISPLAY}"');
    expect(initContent).not.toContain('-AcceptSetDesktopSize=0');
    expect(initContent).toContain('install -m 0400 -o root -g root "${dmi_entry}" "${DMI_SESSION_DIR}/${dmi_leaf}"');
    expect(initContent).toContain('install -m 0444 -o root -g root "${dmi_entry}" "${DMI_SESSION_DIR}/${dmi_leaf}"');
    expect(initContent).toContain('mount -o remount,ro,bind "${dmi_target}"');
    expect(initContent).toContain('/sys/devices/virtual/dmi/id');
    expect(initContent).toContain('chmod 0555 "${SESSION_CHROMIUM_EXT_DIR}"');
    expect(initContent).toContain('--load-extension=${SESSION_CHROMIUM_EXT_DIR}');
    expect(initContent).toContain('/etc/chromium/policies/managed/claudedeck.json');
    expect(initContent).toContain(
      '"--enable-webgl" "--ignore-gpu-blocklist" "--use-gl=angle" "--use-angle=swiftshader"',
    );
    // Official Linux claude-desktop rejects --remote-debugging-* / --proxy-server CLI flags; ensure they are absent
    // while GTK_USE_PORTAL="0" bypasses xdg-desktop-portal AppChooser and routes external links straight to hijacked xdg-open
    expect(initContent).not.toContain('--remote-debugging-port');
    expect(initContent).not.toContain('--remote-debugging-address');
    expect(initContent).toContain('GTK_USE_PORTAL="0"');
    expect(initContent).toContain('${XDG_RUNTIME_DIR}/bus-address');
    // P0-4: Dead port 9229 nftables skuid guard and dead claude-stream-watcher.py polling loop are removed
    expect(initContent).not.toContain('oifname "lo" tcp dport 9229');
    expect(initContent).not.toContain('claudedeck_cdp_guard');
    expect(initContent).not.toContain('claude-stream-watcher.py');
    expect(initContent).not.toContain('http://127.0.0.1:9229/json');

    // 4. Verify dropFilesToGuestVnc passes raw coordinates + fallback display dims and clamps against live :2 xwininfo geometry
    const portRes = await reserveDistinctFreeMixedPorts(1, 225);
    const dropMixedPort = portRes.mixedPorts[0]!;
    const vncPort = deriveProfileNetworkAllocation(dropMixedPort).workspaceVncPort;
    const dropProfile = createValidTestProfile({
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-drop-resize',
        expectedCountryCode: 'US',
        dedicatedMixedPort: dropMixedPort,
        dedicatedDnsPort: dropMixedPort + 1000,
      },
    });
    const hostDropFile = path.join(projectDir, 'report.txt');
    await fs.promises.writeFile(hostDropFile, 'hello-drop\n', 'utf8');

    let capturedDropArgs: string[] = [];
    const simSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simSockets.add(sock);
      sock.on('close', () => simSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbBound = false;

    try {
      const limaRoot = path.join(tempRoot, 'drop-resize-lima');
      const mgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: limaRoot,
        autoExecLima: true,
        enableWsVncBridge: false,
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
          if (argv.some((a) => a.includes('READY_NEEDS_COMPACT'))) {
            return { stdout: 'READY\n', stderr: '' };
          }
          if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
            await portRes.releaseAll();
            if (!simRfbBound) {
              await new Promise<void>((resolve) => simRfb.listen(vncPort, '127.0.0.1', () => resolve()));
              simRfbBound = true;
            }
            return { stdout: 'started\n', stderr: '' };
          }
          if (argv.some((a) => a.includes('workspace.vncsecret'))) {
            return { stdout: 'DropSec1\n', stderr: '' };
          }
          if (argv.some((a) => a.includes('xwininfo -root'))) {
            capturedDropArgs = argv;
            return { stdout: 'CLAUDEDECK_DROP_GEOMETRY=2560x1440\nCLAUDEDECK_DROP_COORDS=2350,1300\nCLAUDEDECK_DROP_METHOD=xdnd\n', stderr: '' };
          }
          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(mgr);

      await portRes.releaseAll();
      await mgr.start(dropProfile);
      const dropRes = await mgr.dropFilesToGuestVnc(dropProfile, {
        profileId: dropProfile.id,
        dropX: 2350,
        dropY: 1300,
        files: [{ name: 'report.txt', hostPath: hostDropFile }],
      });
      expect(dropRes.ok).toBe(true);
      expect(dropRes.method).toBe('xdnd');
      const dashIdx = capturedDropArgs.lastIndexOf('--');
      const scriptArgv = capturedDropArgs.slice(dashIdx + 1);
      // Verify raw 2350,1300 was NOT pre-clamped down to 1908,1068 on host before live :2 xwininfo check!
      expect(scriptArgv[3]).toBe('2350');
      expect(scriptArgv[4]).toBe('1300');
      expect(scriptArgv[5]).toBe('1920');
      expect(scriptArgv[6]).toBe('1080');
      await mgr.stop(dropProfile.id);
    } finally {
      await portRes.releaseAll();
      for (const s of simSockets) s.destroy();
      if (simRfbBound) {
        await new Promise<void>((resolve) => simRfb.close(() => resolve()));
      }
    }
  });

  it('polls Claude Desktop JSONL stream events (offsets, partial lines, rotation) and probes non-secret auth telemetry without leaking tokens or cookies', async () => {
    const profile = createValidTestProfile({ runtimeMode: 'preview-sandbox' });
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(mgr);

    // Before ws home exists: stream returns empty & telemetry returns null
    expect(await mgr.pollGuestClaudeStreamEvents(profile)).toEqual({
      events: [],
      nextByteOffset: 0,
    });
    expect(await mgr.probeGuestClaudeAuthTelemetry(profile)).toBeNull();

    const wsHome = path.join(workRootDir, 'runtimes', profile.id, 'homes', 'ws');
    const streamDir = path.join(wsHome, '.cache');
    const streamFile = path.join(streamDir, 'claudedeck-stream.jsonl');
    await fs.promises.mkdir(streamDir, { recursive: true });

    const line1 = `${JSON.stringify({
      turnId: 'turn-chat-1',
      text: 'Hello',
      isFinal: false,
      updatedAt: '2026-12-07T03:00:00Z',
    })}\n`;
    const partialLine2 = '{"turnId":"turn-chat-1","text":"Hello world"';
    await fs.promises.writeFile(streamFile, line1 + partialLine2, 'utf8');

    const poll1 = await mgr.pollGuestClaudeStreamEvents(profile, 0);
    expect(poll1.events).toHaveLength(1);
    expect(poll1.events[0]).toEqual({
      turnId: 'turn-chat-1',
      text: 'Hello',
      isFinal: false,
      updatedAt: '2026-12-07T03:00:00Z',
    });
    expect(poll1.nextByteOffset).toBe(Buffer.byteLength(line1, 'utf8'));

    // Complete partial line 2 -> next poll picks up from poll1.nextByteOffset cleanly
    const completedLine2 = `${partialLine2},"isFinal":true,"updatedAt":"2026-12-07T03:00:02Z"}\n`;
    await fs.promises.writeFile(streamFile, line1 + completedLine2, 'utf8');

    const poll2 = await mgr.pollGuestClaudeStreamEvents(profile, poll1.nextByteOffset);
    expect(poll2.events).toHaveLength(1);
    expect(poll2.events[0]?.text).toBe('Hello world');
    expect(poll2.events[0]?.isFinal).toBe(true);

    // Simulate >2 MiB log rotation (new file smaller than cursorByteOffset) -> resets offset to 0 automatically
    const rotatedLine = `${JSON.stringify({
      turnId: 'turn-chat-2',
      text: 'Fresh after rotation',
      isFinal: true,
      updatedAt: '2026-12-07T03:05:00Z',
    })}\n`;
    await fs.promises.writeFile(streamFile, rotatedLine, 'utf8');
    const pollAfterRotate = await mgr.pollGuestClaudeStreamEvents(profile, 999_999);
    expect(pollAfterRotate.events).toHaveLength(1);
    expect(pollAfterRotate.events[0]?.turnId).toBe('turn-chat-2');

    // Populate .claude/.credentials.json, .claude.json, and .config/Claude/config.json with secret canary strings
    const secretTokenCanary = 'sk-ant-oat01-SUPER_SECRET_TOKEN_DO_NOT_RETURN';
    const secretCookieCanary = 'sessionKey=sk-ant-sid01-SECRET_COOKIE_VALUE';
    await fs.promises.mkdir(path.join(wsHome, '.claude'), { recursive: true });
    await fs.promises.mkdir(path.join(wsHome, '.config', 'Claude'), { recursive: true });
    await fs.promises.writeFile(
      path.join(wsHome, '.claude', '.credentials.json'),
      JSON.stringify({
        claudeAiOauth: {
          accessToken: secretTokenCanary,
          refreshToken: 'rt-secret-refresh',
        },
      }),
      'utf8',
    );
    await fs.promises.writeFile(
      path.join(wsHome, '.claude.json'),
      JSON.stringify({
        oauthAccount: {
          emailAddress: 'alice.dev@example.com',
          subscriptionType: 'max',
          accessToken: secretTokenCanary,
        },
      }),
      'utf8',
    );
    await fs.promises.writeFile(
      path.join(wsHome, '.config', 'Claude', 'config.json'),
      JSON.stringify({
        'oauth:tokenCache': secretCookieCanary,
        sessionAuthenticated: true,
      }),
      'utf8',
    );

    const telemetry = await mgr.probeGuestClaudeAuthTelemetry(profile);
    expect(telemetry).toEqual({
      desktopAuthorized: true,
      codeAuthorized: true,
      email: 'alice.dev@example.com',
      plan: 'max',
    });
    const serializedTelemetry = JSON.stringify(telemetry);
    expect(serializedTelemetry).not.toContain(secretTokenCanary);
    expect(serializedTelemetry).not.toContain(secretCookieCanary);
  });

  it('enforces strict jailed bidirectional file exchange (push, list, pull to .part + SHA-256, rejecting .., NUL, leading /, and symlinks)', async () => {
    const profile = createValidTestProfile({ runtimeMode: 'preview-sandbox' });
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(mgr);

    const srcHostFile = path.join(projectDir, 'artifact.bin');
    const payload = Buffer.from('ClaudeDeck bidirectional jailed outbox payload\n\x00\xff\x42', 'binary');
    const expectedSha256 = crypto.createHash('sha256').update(payload).digest('hex');
    await fs.promises.writeFile(srcHostFile, payload);

    // 1. Push -> List -> Pull round-trip with SHA-256 & clean .part atomic rename
    const pushed = await mgr.pushHostFileToGuest(profile, {
      hostFilePath: srcHostFile,
      root: 'downloads',
      guestFileName: 'exported-artifact.bin',
    });
    expect(pushed).toEqual({
      guestPath: `${profile.fingerprint.guestUsers.workspaceHome}/Downloads/exported-artifact.bin`,
      bytesWritten: payload.byteLength,
    });

    const listed = await mgr.listGuestFiles(profile, { root: 'downloads' });
    expect(listed.root).toBe('downloads');
    expect(listed.entries).toHaveLength(1);
    expect(listed.entries[0]?.name).toBe('exported-artifact.bin');
    expect(listed.entries[0]?.sizeBytes).toBe(payload.byteLength);

    const pullDestDir = path.join(tempRoot, 'pulled-outbox');
    const pullDestFile = path.join(pullDestDir, 'received.bin');
    const pulled = await mgr.pullGuestFileToHost(profile, {
      root: 'downloads',
      relativePath: 'exported-artifact.bin',
      destHostFilePath: pullDestFile,
    });
    expect(pulled).toEqual({
      bytesWritten: payload.byteLength,
      sha256: expectedSha256,
    });
    expect(fs.readFileSync(pullDestFile)).toEqual(payload);
    // Ensure zero leftover .part files remain after atomic rename
    const destDirEntries = await fs.promises.readdir(pullDestDir);
    expect(destDirEntries).toEqual(['received.bin']);

    // 2. Reject invalid non-UUID profile.id, '..', NUL, leading '/', and backslashes
    const badIdProfile = { ...profile, id: 'not-a-uuid' };
    await expect(mgr.listGuestFiles(badIdProfile)).rejects.toThrow(/strict RFC UUID/i);
    await expect(
      mgr.listGuestFiles(profile, { subpath: '../workspace' }),
    ).rejects.toThrow(/traversal/i);
    await expect(
      mgr.pullGuestFileToHost(profile, {
        relativePath: '../.claude/.credentials.json',
        destHostFilePath: path.join(pullDestDir, 'leak.json'),
      }),
    ).rejects.toThrow(/traversal/i);
    await expect(
      mgr.pullGuestFileToHost(profile, {
        relativePath: '/etc/passwd',
        destHostFilePath: path.join(pullDestDir, 'passwd'),
      }),
    ).rejects.toThrow(/must be relative/i);
    await expect(
      mgr.pullGuestFileToHost(profile, {
        relativePath: 'file\0name.txt',
        destHostFilePath: path.join(pullDestDir, 'nul.txt'),
      }),
    ).rejects.toThrow(/NUL/i);

    // 3. Reject symlink escapes inside guest Downloads jail (Node fs.promises lstat + realpath check) & protected ~/.ssh host files
    if (process.platform !== 'win32') {
      const outsideSecret = path.join(tempRoot, 'guest-outside-secret.txt');
      await fs.promises.writeFile(outsideSecret, 'TOP_SECRET_OUTSIDE_JAIL\n', 'utf8');
      const guestDownloadsDir = path.join(
        workRootDir,
        'runtimes',
        profile.id,
        'homes',
        'ws',
        'Downloads',
      );
      await fs.promises.symlink(outsideSecret, path.join(guestDownloadsDir, 'evil-link.txt'));

      // Symlink is omitted from listGuestFiles and rejected fail-closed on pullGuestFileToHost & pushHostFileToGuest!
      const listedWithSymlink = await mgr.listGuestFiles(profile, { root: 'downloads' });
      expect(listedWithSymlink.entries.map((e) => e.name)).toEqual(['exported-artifact.bin']);

      const failedSymlinkDest = path.join(pullDestDir, 'should-not-exist.txt');
      await expect(
        mgr.pullGuestFileToHost(profile, {
          root: 'downloads',
          relativePath: 'evil-link.txt',
          destHostFilePath: failedSymlinkDest,
        }),
      ).rejects.toThrow(/symlink|outside jailRoot/i);
      expect(fs.existsSync(failedSymlinkDest)).toBe(false);

      await expect(
        mgr.pushHostFileToGuest(profile, {
          hostFilePath: srcHostFile,
          root: 'downloads',
          guestFileName: 'evil-link.txt',
        }),
      ).rejects.toThrow(/symlink/i);

      // Symlinked limaHomeDir MUST also fail closed via lstat
      const realLimaTarget = path.join(tempRoot, 'real-lima-target');
      const symlinkLimaRoot = path.join(tempRoot, 'symlink-lima-root');
      await fs.promises.mkdir(realLimaTarget, { recursive: true });
      await fs.promises.symlink(realLimaTarget, symlinkLimaRoot);
      const badLimaMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: symlinkLimaRoot,
        autoExecLima: true,
        limactlBinaryOverride: '/opt/homebrew/bin/limactl',
        verifyEgress: async () => createVerifiedEgress(),
        limaCommandRunner: async () => ({ stdout: '', stderr: '' }),
      });
      activeManagers.push(badLimaMgr);
      await expect(
        badLimaMgr.prepareBaseVm({ installGuestPackages: false }),
      ).rejects.toThrow(/symbolic link/i);
    }

    const sshSecret = path.join(fakeHomeDir, '.ssh', 'id_rsa');
    await fs.promises.writeFile(sshSecret, 'SSH_PRIVATE_KEY\n', 'utf8');
    await expect(
      mgr.pushHostFileToGuest(profile, {
        hostFilePath: sshSecret,
        root: 'workspace',
      }),
    ).rejects.toThrow(/protected host/i);
  });

  it('enforces fail-closed proxy routing on upgradeGuestPackages, queries getGuestPackageInfo, and validates install-claude-guest.sh CLI flags', async () => {
    const installScriptPath = path.resolve(__dirname, '../../../guest/install-claude-guest.sh');

    // 1. Live bash validation of install-claude-guest.sh --proxy-url regex guard & --check-versions JSON output
    if (process.platform !== 'win32') {
      await expect(
        execFileAsync('bash', [
          installScriptPath,
          '--check-versions',
          '--proxy-url',
          'http://127.0.0.1:24100;touch /tmp/pwn',
        ]),
      ).rejects.toMatchObject({ code: 2 });

      const fakeBinsDir = path.join(tempRoot, 'fake-guest-pkg-bins');
      await fs.promises.mkdir(fakeBinsDir, { recursive: true });
      await fs.promises.writeFile(
        path.join(fakeBinsDir, 'dpkg-query'),
        "#!/bin/sh\ncase \"$2\" in *Status-Abbrev*) printf 'ii ' ;; *) printf '0.9.4-1' ;; esac\n",
        { mode: 0o755 },
      );
      await fs.promises.writeFile(
        path.join(fakeBinsDir, 'claude'),
        '#!/bin/sh\necho "1.0.58 (Claude Code)"\n',
        { mode: 0o755 },
      );
      await fs.promises.writeFile(
        path.join(fakeBinsDir, 'npm'),
        '#!/bin/sh\nexit 1\n',
        { mode: 0o755 },
      );

      const { stdout: checkStdout } = await execFileAsync(
        'bash',
        [installScriptPath, '--check-versions'],
        { env: { PATH: `${fakeBinsDir}:/usr/bin:/bin` } },
      );
      expect(JSON.parse(checkStdout.trim())).toEqual({
        claudeDesktopVersion: '0.9.4-1',
        claudeCodeInstalledVersion: '1.0.58',
        claudeCodeLatestVersion: null,
      });
    }

    // 2. ProfileRuntimeManager.upgradeGuestPackages fails closed without proxyUrl or with unsafe proxyUrl
    const recordedCmds: string[][] = [];
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: path.join(tempRoot, 'updater-lima-root'),
      autoExecLima: true,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        recordedCmds.push(argv);
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Running' })}\n`,
            stderr: '',
          };
          }
        if (argv.includes('--check-versions')) {
          const hasProxy = argv.includes('--proxy-url');
          return {
            stdout: `${JSON.stringify({
              claudeDesktopVersion: '0.9.5-1',
              claudeCodeInstalledVersion: hasProxy ? '1.0.55' : '1.0.60',
              claudeCodeLatestVersion: hasProxy ? '1.0.60' : null,
            })}\n`,
            stderr: '',
          };
        }
        return { stdout: 'ok\n', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    await expect(mgr.upgradeGuestPackages({ proxyUrl: '' })).rejects.toThrow(/Fail-closed/i);
    await expect(mgr.upgradeGuestPackages({ proxyUrl: '   ' })).rejects.toThrow(/Fail-closed/i);
    await expect(
      mgr.upgradeGuestPackages({ proxyUrl: 'http://127.0.0.1:24100/$(whoami)' }),
    ).rejects.toThrow(/Invalid proxyUrl/i);

    const pkgInfo = await mgr.getGuestPackageInfo({
      proxyUrl: 'http://192.168.5.2:24100',
      checkRemoteLatest: true,
    });
    expect(pkgInfo).toMatchObject({
      vmStatus: 'running',
      claudeDesktopVersion: '0.9.5-1',
      claudeCodeInstalledVersion: '1.0.55',
      claudeCodeLatestVersion: '1.0.60',
      updateAvailable: true,
    });

    recordedCmds.length = 0;
    const upgraded = await mgr.upgradeGuestPackages({
      proxyUrl: 'http://192.168.5.2:24100',
      proxyExitIp: '198.51.100.42',
      upgradeClaudeDesktop: false,
      upgradeClaudeCode: true,
    });
    expect(upgraded).toMatchObject({
      ok: true,
      proxyUrl: 'http://192.168.5.2:24100',
      proxyExitIp: '198.51.100.42',
      upgradedClaudeDesktop: false,
      upgradedClaudeCode: true,
      claudeDesktopVersion: '0.9.5-1',
      claudeCodeInstalledVersion: '1.0.60',
    });
    expect(
      recordedCmds.some(
        (cmd) =>
          cmd.includes('/opt/claudedeck/guest/install-claude-guest.sh') &&
          cmd.includes('--upgrade-claude') &&
          cmd.includes('--proxy-url') &&
          cmd.includes('http://192.168.5.2:24100') &&
          cmd.includes('--no-desktop') &&
          !cmd.includes('--no-code'),
      ),
    ).toBe(true);
  });

  it('manages stopped-state profile snapshots (create -> list -> restore -> delete), rejects invalid snapshotId traversal, and blocks active profiles fail-closed', async () => {
    const profile = createValidTestProfile({ runtimeMode: 'preview-sandbox' });
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(mgr);

    // 1. Running profile blocks create, restore, and delete fail-closed!
    await mgr.start(profile);
    await expect(
      mgr.manageProfileSnapshots(profile, { action: 'create', label: 'While Running' }),
    ).rejects.toThrow(/Fail-closed.*active/i);
    await expect(
      mgr.manageProfileSnapshots(profile, { action: 'restore', snapshotId: 'snap-valid123' }),
    ).rejects.toThrow(/Fail-closed.*active/i);
    await expect(
      mgr.manageProfileSnapshots(profile, { action: 'delete', snapshotId: 'snap-valid123' }),
    ).rejects.toThrow(/Fail-closed.*active/i);
    await mgr.stop(profile.id);

    // 2. Reject invalid snapshotId traversal attempts
    await expect(
      mgr.manageProfileSnapshots(profile, {
        action: 'create',
        snapshotId: 'snap-../escape',
      }),
    ).rejects.toThrow(/Invalid snapshotId/i);
    await expect(
      mgr.manageProfileSnapshots(profile, {
        action: 'delete',
        snapshotId: '../outside',
      }),
    ).rejects.toThrow(/Invalid snapshotId/i);

    // 3. Full stopped-state checkpoint lifecycle: seed homes/ws -> create -> mutate homes/ws -> restore -> verify restored -> delete
    const wsMarkerFile = path.join(
      workRootDir,
      'runtimes',
      profile.id,
      'homes',
      'ws',
      '.claude',
      'state.json',
    );
    await fs.promises.mkdir(path.dirname(wsMarkerFile), { recursive: true });
    await fs.promises.writeFile(wsMarkerFile, '{"checkpoint":"v1-clean"}\n', 'utf8');

    const created = await mgr.manageProfileSnapshots(profile, {
      action: 'create',
      snapshotId: 'snap-before-experiment-01',
      label: 'Clean Auth Checkpoint',
    });
    expect(created.action).toBe('create');
    expect(created.snapshot?.snapshotId).toBe('snap-before-experiment-01');
    expect(created.snapshot?.label).toBe('Clean Auth Checkpoint');
    expect(created.snapshot?.sizeBytes).toBeGreaterThan(0);
    expect(created.snapshots).toHaveLength(1);

    const listed = await mgr.manageProfileSnapshots(profile, { action: 'list' });
    expect(listed.snapshots.map((s) => s.snapshotId)).toEqual(['snap-before-experiment-01']);

    // Mutate live homes/ws state, then restore checkpoint
    await fs.promises.writeFile(wsMarkerFile, '{"checkpoint":"v2-corrupted"}\n', 'utf8');
    const extraFile = path.join(path.dirname(wsMarkerFile), 'unwanted.tmp');
    await fs.promises.writeFile(extraFile, 'dirty\n', 'utf8');

    const restored = await mgr.manageProfileSnapshots(profile, {
      action: 'restore',
      snapshotId: 'snap-before-experiment-01',
    });
    expect(restored.action).toBe('restore');
    expect(fs.readFileSync(wsMarkerFile, 'utf8')).toBe('{"checkpoint":"v1-clean"}\n');
    expect(fs.existsSync(extraFile)).toBe(false);

    // Delete checkpoint and confirm empty list
    const deleted = await mgr.manageProfileSnapshots(profile, {
      action: 'delete',
      snapshotId: 'snap-before-experiment-01',
    });
    expect(deleted.action).toBe('delete');
    expect(deleted.snapshot?.snapshotId).toBe('snap-before-experiment-01');
    expect(deleted.snapshots).toEqual([]);

    // 4. Verify Lima VM backend uses /var/lib/claudedeck/profiles/<id>/snapshots/<snapId> and cp -a --reflink=auto
    let capturedVmSnapScript = '';
    const vmSnapMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: path.join(tempRoot, 'snap-vm-lima-root'),
      autoExecLima: true,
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
        if (argv.some((a) => a.includes('SNAPS_ROOT="/var/lib/claudedeck/profiles/'))) {
          capturedVmSnapScript = argv[argv.indexOf('-c') + 1] ?? '';
          const snapId = argv[argv.length - 3]!;
          const profId = argv[argv.length - 4]!;
          const meta = {
            snapshotId: snapId,
            profileId: profId,
            label: 'VM Reflink Snap',
            createdAt: '2026-12-07T03:10:00Z',
            sizeBytes: 4096,
          };
          return {
            stdout: `${JSON.stringify({
              action: 'create',
              profileId: profId,
              snapshot: meta,
              snapshots: [meta],
            })}\n`,
            stderr: '',
          };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(vmSnapMgr);

    const vmProfile = createValidTestProfile({ runtimeMode: 'local-vm' });
    const vmSnapRes = await vmSnapMgr.manageProfileSnapshots(vmProfile, {
      action: 'create',
      snapshotId: 'snap-vm-reflink-01',
      label: 'VM Reflink Snap',
    });
    expect(vmSnapRes.snapshot?.snapshotId).toBe('snap-vm-reflink-01');
    expect(capturedVmSnapScript).toContain(
      'SNAPS_ROOT="/var/lib/claudedeck/profiles/${PROFILE_ID}/snapshots"',
    );
    expect(capturedVmSnapScript).toContain('cp -a --reflink=auto');
  });

  it('unifies guest execution under WORKSPACE_USER while keeping bootstrap.env backwards-compatible when WORKSPACE_USER == BROWSER_USER', async () => {
    expect(RuntimeManager).toBe(ProfileRuntimeManager);
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScript = await fs.promises.readFile(initScriptPath, 'utf8');

    // No redundant :3 BROWSER_USER Xvnc, second openbox, second pulseaudio, or idle background chromium
    expect(initScript).not.toContain('Xvnc "${BROWSER_VNC_DISPLAY}"');
    expect(initScript).not.toContain('xvnc-br.log');
    expect(initScript).not.toContain('openbox-br.log');
    expect(initScript).not.toContain('pulse-br.log');
    expect(initScript).not.toContain('chromium-br.log');
    expect(initScript).not.toContain('WORKSPACE_USER and BROWSER_USER must be distinct');
    expect(initScript).not.toContain('WORKSPACE_HOME and BROWSER_HOME must be distinct');

    // Keeps parsing legacy BROWSER_* and CHROMIUM_FLAGS_PATH keys while dead 9229 skuid guard is removed
    for (const legacyKey of [
      'BROWSER_USER',
      'BROWSER_HOME',
      'BROWSER_VNC_DISPLAY',
      'BROWSER_VNC_PORT',
      'CHROMIUM_FLAGS_PATH',
    ]) {
      expect(initScript).toContain(legacyKey);
    }
    expect(initScript).not.toContain('oifname "lo" tcp dport 9229');
    expect(initScript).not.toContain('claude-stream-watcher.py');

    if (process.platform !== 'win32') {
      const profile = createValidTestProfile();
      const preflight = await runProfilePreflightGate(profile, {
        verifyEgress: async () => createVerifiedEgress(),
        hostHomeDir: fakeHomeDir,
        hostUsername: 'testhostuser',
      });
      const bundle = await materializeProfileBundle(
        workRootDir,
        profile,
        preflight.alignedGeo,
        preflight.guestEnv,
        { stateDirOverride: path.join(workRootDir, 'runtimes', profile.id) },
      );

      // Rewrite bootstrap.env so WORKSPACE_USER == BROWSER_USER, WORKSPACE_HOME == BROWSER_HOME, and displays match
      const rawBoot = await fs.promises.readFile(bundle.bootstrapEnvPath, 'utf8');
      const wsUserMatch = /^WORKSPACE_USER=(.+)$/m.exec(rawBoot);
      const wsHomeMatch = /^WORKSPACE_HOME=(.+)$/m.exec(rawBoot);
      expect(wsUserMatch?.[1]).toBeTruthy();
      expect(wsHomeMatch?.[1]).toBeTruthy();

      const unifiedBoot = rawBoot
        .replace(/^BROWSER_USER=.+$/m, `BROWSER_USER=${wsUserMatch![1]}`)
        .replace(/^BROWSER_HOME=.+$/m, `BROWSER_HOME=${wsHomeMatch![1]}`)
        .replace(/^BROWSER_VNC_DISPLAY=.+$/m, 'BROWSER_VNC_DISPLAY=:2')
        .replace(/^BROWSER_VNC_PORT=.+$/m, `BROWSER_VNC_PORT=${bundle.vncPort}`);
      const unifiedEnvPath = path.join(tempRoot, 'unified-bootstrap.env');
      await fs.promises.writeFile(unifiedEnvPath, unifiedBoot, 'utf8');

      // Validate bootstrap.env parsing succeeds (on macOS/non-root it only stops at root privilege check, NOT code 2 validation error!)
      if (typeof process.geteuid === 'function' && process.geteuid() !== 0) {
        let caughtErr: { code?: number; stderr?: string } | null = null;
        try {
          await execFileAsync('bash', [initScriptPath, '--env-file', unifiedEnvPath]);
        } catch (err) {
          caughtErr = err as { code?: number; stderr?: string };
        }
        expect(caughtErr).not.toBeNull();
        expect(caughtErr?.code).toBe(1);
        expect(String(caughtErr?.stderr ?? '')).toContain('must run as root');
      }
    }
  });

  it('intercepts xdg-open / $BROWSER http(s) URLs into atomic O_NOFOLLOW JSONL records and polls via pollGuestOpenUrlEvents', async () => {
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScript = await fs.promises.readFile(initScriptPath, 'utf8');

    // Verify surface tagging & /usr/bin/xdg-open + /usr/local/bin/xdg-open bind/overlay interception in profile-netns-init.sh
    expect(initScript).toContain('CLAUDE_VM_OPEN_SOURCE="claude-desktop"');
    expect(initScript).toContain('CLAUDE_VM_OPEN_SOURCE="claude-code"');
    expect(initScript).toContain(
      'DISPLAY XAUTHORITY HOME USER LOGNAME PATH BROWSER CLAUDE_VM_OPEN_SOURCE',
    );
    expect(initScript).toContain('mount --bind /usr/bin/xdg-open "${SYSTEM_XDG_OPEN_BACKUP}"');
    expect(initScript).toContain('mount --bind "${XDG_OPEN_WRAPPER_PATH}" /usr/bin/xdg-open');
    expect(initScript).toContain('mount -o remount,ro,bind /usr/bin/xdg-open');
    expect(initScript).toContain(
      'install -m 0755 -o root -g root "${XDG_OPEN_WRAPPER_PATH}" /usr/local/bin/xdg-open',
    );

    // Extract real open-url script from guest/profile-netns-init.sh and run it live against Python3
    if (process.platform !== 'win32') {
      const openUrlMatch = /cat > "\$\{OPEN_URL_PATH\}" <<OPEN_URL_EOF\n([\s\S]*?)\nOPEN_URL_EOF/.exec(
        initScript,
      );
      expect(openUrlMatch?.[1]).toBeTruthy();

      const liveWsHome = path.join(tempRoot, 'live-open-url-ws-home');
      await fs.promises.mkdir(liveWsHome, { recursive: true, mode: 0o700 });
      const renderedOpenUrl = openUrlMatch![1]!
        .replace(/\\\$/g, '$')
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\')
        .replace(/\\`/g, '`')
        .replace(/\$\{WORKSPACE_HOME\}/g, liveWsHome);

      const openUrlBin = path.join(tempRoot, 'live-open-url.sh');
      await fs.promises.writeFile(openUrlBin, renderedOpenUrl, { mode: 0o755 });

      const injectionCanary = path.join(tempRoot, 'open-url-injection-canary');
      // 1a. MEDIUM-2: Shell metacharacters ($(...), backticks, quotes, semicolons, pipes, whitespace) MUST fail closed in open-url
      for (const badUrl of [
        `https://claude.ai/oauth/authorize?client_id=desk&state=$(touch%20${path.basename(injectionCanary)})`,
        'https://claude.ai/oauth?x=`id`',
        'https://claude.ai/oauth?x="quoted"',
        "https://claude.ai/oauth?x='single'",
        'https://claude.ai/oauth;id',
        'https://claude.ai/oauth|cat',
        'https://claude.ai/oauth\\bad',
        'https://claude.ai/oauth with space',
      ]) {
        await expect(
          execFileAsync('bash', [openUrlBin, '--new-window', badUrl], {
            env: {
              PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
              CLAUDE_VM_OPEN_SOURCE: 'claude-desktop',
            },
          }),
        ).rejects.toThrow();
      }
      expect(fs.existsSync(injectionCanary)).toBe(false);

      // 1b. Electron/Chromium style flags before clean OAuth URL succeed
      await execFileAsync(
        'bash',
        [
          openUrlBin,
          '--new-window',
          '--ozone-platform=x11',
          'https://claude.ai/oauth/authorize?client_id=desk&state=st_clean_pkce_01',
        ],
        {
          env: {
            PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
            CLAUDE_VM_OPEN_SOURCE: 'claude-desktop',
          },
        },
      );

      // 2. Claude Code CLI invocation
      await execFileAsync(
        'bash',
        [openUrlBin, 'http://localhost:54321/oauth/callback?code=cli_123'],
        {
          env: {
            PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
            CLAUDE_VM_OPEN_SOURCE: 'claude-code',
          },
        },
      );

      // 3. Generic xdg-open invocation without CLAUDE_VM_OPEN_SOURCE
      await execFileAsync('bash', [openUrlBin, 'https://console.anthropic.com/settings/keys'], {
        env: {
          PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
        },
      });

      // 4. Non-HTTP argument (local file) should be ignored with exit 0 and NOT appended
      await execFileAsync('bash', [openUrlBin, 'file:///tmp/local.pdf'], {
        env: {
          PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
        },
      });

      const jsonlPath = path.join(liveWsHome, '.cache', 'claudedeck-open-url.jsonl');
      const jsonlStat = await fs.promises.lstat(jsonlPath);
      expect(jsonlStat.isFile()).toBe(true);
      expect(jsonlStat.mode & 0o777).toBe(0o600);

      const lines = (await fs.promises.readFile(jsonlPath, 'utf8'))
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as GuestOpenUrlEvent);
      expect(lines).toHaveLength(3);
      expect(lines[0]?.source).toBe('claude-desktop');
      expect(lines[0]?.url).toContain('https://claude.ai/oauth/authorize?');
      expect(lines[0]?.id).toMatch(/^[0-9a-f]{16}$/);
      expect(lines[0]?.createdAt).toMatch(/Z$/);
      expect(lines[1]?.source).toBe('claude-code');
      expect(lines[1]?.url).toBe('http://localhost:54321/oauth/callback?code=cli_123');
      expect(lines[2]?.source).toBe('xdg-open');
      expect(lines[2]?.url).toBe('https://console.anthropic.com/settings/keys');

      // 5. Symlink defense: replacing jsonlPath with a symlink fails closed and NEVER writes to symlink target
      const symlinkVictim = path.join(tempRoot, 'symlink-victim.txt');
      await fs.promises.writeFile(symlinkVictim, 'UNTOUCHED', 'utf8');
      await fs.promises.unlink(jsonlPath);
      await fs.promises.symlink(symlinkVictim, jsonlPath);
      await expect(
        execFileAsync('bash', [openUrlBin, 'https://claude.ai/login'], {
          env: { PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin' },
        }),
      ).rejects.toThrow();
      expect(await fs.promises.readFile(symlinkVictim, 'utf8')).toBe('UNTOUCHED');
    }

    // Test RuntimeManager.pollGuestOpenUrlEvents incremental byte offsets, partial lines, and rotation reset
    const profile = createValidTestProfile();
    const mgr = new RuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(mgr);

    const cacheDir = path.join(workRootDir, 'runtimes', profile.id, 'homes', 'ws', '.cache');
    await fs.promises.mkdir(cacheDir, { recursive: true, mode: 0o700 });
    const streamFile = path.join(cacheDir, 'claudedeck-open-url.jsonl');

    const emptyPoll = await mgr.pollGuestOpenUrlEvents(profile.id, 0);
    expect(emptyPoll).toEqual({ events: [], nextByteOffset: 0 });

    const rec1 = `${JSON.stringify({
      id: 'aaaa1111bbbb2222',
      url: 'https://claude.ai/oauth/authorize?code_challenge=xyz',
      source: 'claude-desktop',
      createdAt: '2026-12-07T06:50:00Z',
    })}\n`;
    const recInvalidScheme = `${JSON.stringify({
      id: 'badscheme',
      url: 'javascript:alert(1)',
      source: 'xdg-open',
      createdAt: '2026-12-07T06:50:01Z',
    })}\n`;
    const rec2Partial = `{"id":"cccc3333dddd4444","url":"https://console.anthropic.com/login","source":"claude-code"`;
    await fs.promises.writeFile(streamFile, rec1 + recInvalidScheme + rec2Partial, { mode: 0o600 });

    const poll1 = await mgr.pollGuestOpenUrlEvents(profile.id, 0);
    expect(poll1.events).toEqual([
      {
        id: 'aaaa1111bbbb2222',
        url: 'https://claude.ai/oauth/authorize?code_challenge=xyz',
        source: 'claude-desktop',
        createdAt: '2026-12-07T06:50:00Z',
      },
    ]);
    expect(poll1.nextByteOffset).toBe(Buffer.byteLength(rec1 + recInvalidScheme, 'utf8'));

    // Complete partial trailing record
    await fs.promises.appendFile(streamFile, `,"createdAt":"2026-12-07T06:50:02Z"}\n`);
    const poll2 = await mgr.pollGuestOpenUrlEvents(profile.id, poll1.nextByteOffset);
    expect(poll2.events).toEqual([
      {
        id: 'cccc3333dddd4444',
        url: 'https://console.anthropic.com/login',
        source: 'claude-code',
        createdAt: '2026-12-07T06:50:02Z',
      },
    ]);
    expect(poll2.nextByteOffset).toBeGreaterThan(poll1.nextByteOffset);

    // Simulate 2 MiB rotation/truncation where file size < fromByteOffset
    const recAfterRotate = `${JSON.stringify({
      id: 'eeee5555ffff6666',
      url: 'https://claude.ai/new',
      source: 'xdg-open',
      createdAt: '2026-12-07T06:51:00Z',
    })}\n`;
    await fs.promises.writeFile(streamFile, recAfterRotate, { mode: 0o600 });
    const poll3 = await mgr.pollGuestOpenUrlEvents(profile.id, poll2.nextByteOffset + 50_000);
    expect(poll3.events).toHaveLength(1);
    expect(poll3.events[0]?.id).toBe('eeee5555ffff6666');
    expect(poll3.nextByteOffset).toBe(Buffer.byteLength(recAfterRotate, 'utf8'));
  });

  it('enforces fail-closed validation on relayGuestLoopbackOAuthCallback & deliverGuestClaudeProtocolUrl and chains claude:// redirects', async () => {
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScript = await fs.promises.readFile(initScriptPath, 'utf8');

    // Verify root-owned 0700 claudedeck-oauth-deliver wrapper with EXPECTED_NETNS == TARGET_NETNS guard
    expect(initScript).toContain(
      'OAUTH_DELIVER_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-oauth-deliver"',
    );
    expect(initScript).toContain('chmod 0700 "${OAUTH_DELIVER_WRAPPER_PATH}"');
    expect(initScript).toContain('DBUS_SESSION_BUS_ADDRESS=');
    expect(initScript).toContain('urllib.request.ProxyHandler({}), NoRedirectHandler');
    expect(initScript).toContain('req.add_header("Host", host_header)');
    expect(initScript).toContain('-nolisten tcp');
    expect(initScript).toContain('application/xhtml+xml=open-url.desktop');
    expect(initScript).toContain(
      'TARGET_LOWER="\\$(printf \'%s\' "\\${TARGET_ARG}" | tr \'[:upper:]\' \'[:lower:]\')"',
    );
    expect(initScript).toContain(
      'oauth-deliver helper is unavailable; refusing unvalidated claude:// URI.',
    );

    // Verify pure Lima command builder uses shell: false and rejects malformed inputs
    const limaSpec = buildGuestOAuthDeliverLimaCommand({
      vmName: 'claudedeck-base',
      profileStateDir: '/var/lib/claudedeck/11111111-2222-4333-8444-555555555555',
      subcommand: 'claude-uri',
      targetUrl: 'claude://anthropic.claude-cli/oauth?code=abc123&state=xyz',
      limactlBinary: '/opt/homebrew/bin/limactl',
    });
    expect(limaSpec.requiresShell).toBe(false);
    expect(limaSpec.args).toEqual([
      'shell',
      '--workdir',
      '/',
      'claudedeck-base',
      '--',
      'sudo',
      '-n',
      '/var/lib/claudedeck/11111111-2222-4333-8444-555555555555/bin/claudedeck-oauth-deliver',
      'claude-uri',
      'claude://anthropic.claude-cli/oauth?code=abc123&state=xyz',
    ]);

    // Live local loopback HTTP server test with extracted oauth-deliver http-loopback Python logic
    const observedRequests: Array<{ host: string | undefined; url: string | undefined }> = [];
    const oauthServer = http.createServer((req, res) => {
      observedRequests.push({ host: req.headers.host, url: req.url });
      if (req.url?.startsWith('/callback-redirect')) {
        res.writeHead(302, {
          Location: 'claude://claude.ai/oauth/callback?code=oauth_code_777&state=st_888',
          'Content-Type': 'text/plain',
        });
        res.end('Redirecting to Claude Desktop');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>Authentication successful. Return to Claude Code.</body></html>');
    });
    await new Promise<void>((resolve) => oauthServer.listen(0, '127.0.0.1', () => resolve()));
    const serverAddr = oauthServer.address() as net.AddressInfo;
    const loopbackPort = serverAddr.port;

    let simulateMalformedHelperOutput = false;
    const deliveredCalls: Array<{ subcommand: string; targetUrl: string }> = [];
    try {
      const profile = createValidTestProfile({ runtimeMode: 'local-vm' });
      const mgr = new RuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: path.join(tempRoot, 'oauth-lima-home'),
        autoExecLima: true,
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
          const wrapperIdx = argv.findIndex((a) => a.endsWith('/bin/claudedeck-oauth-deliver'));
          if (wrapperIdx >= 0) {
            const subcommand = argv[wrapperIdx + 1]!;
            const targetUrl = argv[wrapperIdx + 2]!;
            deliveredCalls.push({ subcommand, targetUrl });

            if (subcommand === 'http-loopback') {
              if (simulateMalformedHelperOutput) {
                return { stdout: 'NON_JSON_FAILURE\n', stderr: '' };
              }
              if (process.platform !== 'win32') {
                // Execute real Python NoRedirectHandler + Host preservation + reserved port logic against our local loopback server!
                const pyScript = [
                  'import json, re, sys, urllib.error, urllib.parse, urllib.request',
                  'u = sys.argv[1]',
                  'm = re.match(r"^http://(localhost|127\\.0\\.0\\.1|\\[::1\\]):([1-9][0-9]{0,4})(?:[/?#]|\\Z)", u, re.IGNORECASE)',
                  'p = urllib.parse.urlsplit(u)',
                  'h = (p.hostname or "").lower()',
                  'port = p.port if m else None',
                  'if not m or p.scheme != "http" or h not in ("127.0.0.1", "localhost", "::1") or port is None or port == 9229 or (5900 <= port <= 5999) or (6000 <= port <= 6063):',
                  '    sys.exit(2)',
                  'host_token = "[::1]" if h == "::1" else h',
                  'host_header = f"{host_token}:{port}"',
                  'cpath = (p.path or "/") + (f"?{p.query}" if p.query else "")',
                  'connect_url = f"http://127.0.0.1:{port}{cpath}"',
                  'class _NoRedirect(urllib.request.HTTPRedirectHandler):',
                  '    def redirect_request(self, req, fp, code, msg, headers, newurl): return None',
                  'opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())',
                  'req = urllib.request.Request(connect_url, method="GET", headers={"User-Agent": "ClaudeDeck-OAuthRelay/1.0"})',
                  'req.add_header("Host", host_header)',
                  'try:',
                  '    resp = opener.open(req, timeout=5.0)',
                  '    status = int(resp.getcode() or 200)',
                  '    ctype = resp.headers.get("Content-Type")',
                  '    loc = resp.headers.get("Location")',
                  '    body = resp.read(16384).decode("utf-8", errors="replace")[:4096]',
                  'except urllib.error.HTTPError as e:',
                  '    status = int(e.code)',
                  '    ctype = e.headers.get("Content-Type") if e.headers else None',
                  '    loc = e.headers.get("Location") if e.headers else None',
                  '    body = e.read(16384).decode("utf-8", errors="replace")[:4096]',
                  'print(json.dumps({"ok": 200 <= status < 400, "statusCode": status, "contentType": ctype, "bodyPreview": body, "redirectLocation": loc}))',
                ].join('\n');
                const pyRes = await execFileAsync('python3', ['-c', pyScript, targetUrl]);
                return { stdout: String(pyRes.stdout), stderr: '' };
              }
              return {
                stdout: `${JSON.stringify({
                  ok: true,
                  statusCode: 200,
                  contentType: 'text/html',
                  bodyPreview: 'Authentication successful.',
                  redirectLocation: targetUrl.includes('/callback-redirect')
                    ? 'claude://claude.ai/oauth/callback?code=oauth_code_777&state=st_888'
                    : null,
                })}\n`,
                stderr: '',
              };
            }
            if (subcommand === 'claude-uri') {
              return {
                stdout: `${JSON.stringify({ ok: true, detail: 'Forwarded to guest Claude Desktop.' })}\n`,
                stderr: '',
              };
            }
          }
          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(mgr);

      // 1. Connects over 127.0.0.1 while preserving original Host: localhost:<port> and stripping ?code= from detail
      const resLocalhost = await mgr.relayGuestLoopbackOAuthCallback(profile.id, {
        url: `http://localhost:${loopbackPort}/callback?code=cli_pkce_01&state=st_01`,
      });
      expect(resLocalhost.ok).toBe(true);
      expect(resLocalhost.statusCode).toBe(200);
      expect(resLocalhost.rewrittenUrl).toBe(
        `http://127.0.0.1:${loopbackPort}/callback?code=cli_pkce_01&state=st_01`,
      );
      expect(resLocalhost.bodyPreview).toContain('Authentication successful');
      expect(resLocalhost.deliveredClaudeProtocol).toBe(false);
      expect(resLocalhost.detail).toContain(`http://localhost:${loopbackPort}/callback`);
      expect(resLocalhost.detail).not.toContain('cli_pkce_01');
      expect(resLocalhost.detail).not.toContain('st_01');
      if (process.platform !== 'win32') {
        expect(observedRequests[0]?.host).toBe(`localhost:${loopbackPort}`);
      }

      // 2. Preserves Host: [::1]:<port> while connecting to 127.0.0.1 and auto-chains 302 Location: claude://... without leaking ?code= in detail
      const resIpv6Redirect = await mgr.relayGuestLoopbackOAuthCallback(profile.id, {
        url: `http://[::1]:${loopbackPort}/callback-redirect?code=desk_02`,
      });
      expect(resIpv6Redirect.ok).toBe(true);
      expect(resIpv6Redirect.statusCode).toBe(302);
      expect(resIpv6Redirect.rewrittenUrl).toBe(
        `http://127.0.0.1:${loopbackPort}/callback-redirect?code=desk_02`,
      );
      expect(resIpv6Redirect.redirectLocation).toBe(
        'claude://claude.ai/oauth/callback?code=oauth_code_777&state=st_888',
      );
      expect(resIpv6Redirect.deliveredClaudeProtocol).toBe(true);
      expect(resIpv6Redirect.detail).toContain(`http://[::1]:${loopbackPort}/callback-redirect`);
      expect(resIpv6Redirect.detail).not.toContain('desk_02');
      if (process.platform !== 'win32') {
        expect(observedRequests[1]?.host).toBe(`[::1]:${loopbackPort}`);
      }
      expect(deliveredCalls).toContainEqual({
        subcommand: 'claude-uri',
        targetUrl: 'claude://claude.ai/oauth/callback?code=oauth_code_777&state=st_888',
      });

      // 2b. Malformed non-JSON output error NEVER interpolates ?code= query secrets
      simulateMalformedHelperOutput = true;
      let malformedErrMsg = '';
      try {
        await mgr.relayGuestLoopbackOAuthCallback(profile.id, {
          url: `http://localhost:${loopbackPort}/callback?code=never_leak_secret_999&state=secret_st`,
        });
      } catch (err) {
        malformedErrMsg = err instanceof Error ? err.message : String(err);
      }
      simulateMalformedHelperOutput = false;
      expect(malformedErrMsg).toContain(`http://localhost:${loopbackPort}/callback`);
      expect(malformedErrMsg).not.toContain('never_leak_secret_999');
      expect(malformedErrMsg).not.toContain('secret_st');

      // 3. Rejects non-loopback hosts, https:, missing/invalid/reserved ports (9229, VNC 5900..5999, X11 6000..6063), userinfo, and subshell payloads
      for (const badLoopbackUrl of [
        'http://192.168.1.10:8080/callback?code=1',
        'http://10.200.1.1:8080/callback?code=1',
        'http://claude.ai:8080/callback?code=1',
        'http://127.0.0.2:8080/callback?code=1',
        `https://localhost:${loopbackPort}/callback?code=1`,
        'http://localhost/callback?code=1',
        'http://localhost:0/callback?code=1',
        'http://localhost:65536/callback?code=1',
        'http://127.0.0.1:9229/callback?code=1',
        'http://localhost:5900/callback?code=1',
        'http://127.0.0.1:5902/callback?code=1',
        'http://[::1]:5999/callback?code=1',
        'http://localhost:6000/callback?code=1',
        'http://127.0.0.1:6002/callback?code=1',
        'http://[::1]:6063/callback?code=1',
        `http://admin:secret@localhost:${loopbackPort}/callback`,
        `http://localhost:${loopbackPort}/callback?code=$(id)`,
        `http://localhost:${loopbackPort}/callback\nmalicious`,
      ]) {
        await expect(
          mgr.relayGuestLoopbackOAuthCallback(profile.id, { url: badLoopbackUrl }),
        ).rejects.toThrow();
      }

      // 4. Rejects invalid or dangerous claude:// URIs
      for (const badClaudeUri of [
        '',
        'https://claude.ai/oauth',
        'claude://',
        'claude:///',
        'claude://oauth/callback?cmd=`touch /tmp/x`',
        'claude://oauth/callback?cmd=$(whoami)',
        'claude://oauth/callback with spaces',
        'claude://oauth/callback\r\nX-Injected: 1',
      ]) {
        await expect(
          mgr.deliverGuestClaudeProtocolUrl(profile.id, badClaudeUri),
        ).rejects.toThrow();
      }
    } finally {
      await new Promise<void>((resolve) => oauthServer.close(() => resolve()));
    }
  });

  it('manages interactive guest PTY sessions (open/write/resize/replay/close + live Python pty.openpty relay + automatic stop cleanup)', async () => {
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScript = await fs.promises.readFile(initScriptPath, 'utf8');

    // Verify root-owned 0700 claudedeck-pty-shell and isolated pty-shell environment
    expect(initScript).toContain('PTY_WRAPPER_PATH="${PROFILE_BIN_DIR}/claudedeck-pty-shell"');
    expect(initScript).toContain('chmod 0700 "${PTY_WRAPPER_PATH}"');
    expect(initScript).toContain('INNER_PTY_SHELL="${GUEST_HELPERS_DIR}/pty-shell"');
    expect(initScript).toContain('/bin/bash --noprofile --norc -i');

    const ptyLimaSpec = buildGuestPtyRelayLimaCommand({
      vmName: 'claudedeck-base',
      profileStateDir: '/var/lib/claudedeck/11111111-2222-4333-8444-555555555555',
      cols: 132,
      rows: 40,
      limactlBinary: '/opt/homebrew/bin/limactl',
    });
    expect(ptyLimaSpec.requiresShell).toBe(false);
    expect(ptyLimaSpec.args.slice(-3)).toEqual([
      '132',
      '40',
      '/var/lib/claudedeck/11111111-2222-4333-8444-555555555555/bin/claudedeck-pty-shell',
    ]);

    // 1. Live Python GUEST_PTY_RELAY_PYTHON_SCRIPT integration test on POSIX hosts
    if (process.platform !== 'win32') {
      const liveProfile = createValidTestProfile({ runtimeMode: 'local-vm' });
      const liveMgr = new RuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        verifyEgress: async () => createVerifiedEgress(),
        ptySpawner: (ctx) => {
          const child = spawn(
            'python3',
            [
              '-u',
              '-c',
              GUEST_PTY_RELAY_PYTHON_SCRIPT,
              String(ctx.cols),
              String(ctx.rows),
              '/bin/bash',
              '--noprofile',
              '--norc',
              '-i',
            ],
            {
              cwd: tempRoot,
              env: {
                HOME: tempRoot,
                PATH: '/usr/bin:/bin',
                TERM: 'xterm-256color',
                PS1: 'pty-test$ ',
              },
              shell: false,
              stdio: ['pipe', 'pipe', 'pipe'],
            },
          );
          child.stdout.on('data', (chunk: Buffer) => ctx.onStdout(chunk));
          child.once('close', (code) => ctx.onExit(typeof code === 'number' ? code : null));
          return {
            writeInput: (data: Buffer) => {
              child.stdin.write(`${JSON.stringify({ t: 'd', b: data.toString('base64') })}\n`);
            },
            resize: (cols: number, rows: number) => {
              child.stdin.write(`${JSON.stringify({ t: 'r', c: cols, r: rows })}\n`);
            },
            close: () => {
              try {
                child.stdin.write('{"t":"x"}\n');
                child.stdin.end();
              } catch {
                // ignore
              }
              child.kill('SIGTERM');
            },
          };
        },
      });
      activeManagers.push(liveMgr);

      let collectedOutput = '';
      let observedExit: number | null | undefined;
      const waitForOutput = async (needle: string, timeoutMs = 5_000): Promise<void> => {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
          if (collectedOutput.includes(needle)) return;
          await new Promise((r) => setTimeout(r, 25));
        }
        throw new Error(`Timed out waiting for PTY output "${needle}". Got: ${collectedOutput}`);
      };

      const opened = await liveMgr.openGuestTerminalPty(liveProfile.id, {
        cols: 100,
        rows: 30,
        onData: (chunk) => {
          collectedOutput += chunk;
        },
        onExit: (code) => {
          observedExit = code;
        },
      });
      expect(opened.running).toBe(true);
      expect(opened.cols).toBe(100);
      expect(opened.rows).toBe(30);
      expect(opened.sessionId).toMatch(/^pty-/);

      // Resize via TIOCSWINSZ and verify live stty size + UTF-8 output inside the real PTY
      const resized = liveMgr.resizeGuestTerminalPty(
        liveProfile.id,
        132,
        42,
        opened.sessionId ?? undefined,
      );
      expect(resized.cols).toBe(132);
      expect(resized.rows).toBe(42);

      liveMgr.writeGuestTerminalPty(
        liveProfile.id,
        'echo "WINSZ=$(stty size):Claude Code 终端"\n',
        opened.sessionId ?? undefined,
      );
      await waitForOutput('WINSZ=42 132:Claude Code 终端');

      // Re-opening existing session reuses sessionId and returns bufferedOutput for xterm replay
      const reopened = await liveMgr.openGuestTerminalPty(liveProfile.id);
      expect(reopened.sessionId).toBe(opened.sessionId);
      expect(reopened.bufferedOutput).toContain('WINSZ=42 132:Claude Code 终端');

      // Closing tears down the PTY process cleanly
      const closedSnap = liveMgr.closeGuestTerminalPty(
        liveProfile.id,
        opened.sessionId ?? undefined,
      );
      expect(closedSnap.running).toBe(false);
      expect(closedSnap.sessionId).toBeNull();
      expect(observedExit).not.toBeUndefined();

      // Verify GUEST_PTY_RELAY_PYTHON_SCRIPT caps stdin_buf at 262144 bytes without newline and closes cleanly
      expect(GUEST_PTY_RELAY_PYTHON_SCRIPT).toContain('262144');
      const floodChild = spawn(
        'python3',
        ['-u', '-c', GUEST_PTY_RELAY_PYTHON_SCRIPT, '80', '24', '/bin/sleep', '30'],
        {
          cwd: tempRoot,
          env: { HOME: tempRoot, PATH: '/usr/bin:/bin', TERM: 'xterm-256color' },
          shell: false,
          stdio: ['pipe', 'pipe', 'pipe'],
        },
      );
      const floodExitPromise = new Promise<number | null>((resolve) => {
        floodChild.once('close', (code) => resolve(typeof code === 'number' ? code : null));
      });
      floodChild.stdin.on('error', () => undefined);
      floodChild.stdin.write(Buffer.alloc(300_000, 0x61)); // > 262144 bytes with no '\n'
      const floodExitCode = await floodExitPromise;
      expect(floodExitCode).not.toBeUndefined();
    }

    // 2. Verify 64 KiB UTF-8 ring-buffer ceiling + automatic PTY cleanup on RuntimeManager.stop()
    let spawnerClosed = false;
    let pushChunk!: (chunk: Buffer) => void;
    const stopCleanupProfile = createValidTestProfile({ runtimeMode: 'preview-sandbox' });
    const ringMgr = new RuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
      ptySpawner: (ctx) => {
        pushChunk = (chunk: Buffer) => ctx.onStdout(chunk);
        return {
          writeInput: () => undefined,
          resize: () => undefined,
          close: () => {
            spawnerClosed = true;
          },
        };
      },
    });
    activeManagers.push(ringMgr);

    await ringMgr.start(stopCleanupProfile);
    const snap = await ringMgr.openGuestTerminalPty(stopCleanupProfile.id, {
      cols: 120,
      rows: 34,
    });
    expect(snap.running).toBe(true);

    // Push > 80 KiB of multi-byte UTF-8 data (including split 3-byte CJK character across chunk boundary)
    const cjkBlock = Buffer.from('终端隔离验证'.repeat(2500), 'utf8'); // ~45 KiB per push
    pushChunk(cjkBlock.subarray(0, 10)); // splits 4th 3-byte CJK char at byte 10
    pushChunk(cjkBlock.subarray(10));
    pushChunk(cjkBlock);

    const statusDuring = ringMgr.getGuestTerminalPtyStatus(stopCleanupProfile.id);
    expect(statusDuring.running).toBe(true);
    expect(Buffer.byteLength(statusDuring.bufferedOutput, 'utf8')).toBeLessThanOrEqual(64 * 1024);
    expect(statusDuring.bufferedOutput).not.toContain('\uFFFD');
    expect(statusDuring.bufferedOutput.endsWith('终端隔离验证')).toBe(true);

    // Stopping the profile runtime automatically closes the active guest PTY session
    await ringMgr.stop(stopCleanupProfile.id);
    expect(spawnerClosed).toBe(true);
    expect(ringMgr.getGuestTerminalPtyStatus(stopCleanupProfile.id).running).toBe(false);
  });

  it('enforces v0.2.0 hardening: C-3 watchGuestOpenUrlEvents stdin/dir exit & stopAll/remove cleanup, MEDIUM-2 URL/xdg-open guards, MEDIUM-5/H-1 fail-closed OAuth protocol delivery, H-3 stream poll fast-path, H-4 proxy-routed initial guest install & ns-inner.pid, and MEDIUM-3 expanded forbidden host paths', async () => {
    const initScriptPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const initScript = await fs.promises.readFile(initScriptPath, 'utf8');

    // Verify ns-inner.pid is persisted in /run/claudedeck/${PROFILE_ID}/ns-inner.pid and xdg-open blocks -* options & forwards "$1"
    expect(initScript).toContain('echo "${NS_INNER_PID}" > "${RUNTIME_PID_DIR}/ns-inner.pid"');
    expect(initScript).toContain('blocked unsupported option flag in xdg-open');
    expect(initScript).toContain('"\\${FALLBACK_XDG_OPEN}" "\\$1"');
    expect(initScript).not.toContain('"\\${FALLBACK_XDG_OPEN}" "\\$@"');

    if (process.platform !== 'win32') {
      // 1. MEDIUM-2 live xdg-open wrapper verification: blocks leading '-' flags and passes only "$1" (not "$@")
      const xdgMatch = /cat > "\$\{XDG_OPEN_WRAPPER_PATH\}" <<XDG_OPEN_EOF\n([\s\S]*?)\nXDG_OPEN_EOF/.exec(
        initScript,
      );
      expect(xdgMatch?.[1]).toBeTruthy();
      const fakeSystemXdg = path.join(tempRoot, 'fake-system-xdg-open.sh');
      const xdgArgLog = path.join(tempRoot, 'xdg-args.json');
      await fs.promises.writeFile(
        fakeSystemXdg,
        `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "${xdgArgLog}"\n`,
        { mode: 0o755 },
      );
      const renderedXdg = xdgMatch![1]!
        .replace(/\\\$/g, '$')
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\')
        .replace(/\\`/g, '`')
        .replaceAll('/usr/local/libexec/desktop-helpers/system-xdg-open', fakeSystemXdg)
        .replaceAll('/usr/bin/xdg-open', fakeSystemXdg)
        .replace(/\$\{CLEAN_SYSTEM_FALLBACK_PATH\}/g, '/usr/bin:/bin');
      const liveXdgBin = path.join(tempRoot, 'live-xdg-open.sh');
      await fs.promises.writeFile(liveXdgBin, renderedXdg, { mode: 0o755 });

      for (const badArgs of [['-evil'], ['--help'], ['--', '-evil'], ['--', '--version']]) {
        await expect(execFileAsync('bash', [liveXdgBin, ...badArgs])).rejects.toThrow();
      }
      expect(fs.existsSync(xdgArgLog)).toBe(false);

      await execFileAsync('bash', [liveXdgBin, '/tmp/report.pdf', '--smuggled-second-arg']);
      expect((await fs.promises.readFile(xdgArgLog, 'utf8')).trim().split('\n')).toEqual([
        '/tmp/report.pdf',
      ]);

      // 2. C-3 & MEDIUM-2: Live watchGuestOpenUrlEvents spawns stdio=['pipe','pipe','ignore'], filters unsafe URLs,
      //    and self-terminates python3 immediately on stdin EOF (stopAll / removeProfileArtifacts) OR watched dir removal!
      const watchLimaRoot = path.join(tempRoot, 'watch-open-url-lima');
      await fs.promises.mkdir(path.join(watchLimaRoot, 'lima', 'claudedeck-base'), {
        recursive: true,
      });
      const pyPidLog = path.join(tempRoot, 'watcher-pids.log');
      const fakeLimactl = path.join(tempRoot, 'fake-watch-limactl.sh');
      await fs.promises.writeFile(
        fakeLimactl,
        [
          '#!/usr/bin/env bash',
          'set -euo pipefail',
          'while [[ $# -gt 0 && "$1" != "/usr/bin/python3" ]]; do shift; done',
          'shift',
          `printf '%s\\n' "$$" >> "${pyPidLog}"`,
          'exec python3 "$@"',
        ].join('\n') + '\n',
        { mode: 0o755 },
      );

      const isPidAlive = (pid: number): boolean => {
        try {
          process.kill(pid, 0);
          return true;
        } catch {
          return false;
        }
      };

      const watchProfileA = createValidTestProfile({ runtimeMode: 'local-vm' });
      const watchProfileB = createValidTestProfile({ runtimeMode: 'local-vm' });
      const stateDirA = path.join(tempRoot, 'watch-state-a');
      const stateDirB = path.join(tempRoot, 'watch-state-b');
      const cacheDirA = path.join(stateDirA, 'homes', 'ws', '.cache');
      const cacheDirB = path.join(stateDirB, 'homes', 'ws', '.cache');
      await fs.promises.mkdir(cacheDirA, { recursive: true });
      await fs.promises.mkdir(cacheDirB, { recursive: true });

      const watchMgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: watchLimaRoot,
        autoExecLima: true,
        limactlBinaryOverride: fakeLimactl,
        verifyEgress: async () => createVerifiedEgress(),
      });
      activeManagers.push(watchMgr);

      // Seed active bundle stateDir override via runtimes map so watchGuestOpenUrlEvents watches stateDirA / stateDirB
      const seedFakeStoppedBundle = (prof: Profile, stateDir: string) => {
        (
          watchMgr as unknown as {
            runtimes: Map<string, Record<string, unknown>>;
          }
        ).runtimes.set(prof.id, {
          info: {
            profileId: prof.id,
            status: 'stopped',
            runtimeMode: 'local-vm',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: stateDir,
            startedAt: null,
          },
          bundle: { bundleDir: stateDir, profileStateDir: stateDir },
          bridge: null,
          tunnelClient: null,
          vncBridge: null,
          limaVmName: null,
          vncTargetPort: null,
          consecutiveVncProbeFailures: 0,
          validatedMounts: [],
        });
      };
      seedFakeStoppedBundle(watchProfileA, stateDirA);
      seedFakeStoppedBundle(watchProfileB, stateDirB);

      const receivedEventsA: GuestOpenUrlEvent[] = [];
      const disposeA = watchMgr.watchGuestOpenUrlEvents(watchProfileA.id, {
        onEvent: (ev) => receivedEventsA.push(ev),
      });
      expect(disposeA).toBeTypeOf('function');

      const jsonlA = path.join(cacheDirA, 'claudedeck-open-url.jsonl');
      await fs.promises.writeFile(
        jsonlA,
        [
          // Blocked by MEDIUM-2: non-loopback http:, userinfo credentials, and shell metacharacters
          JSON.stringify({
            id: 'bad-plain-http',
            url: 'http://evil.example.com/phish',
            source: 'xdg-open',
            createdAt: '2026-12-07T10:00:00Z',
          }),
          JSON.stringify({
            id: 'bad-userinfo',
            url: 'https://user:secret@claude.ai/login',
            source: 'xdg-open',
            createdAt: '2026-12-07T10:00:01Z',
          }),
          JSON.stringify({
            id: 'bad-metachar',
            url: 'https://claude.ai/login?q=`id`',
            source: 'xdg-open',
            createdAt: '2026-12-07T10:00:02Z',
          }),
          // Allowed: https: and loopback http:
          JSON.stringify({
            id: 'ok-https',
            url: 'https://claude.ai/oauth/authorize?client_id=ok',
            source: 'claude-desktop',
            createdAt: '2026-12-07T10:00:03Z',
          }),
          JSON.stringify({
            id: 'ok-loopback',
            url: 'http://127.0.0.1:43123/callback?code=abc',
            source: 'claude-code',
            createdAt: '2026-12-07T10:00:04Z',
          }),
        ].join('\n') + '\n',
        'utf8',
      );

      const evDeadline = Date.now() + 3_000;
      while (receivedEventsA.length < 2 && Date.now() < evDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(receivedEventsA.map((e) => e.id)).toEqual(['ok-https', 'ok-loopback']);

      // Verify removeProfileArtifacts tears down watcher A and python3 exits via stdin EOF
      const recordedPids1 = (await fs.promises.readFile(pyPidLog, 'utf8'))
        .trim()
        .split(/\r?\n/)
        .map(Number);
      const pyPidA = recordedPids1[0]!;
      expect(isPidAlive(pyPidA)).toBe(true);

      await watchMgr.removeProfileArtifacts(watchProfileA.id);
      const exitDeadlineA = Date.now() + 2_000;
      while (isPidAlive(pyPidA) && Date.now() < exitDeadlineA) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(isPidAlive(pyPidA)).toBe(false);

      // Start watcher B and verify stopAll() tears down watcher B cleanly
      const disposeB = watchMgr.watchGuestOpenUrlEvents(watchProfileB.id, {
        onEvent: () => undefined,
      });
      expect(disposeB).toBeTypeOf('function');
      const waitPidBDeadline = Date.now() + 2_000;
      let pyPidB = 0;
      while (Date.now() < waitPidBDeadline) {
        const pids = (await fs.promises.readFile(pyPidLog, 'utf8'))
          .trim()
          .split(/\r?\n/)
          .map(Number);
        if (pids.length >= 2 && pids[1]! > 0) {
          pyPidB = pids[1]!;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(pyPidB).toBeGreaterThan(0);
      await watchMgr.stopAll();
      const exitDeadlineB = Date.now() + 2_000;
      while (isPidAlive(pyPidB) && Date.now() < exitDeadlineB) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(isPidAlive(pyPidB)).toBe(false);

      // Also verify self-termination on watched runtime directory removal even when stdin remains open!
      seedFakeStoppedBundle(watchProfileB, stateDirB);
      watchMgr.watchGuestOpenUrlEvents(watchProfileB.id, {
        onEvent: () => undefined,
      });
      let pyPidDirWatch = 0;
      const waitPid3Deadline = Date.now() + 2_000;
      while (Date.now() < waitPid3Deadline) {
        const pids = (await fs.promises.readFile(pyPidLog, 'utf8'))
          .trim()
          .split(/\r?\n/)
          .map(Number);
        if (pids.length >= 3 && pids[2]! > 0) {
          pyPidDirWatch = pids[2]!;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(pyPidDirWatch).toBeGreaterThan(0);
      await fs.promises.rm(stateDirB, { recursive: true, force: true });
      const dirRemovalExitDeadline = Date.now() + 3_000;
      while (isPidAlive(pyPidDirWatch) && Date.now() < dirRemovalExitDeadline) {
        await new Promise((r) => setTimeout(r, 40));
      }
      expect(isPidAlive(pyPidDirWatch)).toBe(false);
    }

    // 3. MEDIUM-5 & H-1: deliverGuestClaudeProtocolUrl fails closed on non-JSON / missing boolean ok,
    //    and relayGuestLoopbackOAuthCallback sets ok=false when chained claude:// delivery fails!
    let claudeUriStdout = 'MALFORMED_NON_JSON_OUTPUT\n';
    const oauthProfile = createValidTestProfile({ runtimeMode: 'local-vm' });
    const oauthMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: path.join(tempRoot, 'm5-h1-lima'),
      autoExecLima: true,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        if (args[0] === 'list' && args[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Running' })}\n`,
            stderr: '',
          };
        }
        const wrapperIdx = args.findIndex((a) => a.endsWith('/bin/claudedeck-oauth-deliver'));
        if (wrapperIdx >= 0) {
          const subcmd = args[wrapperIdx + 1];
          if (subcmd === 'claude-uri') {
            return { stdout: claudeUriStdout, stderr: '' };
          }
          if (subcmd === 'http-loopback') {
            return {
              stdout: `${JSON.stringify({
                ok: true,
                statusCode: 302,
                contentType: 'text/plain',
                bodyPreview: 'Redirecting',
                redirectLocation: 'claude://claude.ai/oauth/callback?code=c1&state=s1',
              })}\n`,
              stderr: '',
            };
          }
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(oauthMgr);

    const malformedProtoRes = await oauthMgr.deliverGuestClaudeProtocolUrl(
      oauthProfile.id,
      'claude://claude.ai/oauth/callback?code=c1',
    );
    expect(malformedProtoRes.ok).toBe(false);
    expect(malformedProtoRes.detail).toMatch(/malformed non-JSON/i);

    claudeUriStdout = '{"detail":"missing boolean ok field"}\n';
    const missingBoolOkRes = await oauthMgr.deliverGuestClaudeProtocolUrl(
      oauthProfile.id,
      'claude://claude.ai/oauth/callback?code=c1',
    );
    expect(missingBoolOkRes.ok).toBe(false);

    // Chained 302 -> claude:// when claude-uri delivery fails MUST report ok: false & deliveredClaudeProtocol: false!
    const chainedFailRes = await oauthMgr.relayGuestLoopbackOAuthCallback(oauthProfile.id, {
      url: 'http://localhost:45123/callback?code=pkce_1',
    });
    expect(chainedFailRes.statusCode).toBe(302);
    expect(chainedFailRes.deliveredClaudeProtocol).toBe(false);
    expect(chainedFailRes.ok).toBe(false);

    claudeUriStdout = '{"ok":true,"detail":"Delivered cleanly."}\n';
    const chainedSuccessRes = await oauthMgr.relayGuestLoopbackOAuthCallback(oauthProfile.id, {
      url: 'http://localhost:45123/callback?code=pkce_1',
    });
    expect(chainedSuccessRes.deliveredClaudeProtocol).toBe(true);
    expect(chainedSuccessRes.ok).toBe(true);

    // 4. H-3: pollGuestClaudeStreamEvents passes { assumeRunningIfActive: true } to resolveRunningLimaExecutionContext
    const resolveCtxSpy = vi
      .spyOn(
        oauthMgr as unknown as {
          resolveRunningLimaExecutionContext: (opts?: {
            assumeRunningIfActive?: boolean;
          }) => Promise<unknown>;
        },
        'resolveRunningLimaExecutionContext',
      )
      .mockResolvedValueOnce(null);
    await oauthMgr.pollGuestClaudeStreamEvents(oauthProfile, 0);
    expect(resolveCtxSpy).toHaveBeenCalledWith({ assumeRunningIfActive: true });
    resolveCtxSpy.mockRestore();

    // 5. H-4: start() passes --proxy-url http://192.168.5.2:<dedicatedMixedPort> during initial guest package provisioning
    //    AND dropFilesToGuestVnc resolves /run/claudedeck/<id>/ns-inner.pid + pgrep -P fallback!
    const portRes = await reserveDistinctFreeMixedPorts(1, 232);
    const [h4MixedPort] = portRes.mixedPorts as [number];
    const h4VncPort = deriveProfileNetworkAllocation(h4MixedPort).workspaceVncPort;
    const h4Profile = createValidTestProfile({
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-h4-proxy',
        expectedCountryCode: 'US',
        dedicatedMixedPort: h4MixedPort,
        dedicatedDnsPort: h4MixedPort + 1000,
      },
    });
    let capturedInstallCmd: string[] = [];
    let capturedDropScript = '';
    const simRfbSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simRfbSockets.add(sock);
      sock.on('close', () => simRfbSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbListening = false;

    try {
      const h4Mgr = new ProfileRuntimeManager({
        workRootDir,
        hostHomeDir: fakeHomeDir,
        limaHomeDir: path.join(tempRoot, 'h4-lima-home'),
        autoExecLima: true,
        enableWsVncBridge: false,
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
          if (argv.some((a) => a.includes('READY_NEEDS_COMPACT'))) {
            return { stdout: 'MISSING\n', stderr: '' };
          }
          if (argv.includes('/opt/claudedeck/guest/install-claude-guest.sh')) {
            capturedInstallCmd = argv;
            return { stdout: 'provisioned\n', stderr: '' };
          }
          if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
            await portRes.releaseAll();
            if (!simRfbListening) {
              await new Promise<void>((r) => simRfb.listen(h4VncPort, '127.0.0.1', () => r()));
              simRfbListening = true;
            }
            return { stdout: 'started\n', stderr: '' };
          }
          if (argv.some((a) => a.includes('workspace.vncsecret'))) {
            return { stdout: 'H4Secret\n', stderr: '' };
          }
          if (argv.some((a) => a.includes('xwininfo -root'))) {
            capturedDropScript = argv[argv.indexOf('-c') + 1] ?? '';
            return { stdout: 'CLAUDEDECK_DROP_METHOD=xdnd\n', stderr: '' };
          }
          return { stdout: '', stderr: '' };
        },
      });
      activeManagers.push(h4Mgr);

      await portRes.releaseAll();
      await h4Mgr.start(h4Profile);
      expect(capturedInstallCmd).toContain('/opt/claudedeck/guest/install-claude-guest.sh');
      expect(capturedInstallCmd).toContain('--proxy-url');
      expect(capturedInstallCmd).toContain(`http://192.168.5.2:${h4MixedPort}`);

      const cleanDropFile = path.join(projectDir, 'clean-drop.txt');
      await fs.promises.writeFile(cleanDropFile, 'ok\n', 'utf8');
      await h4Mgr.dropFilesToGuestVnc(h4Profile, {
        profileId: h4Profile.id,
        dropX: 400,
        dropY: 300,
        files: [{ name: 'clean-drop.txt', hostPath: cleanDropFile }],
      });
      expect(capturedDropScript).toContain('/run/claudedeck/${PROFILE_ID}/ns-inner.pid');
      expect(capturedDropScript).toContain('pgrep -P "${PARENT_NS_PID}"');

      // 6. MEDIUM-3: Expanded isForbiddenHostPath blocks all sensitive dotfiles, keychains, and Claude-VM app data dirs
      const blockedRelativeFiles = [
        path.join('.claude', 'credentials.json'),
        '.claude.json',
        path.join('.config', 'gh', 'hosts.yml'),
        '.netrc',
        '.git-credentials',
        '.npmrc',
        '.pypirc',
        path.join('Library', 'Keychains', 'login.keychain-db'),
        path.join('Library', 'Application Support', 'Claude-VM', 'state.json'),
        path.join('Library', 'Application Support', 'claudedeck-desktop', 'state.json'),
        path.join('AppData', 'Roaming', 'Claude-VM', 'state.json'),
        path.join('AppData', 'Local', 'Claude-VM', 'state.json'),
      ];
      for (const rel of blockedRelativeFiles) {
        const fullBlockedPath = path.join(fakeHomeDir, rel);
        await fs.promises.mkdir(path.dirname(fullBlockedPath), { recursive: true });
        await fs.promises.writeFile(fullBlockedPath, 'SECRET\n', 'utf8');

        await expect(
          h4Mgr.pushHostFileToGuest(h4Profile, {
            hostFilePath: fullBlockedPath,
            root: 'downloads',
          }),
        ).rejects.toThrow(/protected host/i);

        await expect(
          h4Mgr.dropFilesToGuestVnc(h4Profile, {
            profileId: h4Profile.id,
            dropX: 200,
            dropY: 200,
            files: [{ name: path.basename(fullBlockedPath), hostPath: fullBlockedPath }],
          }),
        ).rejects.toThrow(/安全策略拦截/);
      }

      await h4Mgr.stop(h4Profile.id);
    } finally {
      await portRes.releaseAll();
      for (const s of simRfbSockets) s.destroy();
      if (simRfbListening) {
        await new Promise<void>((r) => simRfb.close(() => r()));
      }
    }
  });

  it('P0-2: completely isolates remote-vps profiles from local Lima VM commands across all runtime operations', async () => {
    const serverToken = 'p02-remote-vps-isolation-token-123456';
    const tunnelServer = new TunnelServer({ token: serverToken });
    activeServers.push(tunnelServer);
    const endpoint = await tunnelServer.start();

    const fakeLimaRoot = path.join(tempRoot, 'p02-lima-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const limaInvocations: Array<{ bin: string; args: string[] }> = [];
    const manager = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      secretLookup: async (secretId) => (secretId === 'sec-p02-remote' ? serverToken : null),
      limaCommandRunner: async (bin, args) => {
        limaInvocations.push({ bin, args: [...args] });
        throw new Error(`Unexpected limactl call for remote-vps: ${args.join(' ')}`);
      },
    });
    activeManagers.push(manager);

    const remoteProfile = createValidTestProfile({
      name: 'Remote VPS Isolated Profile',
      runtimeMode: 'remote-vps',
      remoteVps: {
        endpointUrl: endpoint.endpointUrl,
        pinnedCertSha256: endpoint.fingerprintSha256,
        credentialSecretId: 'sec-p02-remote',
      },
    });

    // 1. start(), openSurface(), and inspectDiagnostics() succeed over WSS tunnel with zero limactl calls
    const started = await manager.start(remoteProfile);
    expect(started.status).toBe('running');
    expect(started.tunnelConnected).toBe(true);
    expect(started.limaVmName).toBeUndefined();
    const surfaceUpdated = await manager.openSurface(remoteProfile.id, 'diagnostics');
    expect(surfaceUpdated.activeSurfaces).toContain('diagnostics');

    // 2. Background pollers & watchers are strict no-ops for remote-vps (never invoke limactl)
    expect(await manager.pollGuestClaudeStreamEvents(remoteProfile, 42)).toEqual({
      events: [],
      nextByteOffset: 42,
    });
    expect(await manager.probeGuestClaudeAuthTelemetry(remoteProfile)).toBeNull();
    expect(await manager.pollGuestOpenUrlEvents(remoteProfile, 12)).toEqual({
      events: [],
      nextByteOffset: 12,
    });
    expect(
      manager.watchGuestOpenUrlEvents(remoteProfile, {
        onEvent: () => undefined,
      }),
    ).toBeNull();

    // 3. Local-only VM operations fail closed with descriptive errors and zero limactl calls
    const hostSampleFile = path.join(projectDir, 'p02-sample.txt');
    await fs.promises.writeFile(hostSampleFile, 'hello-p02\n', 'utf8');
    const tinyValidPng = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from([0x00, 0x00, 0x00, 0x0d]),
      Buffer.from('IHDR', 'ascii'),
      Buffer.from([0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20]),
    ]);

    await expect(
      manager.dropFilesToGuestVnc(remoteProfile, {
        profileId: remoteProfile.id,
        dropX: 100,
        dropY: 100,
        files: [{ name: 'p02-sample.txt', hostPath: hostSampleFile }],
      }),
    ).rejects.toThrow(/remote-vps/i);

    await expect(
      manager.pasteImageToGuestVnc(remoteProfile, {
        pngBase64: tinyValidPng.toString('base64'),
      }),
    ).rejects.toThrow(/local VM profile/i);

    await expect(manager.listGuestFiles(remoteProfile)).rejects.toThrow(/remote-vps/i);
    await expect(
      manager.pullGuestFileToHost(remoteProfile, {
        root: 'downloads',
        relativePath: 'report.txt',
        destHostFilePath: path.join(tempRoot, 'pulled-remote.txt'),
      }),
    ).rejects.toThrow(/remote-vps/i);
    await expect(
      manager.pushHostFileToGuest(remoteProfile, {
        hostFilePath: hostSampleFile,
        root: 'downloads',
      }),
    ).rejects.toThrow(/remote-vps/i);
    await expect(
      manager.manageProfileSnapshots(remoteProfile, { action: 'list' }),
    ).rejects.toThrow(/remote-vps/i);
    await expect(manager.openGuestTerminalPty(remoteProfile)).rejects.toThrow(
      /local-vm, local-container, or preview-sandbox/i,
    );
    await expect(manager.launchHostTerminal(remoteProfile.id)).rejects.toThrow(/remote-vps/i);
    await expect(
      manager.deliverGuestClaudeProtocolUrl(remoteProfile, 'claude://auth?code=abc'),
    ).rejects.toThrow(/remote-vps/i);
    await expect(
      manager.relayGuestLoopbackOAuthCallback(remoteProfile, {
        url: 'http://127.0.0.1:43210/callback?code=xyz',
      }),
    ).rejects.toThrow(/remote-vps/i);

    // 4. stop() and removeProfileArtifacts() clean up remote-vps without touching Lima
    const stopped = await manager.stop(remoteProfile.id);
    expect(stopped.status).toBe('stopped');
    await manager.removeProfileArtifacts(remoteProfile.id);

    expect(limaInvocations).toEqual([]);
  });

  it('keeps base VM warm with 20m idle auto-poweroff on stopAll({ stopBaseVm: false, armIdleVmShutdownMinutes: 20 }), disarms on cancel/start, and stops immediately on stopAll({ stopBaseVm: true })', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'warm-vm-idle-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const portRes = await reserveDistinctFreeMixedPorts(1, 210);
    const mixedPort = portRes.mixedPorts[0]!;
    const vncPort = deriveProfileNetworkAllocation(mixedPort).workspaceVncPort;
    const simSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simSockets.add(sock);
      sock.on('close', () => simSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbBound = false;

    let vmRunning = true;
    const calls: Array<{ args: string[] }> = [];

    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        calls.push({ args: argv });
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
          return { stdout: 'READY\n', stderr: '' };
        }
        if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
          if (!simRfbBound) {
            await portRes.releaseForVncPort(vncPort);
            await new Promise<void>((resolve, reject) => {
              simRfb.once('error', reject);
              simRfb.listen(vncPort, '127.0.0.1', () => {
                simRfbBound = true;
                resolve();
              });
            });
          }
          return { stdout: 'started-ns', stderr: '' };
        }
        if (argv.some((a) => a.includes('workspace.vncsecret'))) {
          return { stdout: 'WarmSec1\n', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    const localProfile = createValidTestProfile({
      name: 'Warm Base VM Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-warm-vm',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort,
        dedicatedDnsPort: mixedPort + 1000,
      },
    });

    try {
      // 1. Validate minutes bounds strictly (1..120 integer)
      await expect(mgr.armBaseVmIdleShutdown(0)).rejects.toThrow(/1 and 120/);
      await expect(mgr.armBaseVmIdleShutdown(-5)).rejects.toThrow(/1 and 120/);
      await expect(mgr.armBaseVmIdleShutdown(121)).rejects.toThrow(/1 and 120/);
      await expect(mgr.armBaseVmIdleShutdown(10.5)).rejects.toThrow(/1 and 120/);

      // 2. Starting local VM profile disarms any pre-existing idle shutdown timer on running base VM
      await portRes.releaseAll();
      await mgr.start(localProfile);
      expect(mgr.getStatus(localProfile.id)?.status).toBe('running');
      const disarmOnStartCalls = calls.filter((c) =>
        c.args.some(
          (a) =>
            a.includes('systemctl stop claudedeck-idle-poweroff.timer') &&
            !a.includes('systemd-run'),
        ),
      );
      expect(disarmOnStartCalls.length).toBeGreaterThanOrEqual(1);

      // Verify POSIX sh syntax of cancel script on non-Windows
      if (process.platform !== 'win32') {
        const cancelScript = disarmOnStartCalls[0]!.args[disarmOnStartCalls[0]!.args.indexOf('-c') + 1]!;
        const syn = await execFileAsync('sh', ['-n', '-c', cancelScript]);
        expect(syn.stderr).toBe('');
      }

      // 3. stopAll({ stopBaseVm: false, armIdleVmShutdownMinutes: 20 }) stops profile runtimes,
      //    does NOT stop claudedeck-base, and arms detached idle auto-poweroff for 20 minutes!
      const beforeKeepWarmCount = calls.length;
      await mgr.stopAll({ stopBaseVm: false, armIdleVmShutdownMinutes: 20 });
      const keepWarmCalls = calls.slice(beforeKeepWarmCount);

      expect(mgr.getStatus(localProfile.id)?.status).toBe('stopped');
      expect(vmRunning).toBe(true);
      expect(
        keepWarmCalls.some((c) => c.args[0] === 'stop' && c.args[1] === 'claudedeck-base'),
      ).toBe(false);
      expect(
        keepWarmCalls.some((c) => c.args.some((a) => a.includes('socat-dns-udp.pid'))),
      ).toBe(true);

      const armCall = keepWarmCalls.find((c) =>
        c.args.some((a) => a.includes('systemd-run --unit=claudedeck-idle-poweroff')),
      );
      expect(armCall).toBeDefined();
      expect(armCall!.args.slice(-2)).toEqual(['20', '1200']);
      const armScript = armCall!.args[armCall!.args.indexOf('-c') + 1]!;
      expect(armScript).toContain('--on-active="${MINUTES}m"');
      expect(armScript).toContain('--timer-property=AccuracySec=15s');
      expect(armScript).toContain('ns-inner.pid');
      expect(armScript).toContain('Xvfb');
      expect(armScript).toContain('/sbin/poweroff');
      expect(armScript).toContain('nohup setsid /bin/sh -c');
      expect(armScript).toContain('</dev/null >/dev/null 2>&1');
      expect(armScript).toContain('/run/claudedeck-idle-poweroff.pid');

      if (process.platform !== 'win32') {
        const syn = await execFileAsync('sh', ['-n', '-c', armScript]);
        expect(syn.stderr).toBe('');
      }

      // 4. Explicit cancelBaseVmIdleShutdown() disarms systemd unit and fallback pidfile
      const beforeCancelCount = calls.length;
      await mgr.cancelBaseVmIdleShutdown();
      const cancelCalls = calls.slice(beforeCancelCount);
      const explicitCancel = cancelCalls.find((c) =>
        c.args.some(
          (a) =>
            a.includes('systemctl stop claudedeck-idle-poweroff.timer') &&
            a.includes('systemctl reset-failed claudedeck-idle-poweroff.timer') &&
            a.includes('/run/claudedeck-idle-poweroff.pid'),
        ),
      );
      expect(explicitCancel).toBeDefined();

      // 5. stopAll({ stopBaseVm: true }) stops base VM cleanly
      await mgr.stopAll({ stopBaseVm: true });
      expect(vmRunning).toBe(false);
      expect(
        calls.some((c) => c.args[0] === 'stop' && c.args[1] === 'claudedeck-base'),
      ).toBe(true);

      // 6. Calling armBaseVmIdleShutdown / cancelBaseVmIdleShutdown when VM is stopped is a safe no-op
      const beforeStoppedCount = calls.length;
      await mgr.armBaseVmIdleShutdown(20);
      await mgr.cancelBaseVmIdleShutdown();
      const stoppedCalls = calls.slice(beforeStoppedCount);
      expect(stoppedCalls.every((c) => c.args[0] === 'list')).toBe(true);
    } finally {
      await portRes.releaseAll();
      for (const s of simSockets) s.destroy();
      if (simRfbBound) {
        await new Promise<void>((r) => simRfb.close(() => r()));
      }
    }
  });

  it('Direction B1: validates PNG magic/IHDR/12MiB bounds in pasteImageToGuestVnc, supports preview-sandbox, rejects remote-vps, and pipes raw PNG over stdin to limactl', async () => {
    const buildMinimalPng = (width: number, height: number, extraBytes = 0): Buffer => {
      const header = Buffer.alloc(24 + extraBytes);
      // 8-byte PNG signature
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(header, 0);
      // IHDR length (13) + chunk type 'IHDR' + width + height
      header.writeUInt32BE(13, 8);
      header.write('IHDR', 12, 'ascii');
      header.writeUInt32BE(width, 16);
      header.writeUInt32BE(height, 20);
      return header;
    };

    const previewProfile = createValidTestProfile({
      name: 'Preview PNG Profile',
      runtimeMode: 'preview-sandbox',
    });
    const remoteProfile = createValidTestProfile({
      name: 'Remote PNG Profile',
      runtimeMode: 'remote-vps',
    });

    const previewMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      verifyEgress: async () => createVerifiedEgress(),
    });
    activeManagers.push(previewMgr);

    // 1. Rejects empty, invalid base64, invalid PNG magic, >12 MiB payload, and remote-vps
    await expect(
      previewMgr.pasteImageToGuestVnc(previewProfile, { pngBase64: '' }),
    ).rejects.toThrow(/non-empty/i);
    await expect(
      previewMgr.pasteImageToGuestVnc(previewProfile, {
        pngBase64: Buffer.from('not-a-png-file').toString('base64'),
      }),
    ).rejects.toThrow(/8-byte PNG signature/i);

    const oversizedPng = buildMinimalPng(640, 480, 12 * 1024 * 1024);
    await expect(
      previewMgr.pasteImageToGuestVnc(previewProfile, {
        pngBase64: oversizedPng.toString('base64'),
      }),
    ).rejects.toThrow(/exceeds maximum allowed size/i);

    const validPng = buildMinimalPng(1280, 720, 32);
    const validPngB64 = validPng.toString('base64');

    await expect(
      previewMgr.pasteImageToGuestVnc(remoteProfile, { pngBase64: validPngB64 }),
    ).rejects.toThrow(/local VM profile/i);

    // 2. preview-sandbox extracts IHDR dimensions when omitted or 0, and respects explicit dimensions
    const previewFromIhdr = await previewMgr.pasteImageToGuestVnc(previewProfile, {
      pngBase64: validPngB64,
    });
    expect(previewFromIhdr).toEqual({
      ok: true,
      method: 'xclip-image',
      width: 1280,
      height: 720,
      detail: 'Preview sandbox clipboard PNG staged',
    });

    const previewZeroFallback = await previewMgr.pasteImageToGuestVnc(previewProfile, {
      pngBase64: validPngB64,
      width: 0,
      height: 0,
    });
    expect(previewZeroFallback.width).toBe(1280);
    expect(previewZeroFallback.height).toBe(720);

    const previewExplicitDims = await previewMgr.pasteImageToGuestVnc(previewProfile, {
      pngBase64: validPngB64,
      width: 640,
      height: 360,
    });
    expect(previewExplicitDims.width).toBe(640);
    expect(previewExplicitDims.height).toBe(360);

    // 3. Local Lima VM pipes raw PNG bytes strictly over stdin (never in CLI args) and parses xclip-image / staged-fallback
    const fakeLimaRoot = path.join(tempRoot, 'paste-png-lima-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const portRes = await reserveDistinctFreeMixedPorts(1, 218);
    const mixedPort = portRes.mixedPorts[0]!;
    const vncPort = deriveProfileNetworkAllocation(mixedPort).workspaceVncPort;
    const simSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simSockets.add(sock);
      sock.on('close', () => simSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbBound = false;

    let pasteMode: 'xclip-image' | 'staged-fallback' = 'xclip-image';
    let capturedPasteArgs: string[] = [];
    let capturedPasteStdin: Buffer | undefined;

    const vmMgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args, opts) => {
        const argv = [...args];
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Running' })}\n`,
            stderr: '',
          };
        }
        if (argv.some((a) => a.includes('echo READY'))) {
          return { stdout: 'READY\n', stderr: '' };
        }
        if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
          if (!simRfbBound) {
            await portRes.releaseForVncPort(vncPort);
            await new Promise<void>((resolve, reject) => {
              simRfb.once('error', reject);
              simRfb.listen(vncPort, '127.0.0.1', () => {
                simRfbBound = true;
                resolve();
              });
            });
          }
          return { stdout: 'started-ns', stderr: '' };
        }
        if (argv.some((a) => a.includes('workspace.vncsecret'))) {
          return { stdout: 'ClipSec9\n', stderr: '' };
        }
        if (argv.some((a) => a.includes('CLAUDEDECK_CLIP_METHOD=xclip-image'))) {
          capturedPasteArgs = argv;
          capturedPasteStdin = opts.stdin;
          return {
            stdout:
              pasteMode === 'xclip-image'
                ? 'CLAUDEDECK_CLIP_METHOD=xclip-image\n'
                : 'CLAUDEDECK_CLIP_METHOD=staged-fallback\n',
            stderr: '',
          };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(vmMgr);

    const localProfile = createValidTestProfile({
      name: 'Local VM PNG Paste Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-png-paste',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort,
        dedicatedDnsPort: mixedPort + 1000,
      },
    });

    try {
      // Stopped local VM profile fails closed
      await expect(
        vmMgr.pasteImageToGuestVnc(localProfile, { pngBase64: validPngB64 }),
      ).rejects.toThrow(/not running/i);

      await portRes.releaseAll();
      await vmMgr.start(localProfile);

      // xclip-image success path
      const xclipRes = await vmMgr.pasteImageToGuestVnc(localProfile, {
        profileId: localProfile.id,
        pngBase64: validPngB64,
      });
      expect(xclipRes).toEqual({
        ok: true,
        method: 'xclip-image',
        width: 1280,
        height: 720,
        detail: 'PNG placed into guest X11 clipboard',
      });

      // Raw PNG bytes were piped over stdin and NEVER placed in CLI args
      expect(capturedPasteStdin).toBeInstanceOf(Buffer);
      expect(capturedPasteStdin!.equals(validPng)).toBe(true);
      expect(capturedPasteArgs.join(' ')).not.toContain(validPngB64);

      const pasteScript = capturedPasteArgs[capturedPasteArgs.indexOf('-c') + 1]!;
      expect(pasteScript).toContain('/run/claudedeck/${PROFILE_ID}/ns-inner.pid');
      expect(pasteScript).toContain('nsenter -t "${INNER_PID}" --mount --uts --ipc --net --pid');
      expect(pasteScript).toContain('xclip -selection clipboard -t image/png -i "${INNER_TMP_PNG}" </dev/null >/dev/null 2>&1');
      expect(pasteScript).toContain('timeout 2 xclip -o -selection clipboard -t TARGETS');
      expect(pasteScript).toContain('Downloads/clipboard-${TS_SLUG}.png');

      if (process.platform !== 'win32') {
        const syn = await execFileAsync('bash', ['-n', '-c', pasteScript]);
        expect(syn.stderr).toBe('');
      }

      // staged-fallback path when xclip is unavailable
      pasteMode = 'staged-fallback';
      const fallbackRes = await vmMgr.pasteImageToGuestVnc(localProfile, {
        pngBase64: validPngB64,
      });
      expect(fallbackRes).toEqual({
        ok: true,
        method: 'staged-fallback',
        width: 1280,
        height: 720,
        detail: 'Staged PNG into guest Downloads',
      });

      await vmMgr.stop(localProfile.id);
    } finally {
      await portRes.releaseAll();
      for (const s of simSockets) s.destroy();
      if (simRfbBound) {
        await new Promise<void>((r) => simRfb.close(() => r()));
      }
    }
  });

  it('Wave 4 hardening: eliminates root symlink TOCTOU in pasteImageToGuestVnc, dropFilesToGuestVnc, and pushHostFileToGuest, fixes xclip races/hangs, and enforces 0600 perms', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'wave4-toctou-lima-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const portRes = await reserveDistinctFreeMixedPorts(1, 236);
    const mixedPort = portRes.mixedPorts[0]!;
    const vncPort = deriveProfileNetworkAllocation(mixedPort).workspaceVncPort;
    const simSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simSockets.add(sock);
      sock.on('close', () => simSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbBound = false;

    let capturedPasteScript = '';
    let capturedDropScript = '';
    let capturedPushPyScript = '';

    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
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
        if (argv.some((a) => a.includes('echo READY'))) {
          return { stdout: 'READY\n', stderr: '' };
        }
        if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
          if (!simRfbBound) {
            await portRes.releaseForVncPort(vncPort);
            await new Promise<void>((resolve, reject) => {
              simRfb.once('error', reject);
              simRfb.listen(vncPort, '127.0.0.1', () => {
                simRfbBound = true;
                resolve();
              });
            });
          }
          return { stdout: 'started-ns\n', stderr: '' };
        }
        if (argv.some((a) => a.includes('workspace.vncsecret'))) {
          return { stdout: 'W4Sec123\n', stderr: '' };
        }
        if (argv.some((a) => a.includes('CLAUDEDECK_CLIP_METHOD=xclip-image'))) {
          capturedPasteScript = argv[argv.indexOf('-c') + 1] ?? '';
          return { stdout: 'CLAUDEDECK_CLIP_METHOD=xclip-image\n', stderr: '' };
        }
        if (argv.some((a) => a.includes('xwininfo -root'))) {
          capturedDropScript = argv[argv.indexOf('-c') + 1] ?? '';
          return { stdout: 'CLAUDEDECK_DROP_METHOD=xdnd\n', stderr: '' };
        }
        if (argv.includes('/usr/bin/python3') && argv.includes('vm')) {
          capturedPushPyScript = argv[argv.indexOf('-c') + 1] ?? '';
          return { stdout: '', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    const profile = createValidTestProfile({
      name: 'Wave4 TOCTOU Hardened Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-wave4-toctou',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort,
        dedicatedDnsPort: mixedPort + 1000,
      },
    });

    try {
      await portRes.releaseAll();
      await mgr.start(profile);

      // 1. pasteImageToGuestVnc: root-only /run/claudedeck-staging, unprivileged nsenter WS_USER, xclip TARGETS retry loop, 0600 fallback, bash -n
      const validPng = Buffer.alloc(32);
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(validPng, 0);
      validPng.writeUInt32BE(13, 8);
      validPng.write('IHDR', 12, 'ascii');
      validPng.writeUInt32BE(800, 16);
      validPng.writeUInt32BE(600, 20);

      await mgr.pasteImageToGuestVnc(profile, {
        profileId: profile.id,
        pngBase64: validPng.toString('base64'),
      });

      expect(capturedPasteScript).toContain('ROOT_STAGE_DIR="/run/claudedeck-staging"');
      expect(capturedPasteScript).toContain('install -d -m 0700 -o root -g root "${ROOT_STAGE_DIR}"');
      expect(capturedPasteScript).toContain('trap cleanup EXIT');
      expect(capturedPasteScript).toContain(
        'nsenter -t "${INNER_PID}" --mount --uts --ipc --net --pid -- runuser -u "${WS_USER}" -- env -i',
      );
      expect(capturedPasteScript).toContain('< "${ROOT_TMP_PNG}"');
      expect(capturedPasteScript).toContain('for _attempt in 1 2 3 4 5 6; do');
      expect(capturedPasteScript).toContain('timeout 2 xclip -o -selection clipboard -t TARGETS');
      expect(capturedPasteScript).toContain('sleep 0.05');
      expect(capturedPasteScript).toContain('umask 077');
      expect(capturedPasteScript).toContain('chmod 0600 "${TMP_DST_PNG}"');
      expect(capturedPasteScript).not.toContain('WS_ROOT');
      expect(capturedPasteScript).not.toContain('chown ');
      expect(capturedPasteScript).not.toContain('0644');

      // 2. dropFilesToGuestVnc: root-only /run/claudedeck-staging, unprivileged nsenter WS_USER transfer, DEVNULL xclip fallback
      const dropHostFile = path.join(projectDir, 'wave4-drop.txt');
      await fs.promises.writeFile(dropHostFile, 'wave4-drop-payload\n', 'utf8');
      await mgr.dropFilesToGuestVnc(profile, {
        profileId: profile.id,
        dropX: 500,
        dropY: 400,
        files: [{ name: 'wave4-drop.txt', hostPath: dropHostFile }],
      });

      expect(capturedDropScript).toContain('ROOT_STAGE_PARENT="/run/claudedeck-staging"');
      expect(capturedDropScript).toContain('install -d -m 0700 -o root -g root "${ROOT_STAGE_PARENT}"');
      expect(capturedDropScript).toContain(
        'nsenter -t "${NPID}" -m -u -i -n -p -- runuser -u "${WS_USER}" -- env -i HOME="/home/${WS_USER}" USER="${WS_USER}" LOGNAME="${WS_USER}" PATH="/usr/bin:/bin" /bin/bash -c "${INNER_DROP_STAGE_SCRIPT}" -- "${fname}" < "${src}"',
      );
      expect(capturedDropScript).toContain('stdin=subprocess.DEVNULL');
      expect(capturedDropScript).toContain('stdout=subprocess.DEVNULL');
      expect(capturedDropScript).toContain('stderr=subprocess.DEVNULL');
      expect(capturedDropScript).not.toContain('WS_ROOT');
      expect(capturedDropScript).not.toContain('chown ');
      expect(capturedDropScript).not.toContain('0644');

      // 3. pushHostFileToGuest: fd-only O_NOFOLLOW | O_DIRECTORY traversal, dir_fd, fchown, fchmod 0o600, zero pathname chown/chmod/makedirs/shutil
      const pushHostFile = path.join(projectDir, 'wave4-push.bin');
      const pushPayload = Buffer.from('wave4-fd-only-push-payload\n\x00\xfe', 'binary');
      await fs.promises.writeFile(pushHostFile, pushPayload);
      await mgr.pushHostFileToGuest(profile, {
        hostFilePath: pushHostFile,
        root: 'downloads',
        guestFileName: 'safe-file.bin',
      });

      expect(capturedPushPyScript).toContain('os.O_DIRECTORY | os.O_NOFOLLOW');
      expect(capturedPushPyScript).toContain(
        'os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target_dir_fd',
      );
      expect(capturedPushPyScript).toContain('os.fchown(');
      expect(capturedPushPyScript).toContain('os.fchmod(');
      expect(capturedPushPyScript).toContain(
        'os.replace(part_name, dest_name, src_dir_fd=target_dir_fd, dst_dir_fd=target_dir_fd)',
      );
      expect(capturedPushPyScript).not.toMatch(/\bos\.chown\(/);
      expect(capturedPushPyScript).not.toMatch(/\bos\.chmod\(/);
      expect(capturedPushPyScript).not.toContain('os.makedirs');
      expect(capturedPushPyScript).not.toContain('shutil.copyfile');
      expect(capturedPushPyScript).not.toContain('0o644');

      if (process.platform !== 'win32') {
        // Validate bash syntax of outer AND inner scripts
        expect((await execFileAsync('bash', ['-n', '-c', capturedPasteScript])).stderr).toBe('');
        const innerPasteMatch = capturedPasteScript.match(
          /<<'INNER_PASTE_EOF'\n([\s\S]*?)\nINNER_PASTE_EOF/,
        );
        expect(innerPasteMatch?.[1]).toBeTruthy();
        expect((await execFileAsync('bash', ['-n', '-c', innerPasteMatch![1]!])).stderr).toBe('');

        expect((await execFileAsync('bash', ['-n', '-c', capturedDropScript])).stderr).toBe('');
        const innerDropMatch = capturedDropScript.match(
          /<<'INNER_DROP_EOF'\n([\s\S]*?)\nINNER_DROP_EOF/,
        );
        expect(innerDropMatch?.[1]).toBeTruthy();
        expect((await execFileAsync('bash', ['-n', '-c', innerDropMatch![1]!])).stderr).toBe('');

        const dropPyMatch = capturedDropScript.match(/<<'PYEOF'\n([\s\S]*?)\nPYEOF/);
        expect(dropPyMatch?.[1]).toBeTruthy();
        const dropPyCheck = path.join(tempRoot, 'check-drop-py.py');
        await fs.promises.writeFile(dropPyCheck, dropPyMatch![1]!, 'utf8');
        await execFileAsync('python3', ['-m', 'py_compile', dropPyCheck]);

        // Live-execute pyInstallPushedFile against real filesystem: happy path (0600) + symlink rejections
        const liveRoot = await fs.promises.realpath(
          await fs.promises.mkdtemp(path.join(tempRoot, 'wave4-py-push-')),
        );
        const wsDir = path.join(liveRoot, 'ws');
        await fs.promises.mkdir(wsDir, { recursive: true });
        const stagedSrc = path.join(liveRoot, 'staged-input.bin');
        await fs.promises.writeFile(stagedSrc, pushPayload);

        await execFileAsync('python3', [
          '-c',
          capturedPushPyScript,
          'local',
          profile.id,
          'Downloads',
          'pushed-ok.bin',
          stagedSrc,
          wsDir,
        ]);
        const deliveredPath = path.join(wsDir, 'Downloads', 'pushed-ok.bin');
        expect(fs.readFileSync(deliveredPath)).toEqual(pushPayload);
        expect(fs.statSync(deliveredPath).mode & 0o777).toBe(0o600);
        expect(fs.readdirSync(path.join(wsDir, 'Downloads'))).toEqual(['pushed-ok.bin']);

        // Reject symlinked destination file without modifying symlink target
        const victimFile = path.join(liveRoot, 'victim.txt');
        await fs.promises.writeFile(victimFile, 'UNTOUCHED', 'utf8');
        await fs.promises.symlink(victimFile, path.join(wsDir, 'Downloads', 'evil-dest.bin'));
        await expect(
          execFileAsync('python3', [
            '-c',
            capturedPushPyScript,
            'local',
            profile.id,
            'Downloads',
            'evil-dest.bin',
            stagedSrc,
            wsDir,
          ]),
        ).rejects.toThrow(/Security violation/i);
        expect(fs.readFileSync(victimFile, 'utf8')).toBe('UNTOUCHED');

        // Reject symlinked Downloads directory
        const wsDir2 = path.join(liveRoot, 'ws-sym-dl');
        const outsideDir = path.join(liveRoot, 'outside-dir');
        await fs.promises.mkdir(wsDir2, { recursive: true });
        await fs.promises.mkdir(outsideDir, { recursive: true });
        await fs.promises.symlink(outsideDir, path.join(wsDir2, 'Downloads'));
        await expect(
          execFileAsync('python3', [
            '-c',
            capturedPushPyScript,
            'local',
            profile.id,
            'Downloads',
            'escape.bin',
            stagedSrc,
            wsDir2,
          ]),
        ).rejects.toThrow(/Security violation/i);
        expect(fs.readdirSync(outsideDir)).toEqual([]);

        // Reject symlinked staged source file
        const stagedLink = path.join(liveRoot, 'staged-link.bin');
        await fs.promises.symlink(stagedSrc, stagedLink);
        await expect(
          execFileAsync('python3', [
            '-c',
            capturedPushPyScript,
            'local',
            profile.id,
            'Downloads',
            'from-link.bin',
            stagedLink,
            wsDir,
          ]),
        ).rejects.toThrow(/Security violation/i);
      }

      await mgr.stop(profile.id);
    } finally {
      await portRes.releaseAll();
      for (const s of simSockets) s.destroy();
      if (simRfbBound) {
        await new Promise<void>((r) => simRfb.close(() => r()));
      }
    }
  });

  it('Wave 4 hardening: removeProfileArtifacts skips Lima and pending-purges for remote-vps and preview-sandbox even when runtimes map is empty', async () => {
    const isolatedWorkRoot = path.join(tempRoot, 'wave4-remove-workroot');
    const fakeLimaRoot = path.join(tempRoot, 'wave4-remove-lima-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const limaCalls: string[][] = [];
    const mgr = new ProfileRuntimeManager({
      workRootDir: isolatedWorkRoot,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        limaCalls.push(argv);
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Stopped' })}\n`,
            stderr: '',
          };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    const pendingFile = path.join(isolatedWorkRoot, 'runtimes', '.pending-guest-purges.json');

    // 1. Explicit options.runtimeMode = 'remote-vps' when runtimes.get(id) is absent
    const remoteIdExplicit = crypto.randomUUID();
    const remoteDirExplicit = path.join(isolatedWorkRoot, 'runtimes', remoteIdExplicit);
    await fs.promises.mkdir(remoteDirExplicit, { recursive: true });
    await mgr.removeProfileArtifacts(remoteIdExplicit, { runtimeMode: 'remote-vps' });
    expect(limaCalls).toEqual([]);
    expect(fs.existsSync(pendingFile)).toBe(false);
    expect(fs.existsSync(remoteDirExplicit)).toBe(false);

    // 2. Persisted launch-manifest.json runtimeMode = 'remote-vps' (options omitted, runtimes map empty)
    const remoteIdManifest = crypto.randomUUID();
    const remoteDirManifest = path.join(isolatedWorkRoot, 'runtimes', remoteIdManifest);
    await fs.promises.mkdir(remoteDirManifest, { recursive: true });
    await fs.promises.writeFile(
      path.join(remoteDirManifest, 'launch-manifest.json'),
      JSON.stringify({ profileId: remoteIdManifest, runtimeMode: 'remote-vps' }),
      'utf8',
    );
    await mgr.removeProfileArtifacts(remoteIdManifest);
    expect(limaCalls).toEqual([]);
    expect(fs.existsSync(pendingFile)).toBe(false);
    expect(fs.existsSync(remoteDirManifest)).toBe(false);

    // 3. Persisted launch-manifest.json runtimeMode = 'preview-sandbox' (options omitted, runtimes map empty)
    const previewIdManifest = crypto.randomUUID();
    const previewDirManifest = path.join(isolatedWorkRoot, 'runtimes', previewIdManifest);
    await fs.promises.mkdir(previewDirManifest, { recursive: true });
    await fs.promises.writeFile(
      path.join(previewDirManifest, 'launch-manifest.json'),
      JSON.stringify({ profileId: previewIdManifest, runtimeMode: 'preview-sandbox' }),
      'utf8',
    );
    await mgr.removeProfileArtifacts(previewIdManifest);
    expect(limaCalls).toEqual([]);
    expect(fs.existsSync(pendingFile)).toBe(false);
    expect(fs.existsSync(previewDirManifest)).toBe(false);

    // 4. Control: local-vm profile with runtimes map empty DOES queue deferred purge when VM is stopped
    const localVmId = crypto.randomUUID();
    const localVmDir = path.join(isolatedWorkRoot, 'runtimes', localVmId);
    await fs.promises.mkdir(localVmDir, { recursive: true });
    await fs.promises.writeFile(
      path.join(localVmDir, 'launch-manifest.json'),
      JSON.stringify({ profileId: localVmId, runtimeMode: 'local-vm' }),
      'utf8',
    );
    await mgr.removeProfileArtifacts(localVmId);
    expect(limaCalls.some((c) => c[0] === 'list')).toBe(true);
    expect(fs.existsSync(pendingFile)).toBe(true);
    expect(JSON.parse(fs.readFileSync(pendingFile, 'utf8'))).toEqual([localVmId]);
  });

  it('Wave 4 hardening: armBaseVmIdleShutdown skips while profiles active, stopAll skips arming on stop errors, upgradeGuestPackages/pruneLimaGuestCaches cancel idle timer, and cancel script guards PID recycling', async () => {
    const fakeLimaRoot = path.join(tempRoot, 'wave4-idle-guard-lima-root');
    await fs.promises.mkdir(path.join(fakeLimaRoot, 'lima', 'claudedeck-base'), {
      recursive: true,
    });

    const portRes = await reserveDistinctFreeMixedPorts(1, 240);
    const mixedPort = portRes.mixedPorts[0]!;
    const vncPort = deriveProfileNetworkAllocation(mixedPort).workspaceVncPort;
    const simSockets = new Set<net.Socket>();
    const simRfb = net.createServer((sock) => {
      simSockets.add(sock);
      sock.on('close', () => simSockets.delete(sock));
      sock.on('error', () => sock.destroy());
      sock.write('RFB 003.008\n');
    });
    let simRfbBound = false;

    const calls: string[][] = [];
    const mgr = new ProfileRuntimeManager({
      workRootDir,
      hostHomeDir: fakeHomeDir,
      limaHomeDir: fakeLimaRoot,
      autoExecLima: true,
      enableWsVncBridge: false,
      limactlBinaryOverride: '/opt/homebrew/bin/limactl',
      verifyEgress: async () => createVerifiedEgress(),
      limaCommandRunner: async (_bin, args) => {
        const argv = [...args];
        calls.push(argv);
        if (argv[0] === 'list' && argv[1] === '--json') {
          return {
            stdout: `${JSON.stringify({ name: 'claudedeck-base', status: 'Running' })}\n`,
            stderr: '',
          };
        }
        if (argv.some((a) => a.includes('echo READY'))) {
          return { stdout: 'READY\n', stderr: '' };
        }
        if (argv.includes('/opt/claudedeck/guest/profile-netns-init.sh')) {
          if (!simRfbBound) {
            await portRes.releaseForVncPort(vncPort);
            await new Promise<void>((resolve, reject) => {
              simRfb.once('error', reject);
              simRfb.listen(vncPort, '127.0.0.1', () => {
                simRfbBound = true;
                resolve();
              });
            });
          }
          return { stdout: 'started-ns\n', stderr: '' };
        }
        if (argv.some((a) => a.includes('workspace.vncsecret'))) {
          return { stdout: 'IdleSec1\n', stderr: '' };
        }
        if (argv.includes('--check-versions')) {
          return {
            stdout: `${JSON.stringify({ claudeDesktopVersion: '0.9.6', claudeCodeInstalledVersion: '1.0.70' })}\n`,
            stderr: '',
          };
        }
        return { stdout: '', stderr: '' };
      },
    });
    activeManagers.push(mgr);

    const activeProfile = createValidTestProfile({
      name: 'Wave4 Idle Guard Profile',
      runtimeMode: 'local-vm',
      proxy: {
        mode: 'node',
        targetId: 'node-wave4-idle',
        expectedCountryCode: 'US',
        dedicatedMixedPort: mixedPort,
        dedicatedDnsPort: mixedPort + 1000,
      },
    });

    try {
      await portRes.releaseAll();
      await mgr.start(activeProfile);

      // 1. armBaseVmIdleShutdown MUST short-circuit (zero limactl calls) while a profile is active
      const beforeActiveArm = calls.length;
      await mgr.armBaseVmIdleShutdown(15);
      expect(calls.slice(beforeActiveArm)).toEqual([]);

      // 2. stopAll MUST skip armBaseVmIdleShutdown when a profile stop() fails (errors.length > 0)
      const beforeFailedStopAll = calls.length;
      const stopSpy = vi
        .spyOn(mgr, 'stop')
        .mockRejectedValueOnce(new Error('Simulated profile stop failure'));
      try {
        await expect(
          mgr.stopAll({ stopBaseVm: false, armIdleVmShutdownMinutes: 15 }),
        ).rejects.toThrow(/Simulated profile stop failure/);
      } finally {
        stopSpy.mockRestore();
      }
      const failedStopAllCalls = calls.slice(beforeFailedStopAll);
      expect(
        failedStopAllCalls.some((c) =>
          c.some((a) => a.includes('systemd-run --unit=claudedeck-idle-poweroff')),
        ),
      ).toBe(false);

      // Stop cleanly so VM is now idle
      await mgr.stop(activeProfile.id);

      // 3. upgradeGuestPackages cancels pending idle shutdown BEFORE running --upgrade-claude
      const beforeUpgrade = calls.length;
      await mgr.upgradeGuestPackages({
        proxyUrl: 'http://192.168.5.2:24100',
        upgradeClaudeDesktop: false,
        upgradeClaudeCode: true,
      });
      const upgradeCalls = calls.slice(beforeUpgrade);
      const cancelIdxInUpgrade = upgradeCalls.findIndex((c) =>
        c.some(
          (a) =>
            a.includes('systemctl stop claudedeck-idle-poweroff.timer') &&
            !a.includes('systemd-run'),
        ),
      );
      const runUpgradeIdx = upgradeCalls.findIndex(
        (c) => c.includes('/opt/claudedeck/guest/install-claude-guest.sh') && c.includes('--upgrade-claude'),
      );
      expect(cancelIdxInUpgrade).toBeGreaterThanOrEqual(0);
      expect(runUpgradeIdx).toBeGreaterThan(cancelIdxInUpgrade);

      // Verify PID-recycling guard in cancel script + POSIX sh -n syntax
      const cancelCall = upgradeCalls[cancelIdxInUpgrade]!;
      const cancelScript = cancelCall[cancelCall.indexOf('-c') + 1]!;
      expect(cancelScript).toContain('/proc/${OLD_PID}/cmdline');
      expect(cancelScript).toContain("grep -Eq 'claudedeck|sleep'");
      if (process.platform !== 'win32') {
        expect((await execFileAsync('sh', ['-n', '-c', cancelScript])).stderr).toBe('');
      }

      // 4. pruneLimaGuestCaches cancels pending idle shutdown BEFORE guest cache compaction
      const beforePrune = calls.length;
      await mgr.pruneLimaGuestCaches({ knownProfileIds: [], stoppedProfileIds: [] });
      const pruneCalls = calls.slice(beforePrune);
      const cancelIdxInPrune = pruneCalls.findIndex((c) =>
        c.some(
          (a) =>
            a.includes('systemctl stop claudedeck-idle-poweroff.timer') &&
            !a.includes('systemd-run'),
        ),
      );
      const compactIdxInPrune = pruneCalls.findIndex((c) =>
        c.some((a) => a.includes('KEEP_STAGE="${NL}"')),
      );
      expect(cancelIdxInPrune).toBeGreaterThanOrEqual(0);
      expect(compactIdxInPrune).toBeGreaterThan(cancelIdxInPrune);

      // 5. armBaseVmIdleShutdown when idle also includes PID-recycling guard and passes sh -n
      const beforeIdleArm = calls.length;
      await mgr.armBaseVmIdleShutdown(15);
      const idleArmCall = calls
        .slice(beforeIdleArm)
        .find((c) => c.some((a) => a.includes('systemd-run --unit=claudedeck-idle-poweroff')));
      expect(idleArmCall).toBeDefined();
      const armScript = idleArmCall![idleArmCall!.indexOf('-c') + 1]!;
      expect(armScript).toContain('/proc/${OLD_PID}/cmdline');
      expect(armScript).toContain("grep -Eq 'claudedeck|sleep'");
      if (process.platform !== 'win32') {
        expect((await execFileAsync('sh', ['-n', '-c', armScript])).stderr).toBe('');
      }
    } finally {
      await portRes.releaseAll();
      for (const s of simSockets) s.destroy();
      if (simRfbBound) {
        await new Promise<void>((r) => simRfb.close(() => r()));
      }
    }
  });
});
