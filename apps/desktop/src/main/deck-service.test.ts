import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import type http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import { resolvePinnedMihomoReleaseSpec } from '@claudedeck/proxy-core';
import {
  PINNED_LIMA_VERSION,
  ProfileRuntimeManager,
  resolvePinnedLimaReleaseSpec,
  type GuestOpenUrlEvent,
} from '@claudedeck/runtime-driver';
import {
  LimaInstallInfoSchema,
  LimaInstallResultSchema,
  PrepareBaseVmResultSchema,
  PruneCachesResultSchema,
  StorageDiagnosticsReportSchema,
  buildAutoProxyDedupKey,
  computeProfileSubnetSlot,
  type EmbeddedBrowserBounds,
  type EmbeddedBrowserStateSnapshot,
  type GuestTerminalOutputEvent,
  type PrepareBaseVmInput,
  type Profile,
  type ProxyNode,
  type RuntimeInstanceInfo,
  type WorkbenchNavigationEvent,
} from '@claudedeck/shared';
import {
  DeckService,
  SENSITIVE_OUTBOUND_KEYS,
  extractAndStripNodeSecrets,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
  type MihomoManagerLike,
  type MihomoUnexpectedExitContext,
  type RuntimeDriverLike,
} from './deck-service.js';
import {
  EmbeddedBrowserManager,
  type EmbeddedWebContentsViewConstructorOptions,
  type EmbeddedWebContentsViewLike,
  type HostBaseWindowLike,
} from './embedded-browser-manager.js';
import { awaitBoundedShutdownPromise } from './index.js';
import {
  IsolatedWindowManager,
  type Bounds,
  type ElectronRuntimeLike,
  type IsolatedBrowserWindowLike,
  type IsolatedWindowSessionLike,
} from './isolated-window-manager.js';
import {
  exportEncryptedProfilesBackupAsync,
  importEncryptedProfilesBackupAsync,
  prepareImportedProfiles,
} from './profile-backup.js';
import {
  deepMergeOutboundRecords,
  extractAndStripNodeSecrets as extractSecretsDirect,
  rehydrateProxyNode,
} from './proxy-secrets.js';
import { SecretVault, type SafeStorageAdapter } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';
import {
  defaultFetchHttpsText,
  isForbiddenSubscriptionIp as isForbiddenIpDirect,
  isPrivateOrLoopbackHost as isPrivateHostDirect,
} from './subscription-fetcher.js';

const tempRoots: string[] = [];

function makeWorkspaceTemp(prefix: string): string {
  // Place test project dirs outside $HOME/AppData on Windows (forbidden by validateAuthorizedMount)
  const rawTmp = os.tmpdir();
  const homeDir = os.homedir();
  const appDataRoot = path.join(homeDir, 'AppData');
  const tmpInsideAppData =
    process.platform === 'win32' &&
    rawTmp.toLowerCase().startsWith(appDataRoot.toLowerCase());
  const rootBase = tmpInsideAppData ? homeDir : rawTmp;
  const base = path.join(rootBase, 'claudedeck-service-tests');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, prefix));
  tempRoots.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function createStubMihomo(): MihomoManagerLike {
  let running = false;
  return {
    findBinaryPath: () => '/usr/local/bin/mihomo-stub',
    isRunning: () => running,
    async applyConfig(params) {
      running = params.nodes.length > 0;
      return {
        running,
        binaryPath: '/usr/local/bin/mihomo-stub',
        configPath: '/tmp/mihomo.yaml',
        fallbackBridgePorts: [],
      };
    },
    async stop() {
      running = false;
    },
  };
}

describe('DeckStateStore & DeckService', () => {
  it('resets stale transient profile statuses to stopped on cold startup', () => {
    const dataDir = makeWorkspaceTemp('store-');
    const store1 = new DeckStateStore({ dataDir });
    const nowIso = new Date().toISOString();

    store1.save({
      version: 1,
      profiles: [
        {
          id: '11111111-2222-4333-8444-555555555555',
          name: 'Stale-Running-Profile',
          group: 'Default',
          tags: [],
          notes: '',
          accentColor: '#0ea5e9',
          runtimeMode: 'local-container',
          fingerprint: generateFingerprint(),
          geo: {
            timezoneMode: 'auto-from-proxy',
            localeMode: 'en_US',
            resolvedExitIp: '73.162.10.22',
            resolvedCountryCode: 'US',
            resolvedCity: 'San Jose',
            resolvedAsn: 'AS7922',
            resolvedTimezone: 'America/Los_Angeles',
            resolvedLocale: 'en_US.UTF-8',
            resolvedBrowserLang: 'en-US',
            lastVerifiedAt: nowIso,
          },
          proxy: {
            mode: 'node',
            targetId: null,
            expectedCountryCode: 'US',
            dedicatedMixedPort: 24100,
            dedicatedDnsPort: 34100,
          },
          authorizedMounts: [],
          remoteVps: null,
          claudeAccount: {
            email: null,
            plan: null,
            desktopAuthorized: false,
            codeAuthorized: false,
            autoDispatch: false,
            priority: 100,
            fiveHourUsagePercent: 0,
            sevenDayUsagePercent: 0,
            quotaResetAt: null,
            activeSessionCount: 0,
          },
          status: 'running',
          lastError: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      ],
      proxySources: [],
      proxyNodes: [],
      proxyChains: [],
    });

    // Cold reload must sanitize 'running' -> 'stopped'
    const store2 = new DeckStateStore({ dataDir });
    const loaded = store2.getState();
    expect(loaded.profiles).toHaveLength(1);
    expect(loaded.profiles[0]!.status).toBe('stopped');
  });

  it('orchestrates proxies, chains, mount jailing, identity reset, runtime preflight, and guest security diagnostics', async () => {
    const dataDir = makeWorkspaceTemp('svc-data-');
    // Create an allowed non-dot project directory outside $HOME root
    const projectParent = makeWorkspaceTemp('claudedeck_proj_');
    const validProjectDir = path.join(projectParent, 'acme-webapp');
    fs.mkdirSync(validProjectDir, { recursive: true });

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      probeLatencyFn: async () => 34,
      verifyExitFn: async ({ expectedCountryCode }) => {
        if (expectedCountryCode && expectedCountryCode !== 'US') {
          return {
            ok: false,
            exitIp: '73.162.88.99',
            countryCode: 'US',
            countryName: 'United States',
            city: 'San Jose',
            asn: 'AS7922 Comcast',
            timezone: 'America/Los_Angeles',
            alignedLocale: null,
            alignedBrowserLang: null,
            latencyMs: 39,
            checkedAt: new Date().toISOString(),
            error: `Country mismatch: expected ${expectedCountryCode}, got US`,
          };
        }
        return {
          ok: true,
          exitIp: '73.162.88.99',
          countryCode: 'US',
          countryName: 'United States',
          city: 'San Jose',
          asn: 'AS7922 Comcast',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 39,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      },
    });

    // 1. Import proxy share URIs & build a 2-hop chain
    const proxiesAfterImport = await service.importProxyContent({
      sourceName: 'Test Edge Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'vless://3b219a01-9f30-4e82-9a11-77a9e0011223@sg-relay.example.net:443?security=tls&sni=sg.example.net#SG-Relay',
        'socks5://u1:p1@us-exit.example.net:1080#US-Residential-Exit',
      ].join('\n'),
    });
    expect(proxiesAfterImport.nodes).toHaveLength(2);

    // Reject self-loop chain
    await expect(
      service.saveProxyChain({
        name: 'Broken Loop',
        hopNodeIds: [proxiesAfterImport.nodes[0]!.id, proxiesAfterImport.nodes[0]!.id],
      }),
    ).rejects.toThrow(/duplicate/i);

    const proxiesWithChain = await service.saveProxyChain({
      name: 'SG -> US Chain',
      hopNodeIds: [proxiesAfterImport.nodes[0]!.id, proxiesAfterImport.nodes[1]!.id],
    });
    expect(proxiesWithChain.chains).toHaveLength(1);
    const chainId = proxiesWithChain.chains[0]!.id;

    // 2. Reject forbidden host mounts (root / and $HOME)
    await expect(
      service.createProfile({
        name: 'Bad-Root-Mount',
        group: 'Test',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: chainId,
        expectedCountryCode: 'US',
        initialMounts: [{ hostPath: '/', guestAlias: 'root-fs', readOnly: true }],
      }),
    ).rejects.toThrow(/forbidden/i);

    await expect(
      service.createProfile({
        name: 'Bad-Home-Mount',
        group: 'Test',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: chainId,
        expectedCountryCode: 'US',
        initialMounts: [{ hostPath: os.homedir(), guestAlias: 'my-home', readOnly: true }],
      }),
    ).rejects.toThrow(/forbidden/i);

    // 3. Create valid profile with canonicalized project mount
    const created = await service.createProfile({
      name: 'Claude-Team-US',
      group: 'Production',
      tags: ['us', 'team'],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'chain',
      proxyTargetId: chainId,
      expectedCountryCode: 'US',
      initialMounts: [
        { hostPath: validProjectDir, guestAlias: 'acme-webapp', readOnly: false },
      ],
    });

    expect(created.proxy.dedicatedMixedPort).toBe(24100);
    expect(created.authorizedMounts).toHaveLength(1);

    // 4. Clone profile -> non-correlated hardware identity & distinct port
    const cloned = await service.cloneProfile(created.id);
    expect(cloned.proxy.dedicatedMixedPort).toBe(24101);
    expect(cloned.fingerprint.hostname).not.toBe(created.fingerprint.hostname);
    expect(cloned.fingerprint.macAddress).not.toBe(created.fingerprint.macAddress);
    expect(cloned.fingerprint.machineId).not.toBe(created.fingerprint.machineId);

    // 5. Quick vs Full identity reset
    const beforeQuickUsers = created.fingerprint.guestUsers;
    const afterQuick = await service.resetProfileIdentity(created.id, 'quick');
    expect(afterQuick.fingerprint.guestUsers).toEqual(beforeQuickUsers);
    expect(afterQuick.fingerprint.machineId).not.toBe(created.fingerprint.machineId);

    // 6. Launch runtime (runs preflight egress + TZ/en_US.UTF-8 lock + materializes isolation bundle)
    const runtime = await service.startProfileRuntime(created.id);
    expect(runtime.status).toBe('running');
    expect(runtime.appliedEnv.TZ).toBe('America/Los_Angeles');
    expect(runtime.appliedEnv.LANG).toBe('en_US.UTF-8');
    expect(runtime.mountedPaths).toEqual([
      {
        guestPath: '/workspace/projects/acme-webapp',
        guestAlias: 'acme-webapp',
        readOnly: false,
      },
    ]);
    expect(runtime.bundleDir).toBeTruthy();
    expect(fs.existsSync(path.join(runtime.bundleDir!, 'nftables.conf'))).toBe(true);

    // 7. Verify all security diagnostics pass
    const diag = await service.getProfileDiagnostics(created.id);
    expect(diag.securityChecks.map((c) => c.id)).toEqual([
      'proxy-bound',
      'egress-verified',
      'tz-locale-aligned',
      'mounts-jailed',
      'env-sanitized',
      'guest-cli-flags-clean',
      'vnc-unix-socket-zero-tcp',
      'guest-dmi-permissions',
      'isolated-git-and-mount-paths',
      'clean-hosts-and-doh-dns',
    ]);
    expect(diag.securityChecks.every((c) => c.passed)).toBe(true);

    await service.shutdown();
  });

  it('reports guest policy without launching a VM, exposing host paths, or certifying runtime state', async () => {
    const dataDir = makeWorkspaceTemp('guest-policy-');
    const scripts = path.join(dataDir, 'guest');
    fs.mkdirSync(scripts);
    const filename = path.join(scripts, 'profile-netns-init.sh');
    // Keep this a recognized guest directory if the launcher disappears.
    fs.writeFileSync(path.join(scripts, 'install-claude-guest.sh'), '#!/bin/bash\n');
    const original = fs.readFileSync(path.resolve(__dirname, '../../../../guest/profile-netns-init.sh'), 'utf8');
    fs.writeFileSync(filename, original);
    const service = new DeckService({ dataDir, guestScriptsDir: scripts, mihomoManager: createStubMihomo() });
    const imported = await service.importProxyContent({
      sourceName: 'Diagnostics', kind: 'uri-list', contentOrUrl: 'socks5://n1.example.org:1080#Test',
    });
    const input = {
      name: 'Guest policy', group: 'Test', tags: [], notes: '', accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox' as const, localeMode: 'en_US' as const,
      proxyMode: 'node' as const, proxyTargetId: imported.nodes[0]!.id, initialMounts: [],
      expectedCountryCode: 'US',
    };
    const profile = await service.createProfile(input);
    const getChecks = async () => (await service.getProfileDiagnostics(profile.id)).securityChecks.slice(5);
    const before = service.store.getState();
    const good = await getChecks();
    expect(good).toHaveLength(5);
    expect(good.every((c) => c.passed)).toBe(true);
    expect(good[1]?.detail).toMatch(/policy.*fallback/i);
    expect(JSON.stringify(good)).not.toContain(dataDir);
    expect(JSON.stringify(good)).not.toContain(profile.fingerprint.machineId);
    expect(service.store.getState()).toEqual(before);
    expect(await service.getRuntimeStatus(profile.id)).toBeNull();
    const transport = vi.spyOn(ProfileRuntimeManager.prototype, 'getGuestVncTransport');
    transport.mockReturnValue('tcp');
    expect((await getChecks())[1]).toMatchObject({ passed: false, detail: expect.stringContaining('TCP fallback') });
    transport.mockReturnValue('unix');
    expect((await getChecks())[1]).toMatchObject({ passed: true, detail: expect.stringContaining('at startup') });
    transport.mockRestore();

    // A different packaged launcher must not inherit the results from the previous read.
    fs.writeFileSync(filename, original
      .replace('exec claude-desktop "$@"', 'exec claude-desktop --no-sandbox "$@"')
      .replace('-rfbport -1', '-rfbport 5902')
      .replace('127.0.0.1 localhost', '127.0.0.1 example.org')
      .replace('os.O_EXCL', 'os.O_TRUNC')
      .replace('install -m 0400', 'install -m 0444'));
    expect((await getChecks()).map((c) => c.passed)).toEqual([false, false, false, false, false]);
    fs.writeFileSync(filename, original);

    const clone = await service.cloneProfile(profile.id);
    service.store.mutate((state) => {
      const other = state.profiles.find((p) => p.id === clone.id)!;
      other.fingerprint.hardwareUuid = profile.fingerprint.hardwareUuid;
      const selected = state.profiles.find((p) => p.id === profile.id)!;
      selected.proxy.dedicatedMixedPort = 7890;
      selected.proxy.dedicatedDnsPort = other.proxy.dedicatedDnsPort;
      selected.authorizedMounts = [{ id: 'bad', hostPath: os.homedir(), guestAlias: 'repo', readOnly: true }];
    });
    const invalid = await getChecks();
    expect(invalid.map((c) => c.passed)).toEqual([true, false, false, false, false]);
    expect(JSON.stringify(invalid)).not.toContain(os.homedir());
    fs.unlinkSync(filename);
    expect((await getChecks()).every((c) => !c.passed)).toBe(true);
    await service.shutdown();

    const { resetMockBridgeForTesting, getBridgeApi } = await import('../renderer/bridge/mock-bridge.js');
    resetMockBridgeForTesting();
    try {
      const mock = getBridgeApi({ MODE: 'test' });
      const preview = await mock.createProfile({ ...input, proxyTargetId: null });
      const mockChecks = (await mock.getProfileDiagnostics(preview.id)).securityChecks.slice(5);
      expect(mockChecks.map((c) => c.id)).toEqual(good.map((c) => c.id));
      expect(mockChecks.every((c) => c.detail.includes('Preview'))).toBe(true);
      expect(mockChecks.at(-1)?.passed).toBe(false);
    } finally {
      resetMockBridgeForTesting();
    }
  });

  it('strips password, uuid, and private-key from state.json and getProxiesState() while rehydrating Mihomo in-memory', async () => {
    const dataDir = makeWorkspaceTemp('svc-secrets-');
    let lastMihomoNodes: Array<{ name: string; outboundConfig: Record<string, unknown> }> = [];
    let applyCount = 0;

    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => lastMihomoNodes.length > 0,
      async applyConfig(params) {
        applyCount += 1;
        lastMihomoNodes = params.nodes.map((n) => ({
          name: n.name,
          outboundConfig: structuredClone(n.outboundConfig),
        }));
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        lastMihomoNodes = [];
      },
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '73.162.88.99',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS7922 Comcast',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 28,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    const superSecretUuid = '9911aabb-ccdd-4eff-8899-001122334455';
    const superSecretPass = 's3cr3t-tr0jan-p@ss!';
    const superSecretPem = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----';

    await service.importProxyContent({
      sourceName: 'Secret URI Source',
      kind: 'uri-list',
      contentOrUrl: [
        `vless://${superSecretUuid}@vless-edge.example.net:443?security=tls&sni=vless.example.net#VLESS-Secret-Node`,
        `trojan://${superSecretPass}@trojan-edge.example.net:443?sni=trojan.example.net#Trojan-Secret-Node`,
      ].join('\n'),
    });

    const snapshot = await service.addManualProxy({
      name: 'SSH-Bastion-Node',
      protocol: 'ssh',
      server: 'ssh-exit.example.net',
      port: 22,
      username: 'ops',
      password: superSecretPass,
      privateKeyPem: superSecretPem,
      tls: false,
    });

    // 1. Verify getProxiesState() over IPC strips all sensitive outboundConfig keys
    expect(snapshot.nodes).toHaveLength(3);
    for (const node of snapshot.nodes) {
      expect(node.outboundConfig).not.toHaveProperty('uuid');
      expect(node.outboundConfig).not.toHaveProperty('password');
      expect(node.outboundConfig).not.toHaveProperty('private-key');
      expect(node.outboundConfig).not.toHaveProperty('privateKeyPem');
      expect(node.secretRefId).toBeTruthy();
      expect(service.vault.hasSecret(node.secretRefId!)).toBe(true);
    }

    // 2. Verify state.json on disk contains zero plaintext secrets
    const stateJsonRaw = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    expect(stateJsonRaw).not.toContain(superSecretUuid);
    expect(stateJsonRaw).not.toContain(superSecretPass);
    expect(stateJsonRaw).not.toContain('BEGIN OPENSSH PRIVATE KEY');

    // 3. High Security #5: Unbound pool nodes MUST NOT be passed to Mihomo until referenced by a profile binding!
    expect(lastMihomoNodes).toHaveLength(0);

    // Bind profiles to the 3 nodes (and verify startProfileRuntime only syncs Mihomo once via preflight)
    const profile = await service.createProfile({
      name: 'Single-Sync-Profile',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: snapshot.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    // Only VLESS-Secret-Node is bound -> Trojan and SSH secrets must NOT be sent to Mihomo yet
    expect(lastMihomoNodes.map((n) => n.name)).toEqual(['VLESS-Secret-Node']);
    expect(lastMihomoNodes[0]?.outboundConfig.uuid).toBe(superSecretUuid);

    const trojanProfile = await service.createProfile({
      name: 'Trojan-Bound-Profile',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: snapshot.nodes[1]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const sshProfile = await service.createProfile({
      name: 'SSH-Bound-Profile',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: snapshot.nodes[2]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    expect(trojanProfile.id).toBeTruthy();
    expect(sshProfile.id).toBeTruthy();

    // Verify Mihomo received fully rehydrated credentials in-memory for bound nodes
    const vlessApplied = lastMihomoNodes.find((n) => n.name === 'VLESS-Secret-Node');
    const trojanApplied = lastMihomoNodes.find((n) => n.name === 'Trojan-Secret-Node');
    const sshApplied = lastMihomoNodes.find((n) => n.name === 'SSH-Bastion-Node');
    expect(vlessApplied?.outboundConfig.uuid).toBe(superSecretUuid);
    expect(trojanApplied?.outboundConfig.password).toBe(superSecretPass);
    expect(sshApplied?.outboundConfig.password).toBe(superSecretPass);
    expect(sshApplied?.outboundConfig['private-key']).toBe(superSecretPem);

    // 4. Verify startProfileRuntime only syncs Mihomo once (via preflight verifyProfileEgress)
    const countBeforeStart = applyCount;
    await service.startProfileRuntime(profile.id);
    expect(applyCount - countBeforeStart).toBe(1);

    // 5. Verify deleting proxy sources cleans up vault entries and stops running profile
    for (const src of snapshot.sources) {
      await service.deleteProxySource(src.id);
    }
    for (const node of snapshot.nodes) {
      expect(service.vault.hasSecret(node.secretRefId!)).toBe(false);
    }
    const profilesAfterSourceDelete = await service.listProfiles();
    expect(profilesAfterSourceDelete[0]!.status).toBe('stopped');

    // 6. Verify full identity reset & deleteProfile remove <dataDir>/runtimes/<profileId>
    const runtimeArtifactDir = path.join(dataDir, 'runtimes', profile.id);
    expect(fs.existsSync(runtimeArtifactDir)).toBe(true);
    await service.resetProfileIdentity(profile.id, 'full');
    expect(fs.existsSync(runtimeArtifactDir)).toBe(false);

    fs.mkdirSync(runtimeArtifactDir, { recursive: true });
    await service.deleteProfile(profile.id);
    expect(fs.existsSync(runtimeArtifactDir)).toBe(false);

    await service.shutdown();
  });

  it('rejects changing proxyTargetId or security settings while profile is running, but allows benign metadata edits', async () => {
    const dataDir = makeWorkspaceTemp('svc-running-guard-');
    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '73.162.88.99',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS7922 Comcast',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 25,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    const imported = await service.importProxyContent({
      sourceName: 'Two Nodes',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u1:p1@us-1.example.net:1080#US-Node-1',
        'socks5://u2:p2@us-2.example.net:1080#US-Node-2',
      ].join('\n'),
    });
    const node1 = imported.nodes[0]!;
    const node2 = imported.nodes[1]!;

    const profile = await service.createProfile({
      name: 'Running-Guard-Profile',
      group: 'Prod',
      tags: ['v1'],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: node1.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    await service.startProfileRuntime(profile.id);

    // Changing proxyTargetId while running MUST be rejected
    await expect(
      service.updateProfile({
        id: profile.id,
        proxyTargetId: node2.id,
      }),
    ).rejects.toThrow(
      /Cannot modify proxy, locale, display, or runtime target while profile is running/i,
    );

    // Changing localeMode or runtimeMode while running MUST be rejected
    await expect(
      service.updateProfile({
        id: profile.id,
        localeMode: 'auto-english-by-country',
      }),
    ).rejects.toThrow(
      /Cannot modify proxy, locale, display, or runtime target while profile is running/i,
    );

    // Updating non-security metadata (name/tags) while keeping same security fields succeeds
    const renamed = await service.updateProfile({
      id: profile.id,
      name: 'Running-Guard-Renamed',
      proxyMode: 'node',
      proxyTargetId: node1.id,
      expectedCountryCode: 'US',
      localeMode: 'en_US',
      runtimeMode: 'preview-sandbox',
      remoteVps: null,
    });
    expect(renamed.name).toBe('Running-Guard-Renamed');

    // Once stopped, changing proxyTargetId succeeds
    await service.stopProfileRuntime(profile.id);
    const rebound = await service.updateProfile({
      id: profile.id,
      proxyTargetId: node2.id,
    });
    expect(rebound.proxy.targetId).toBe(node2.id);

    await service.shutdown();
  });

  it('blocks SSRF private, loopback, link-local, CGNAT, ULA, and IPv4-mapped IPv6 addresses', () => {
    const blockedHosts = [
      'localhost',
      'sub.localhost',
      '127.0.0.1',
      '127.255.255.254',
      '0.0.0.0',
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.255',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '100.127.255.254',
      '::1',
      '::',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:100.64.0.1',
    ];
    for (const host of blockedHosts) {
      expect(isPrivateOrLoopbackHost(host), `Expected ${host} to be blocked`).toBe(true);
    }

    const allowedPublicIps = [
      '1.1.1.1',
      '8.8.8.8',
      '73.162.88.99',
      '172.15.255.255',
      '172.32.0.1',
      '100.63.255.255',
      '100.128.0.1',
      '2606:4700:4700::1111',
      '::ffff:1.1.1.1',
    ];
    for (const ip of allowedPublicIps) {
      expect(isForbiddenSubscriptionIp(ip), `Expected ${ip} to be allowed`).toBe(false);
    }
  });

  it('discovers and imports local proxy clients (Surge & Clash), strips secrets from state.json, and imports Surge chains', async () => {
    const dataDir = makeWorkspaceTemp('svc-local-disc-data-');
    const fakeHome = makeWorkspaceTemp('svc-local-disc-home-');

    const surgeSecretPass = 'SurgeSuperSecretPass#2026!';
    const clashSecretPass = 'ClashTrojanSecret#9988!';

    const surgeConf = [
      '[General]',
      'loglevel = notify',
      '',
      '[Proxy]',
      `JP-Relay = trojan, jp-relay.example.net, 443, password=${surgeSecretPass}, sni=jp.example.net`,
      `US-Resi = socks5, us-resi.example.net, 1080, username=resiuser, password=${surgeSecretPass}, underlying-proxy=JP-Relay`,
    ].join('\n');

    const clashYaml = [
      'proxies:',
      '  - name: DE-Edge-Trojan',
      '    type: trojan',
      '    server: de-edge.example.net',
      '    port: 443',
      `    password: ${clashSecretPass}`,
      '    sni: de-edge.example.net',
    ].join('\n');

    const surgeDir =
      process.platform === 'darwin'
        ? path.join(fakeHome, 'Documents', 'Surge')
        : path.join(fakeHome, '.config', 'clash');
    const surgeFileName = process.platform === 'darwin' ? 'TeamRelay.conf' : 'TeamRelay.yaml';
    fs.mkdirSync(surgeDir, { recursive: true });
    fs.writeFileSync(path.join(surgeDir, surgeFileName), surgeConf, 'utf8');

    const clashDir = path.join(fakeHome, '.config', 'clash');
    fs.mkdirSync(clashDir, { recursive: true });
    fs.writeFileSync(path.join(clashDir, 'EdgePool.yaml'), clashYaml, 'utf8');

    let appliedNodes: Array<{ name: string; outboundConfig: Record<string, unknown> }> = [];
    let appliedChains: Array<{ name: string; hopNodeIds: string[] }> = [];
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => null,
      isRunning: () => false,
      async applyConfig(params) {
        appliedNodes = params.nodes.map((n) => ({
          name: n.name,
          outboundConfig: structuredClone(n.outboundConfig),
        }));
        appliedChains = params.chains.map((c) => ({
          name: c.name,
          hopNodeIds: [...c.hopNodeIds],
        }));
        return {
          running: false,
          binaryPath: null,
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {},
    };

    const service = new DeckService({
      dataDir,
      homeDir: fakeHome,
      mihomoManager: spyMihomo,
    });

    // Reject importing an arbitrary/traversal ID never discovered
    await expect(service.importLocalProxyClient('../../etc/passwd')).rejects.toThrow(/not found/i);

    const discovered = await service.discoverLocalProxyClients();
    expect(discovered.length).toBeGreaterThanOrEqual(2);

    const surgeEntry = discovered.find((d) => d.profileName === 'TeamRelay');
    const clashEntry = discovered.find((d) => d.profileName === 'EdgePool');
    expect(surgeEntry).toBeDefined();
    expect(surgeEntry?.format).toBe('surge-conf');
    expect(surgeEntry?.importable).toBe(true);
    expect(surgeEntry?.estimatedNodeCount).toBe(2);
    expect(clashEntry).toBeDefined();
    expect(clashEntry?.format).toBe('clash-yaml');
    expect(clashEntry?.importable).toBe(true);

    // Import Surge local client -> nodes + synthesized underlying-proxy chain!
    const afterSurge = await service.importLocalProxyClient(surgeEntry!.id);
    expect(afterSurge.sources).toHaveLength(1);
    expect(afterSurge.sources[0]!.kind).toBe('local-client');
    expect(afterSurge.nodes).toHaveLength(2);
    expect(afterSurge.chains).toHaveLength(1);
    expect(afterSurge.chains[0]!.hopNodeIds).toHaveLength(2);

    // Also import Clash local client and direct surge-import paste
    await service.importLocalProxyClient(clashEntry!.id);
    const afterPasteSurge = await service.importProxyContent({
      sourceName: 'Pasted Surge',
      kind: 'surge-import',
      contentOrUrl: surgeConf,
    });
    expect(afterPasteSurge.nodes).toHaveLength(5);
    expect(afterPasteSurge.chains).toHaveLength(2);

    // Secrets MUST be stripped from both IPC snapshot and state.json on disk
    for (const node of afterPasteSurge.nodes) {
      expect(node.outboundConfig).not.toHaveProperty('password');
      expect(node.secretRefId).toBeTruthy();
      expect(service.vault.hasSecret(node.secretRefId!)).toBe(true);
    }
    const rawState = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    expect(rawState).not.toContain(surgeSecretPass);
    expect(rawState).not.toContain(clashSecretPass);

    // High Security #5: Unbound nodes/chains are NOT passed to Mihomo until a profile binds them
    expect(appliedNodes).toHaveLength(0);
    expect(appliedChains).toHaveLength(0);

    const surgeChain1 = afterPasteSurge.chains[0]!;
    const surgeChain2 = afterPasteSurge.chains[1]!;
    const clashNode = afterPasteSurge.nodes.find((n) => n.name === 'DE-Edge-Trojan')!;
    await service.createProfile({
      name: 'Surge-Chain-1-Profile',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'chain',
      proxyTargetId: surgeChain1.id,
      expectedCountryCode: null,
      initialMounts: [],
    });
    await service.createProfile({
      name: 'Surge-Chain-2-Profile',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'chain',
      proxyTargetId: surgeChain2.id,
      expectedCountryCode: null,
      initialMounts: [],
    });
    await service.createProfile({
      name: 'Clash-Node-Profile',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: clashNode.id,
      expectedCountryCode: null,
      initialMounts: [],
    });

    // Mihomo receives rehydrated credentials & bound Surge chains in-memory
    const mihomoJp = appliedNodes.find((n) => n.name === 'JP-Relay');
    const mihomoDe = appliedNodes.find((n) => n.name === 'DE-Edge-Trojan');
    expect(mihomoJp?.outboundConfig.password).toBe(surgeSecretPass);
    expect(mihomoDe?.outboundConfig.password).toBe(clashSecretPass);
    expect(appliedChains).toHaveLength(2);

    await service.shutdown();
  });

  it('lists and reads jailed project mounts with clean guest paths, binary/128KiB handling, zero hostPath leak, and traversal rejection', async () => {
    const dataDir = makeWorkspaceTemp('svc-mounts-data-');
    const projectParent = makeWorkspaceTemp('claudedeck_jail_');

    const projectDir = path.join(projectParent, 'repo-alpha');
    const nestedDir = path.join(projectDir, 'src');
    fs.mkdirSync(nestedDir, { recursive: true });
    fs.writeFileSync(path.join(projectParent, 'outside-secret.txt'), 'TOP_SECRET_OUTSIDE', 'utf8');
    fs.writeFileSync(path.join(projectDir, 'README.md'), '# Repo Alpha\nHello Jailed World!', 'utf8');
    fs.writeFileSync(path.join(nestedDir, 'index.ts'), 'export const answer = 42;\n', 'utf8');
    fs.writeFileSync(
      path.join(projectDir, 'binary.bin'),
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03]),
    );
    // >128 KiB UTF-8 file containing 4-byte emoji characters straddling the 128 KiB cut
    const bigEmojiText = 'A'.repeat(128 * 1024 - 2) + '🚀'.repeat(20);
    fs.writeFileSync(path.join(projectDir, 'large-utf8.txt'), bigEmojiText, 'utf8');

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
    });

    const profile = await service.createProfile({
      name: 'Jailed-Browse-Profile',
      group: 'Dev',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [{ hostPath: projectDir, guestAlias: 'repo-alpha', readOnly: true }],
    });

    // 1. Root listing returns clean /workspace/projects/repo-alpha/... paths and zero hostPath leakage
    const rootEntries = await service.listJailedMountDir({
      profileId: profile.id,
      guestAlias: 'repo-alpha',
      relativePath: '',
    });
    expect(rootEntries.map((e) => e.guestPath)).toEqual([
      '/workspace/projects/repo-alpha/binary.bin',
      '/workspace/projects/repo-alpha/large-utf8.txt',
      '/workspace/projects/repo-alpha/README.md',
      '/workspace/projects/repo-alpha/src',
    ]);
    const serializedRoot = JSON.stringify(rootEntries);
    expect(serializedRoot).not.toContain(projectDir);
    expect(serializedRoot).not.toContain(projectParent);
    expect(serializedRoot).not.toContain('hostPath');

    // 2. Nested directory listing
    const srcEntries = await service.listJailedMountDir({
      profileId: profile.id,
      guestAlias: 'repo-alpha',
      relativePath: 'src',
    });
    expect(srcEntries).toEqual([
      {
        name: 'index.ts',
        guestPath: '/workspace/projects/repo-alpha/src/index.ts',
        kind: 'file',
        size: Buffer.byteLength('export const answer = 42;\n', 'utf8'),
      },
    ]);

    // 3. UTF-8 text preview
    const readme = await service.readJailedMountFile({
      profileId: profile.id,
      guestAlias: 'repo-alpha',
      relativePath: 'README.md',
    });
    expect(readme.guestAlias).toBe('repo-alpha');
    expect(readme.guestPath).toBe('/workspace/projects/repo-alpha/README.md');
    expect(readme.isBinary).toBe(false);
    expect(readme.truncated).toBe(false);
    expect(readme.textContent).toBe('# Repo Alpha\nHello Jailed World!');
    expect(JSON.stringify(readme)).not.toContain(projectDir);

    // 4. Binary file detection (NUL byte in first 4 KiB)
    const binPreview = await service.readJailedMountFile({
      profileId: profile.id,
      guestAlias: 'repo-alpha',
      relativePath: 'binary.bin',
    });
    expect(binPreview.isBinary).toBe(true);
    expect(binPreview.truncated).toBe(false);
    expect(binPreview.textContent).toBeNull();
    expect(binPreview.size).toBe(8);

    // 5. >128 KiB UTF-8 truncation cleanly aligned on character boundary
    const largePreview = await service.readJailedMountFile({
      profileId: profile.id,
      guestAlias: 'repo-alpha',
      relativePath: 'large-utf8.txt',
    });
    expect(largePreview.isBinary).toBe(false);
    expect(largePreview.truncated).toBe(true);
    expect(largePreview.textContent).not.toBeNull();
    expect(largePreview.textContent!).not.toContain('\uFFFD');
    expect(Buffer.byteLength(largePreview.textContent!, 'utf8')).toBeLessThanOrEqual(128 * 1024);

    // 6. Reject ../ traversal and absolute paths without leaking hostPath
    let traversalError: unknown;
    try {
      await service.readJailedMountFile({
        profileId: profile.id,
        guestAlias: 'repo-alpha',
        relativePath: '../outside-secret.txt',
      });
    } catch (err) {
      traversalError = err;
    }
    expect(traversalError).toBeInstanceOf(Error);
    expect((traversalError as Error).message).toMatch(/traversal|escapes/i);
    expect((traversalError as Error).message).not.toContain(projectDir);
    expect((traversalError as Error).message).not.toContain(projectParent);

    await expect(
      service.listJailedMountDir({
        profileId: profile.id,
        guestAlias: 'repo-alpha',
        relativePath: '../',
      }),
    ).rejects.toThrow(/traversal|escapes/i);

    await expect(
      service.readJailedMountFile({
        profileId: profile.id,
        guestAlias: 'repo-alpha',
        relativePath: '/etc/passwd',
      }),
    ).rejects.toThrow(/traversal|escapes/i);

    await service.shutdown();
  });

  it('runs fleet isolation audit, host capabilities, Mihomo install info, encrypted backup roundtrip, and isolated window lifecycle', async () => {
    const dataDir = makeWorkspaceTemp('svc-iter4-all-');

    let nextWinId = 500;
    const closedWindowIds: number[] = [];
    const boundsByWinId = new Map<number, Bounds>();

    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class FakeBrowserWindow implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };

        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds(bounds: Bounds) {
          boundsByWinId.set(this.id, bounds);
        }
        show() {}
        close() {
          if (!this.destroyed) {
            this.destroyed = true;
            closedWindowIds.push(this.id);
            for (const fn of this.listeners.get('closed') ?? []) {
              fn();
            }
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 24, width: 1920, height: 1056 } };
        },
      },
    };

    const isolatedWindowManager = new IsolatedWindowManager({
      electronModule: mockElectron,
    });

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      isolatedWindowManager,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '73.162.88.99',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS7922 Comcast',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 31,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    // 1. Host runtime capabilities & Mihomo install info
    const caps = await service.getHostRuntimeCapabilities();
    expect(caps.platform).toBe(process.platform);
    expect(caps.arch).toBe(process.arch);
    expect(caps.supportsNativeIsolatedWindow).toBe(true);

    const mihomoInfo = await service.getMihomoInstallInfo();
    expect(mihomoInfo.installed).toBe(true);
    expect(mihomoInfo.binaryPath).toBe('/usr/local/bin/mihomo-stub');
    expect(mihomoInfo.targetInstallPath).toContain(path.join(dataDir, 'mihomo', 'bin'));

    // 2. Empty fleet audit -> 100%
    const emptyAudit = await service.runFleetIsolationAudit();
    expect(emptyAudit.totalProfiles).toBe(0);
    expect(emptyAudit.scorePercent).toBe(100);

    // 3. Create bound + unbound profiles and verify fail-closed isolated window gate
    const imported = await service.importProxyContent({
      sourceName: 'US Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u1:p1@us-1.example.net:1080#US-1',
    });
    const nodeId = imported.nodes[0]!.id;

    const unboundProfile = await service.createProfile({
      name: 'Unbound-Profile',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });

    await expect(
      service.openIsolatedWindow({
        profileId: unboundProfile.id,
        target: 'self-test',
      }),
    ).rejects.toThrow(/no bound proxy/i);

    const profileA = await service.createProfile({
      name: 'Alpha-US',
      group: 'Team',
      tags: ['us'],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    const profileB = await service.createProfile({
      name: 'Beta-US',
      group: 'Team',
      tags: ['us'],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    // Opening isolated window auto-verifies egress and locks TZ/locale
    const winA = await service.openIsolatedWindow({
      profileId: profileA.id,
      target: 'self-test',
    });
    expect(winA.profileId).toBe(profileA.id);
    expect(winA.appliedTz).toBe('America/Los_Angeles');
    expect(winA.appliedLocale).toBe('en-US');
    expect(winA.cdpOverridesApplied).toBe(true);

    const winB = await service.openIsolatedWindow({
      profileId: profileB.id,
      target: 'claude-web',
    });
    expect(await service.listIsolatedWindows()).toHaveLength(2);

    const tiled = await service.tileIsolatedWindows([profileA.id, profileB.id]);
    expect(tiled).toHaveLength(2);
    expect(boundsByWinId.get(winA.windowId)?.x).toBe(0);
    expect(boundsByWinId.get(winB.windowId)?.x).toBeGreaterThan(0);

    // deleteProfile closes open isolated window cleanly
    await service.deleteProfile(profileB.id);
    expect(closedWindowIds).toContain(winB.windowId);
    expect(await service.listIsolatedWindows()).toHaveLength(1);

    // 4. Fleet isolation audit reports warning for unboundProfile while profileA is clean
    const fleetAudit = await service.runFleetIsolationAudit();
    expect(fleetAudit.totalProfiles).toBe(2);
    expect(
      fleetAudit.findings.some(
        (f) => f.category === 'proxy-binding' && f.profileIds.includes(unboundProfile.id),
      ),
    ).toBe(true);

    // 5. Encrypted backup export -> import roundtrip (collision-free ports & fingerprints!)
    const exported = await service.exportProfilesBackup({
      profileIds: [profileA.id],
      passphrase: 'correct-horse-battery-staple',
    });
    expect(exported.count).toBe(1);
    expect(exported.payload).not.toContain('Alpha-US');

    const restored = await service.importProfilesBackup({
      payload: exported.payload,
      passphrase: 'correct-horse-battery-staple',
      regenerateFingerprints: true,
    });
    expect(restored).toHaveLength(1);
    expect(restored[0]!.name).toBe('Alpha-US');
    expect(restored[0]!.id).not.toBe(profileA.id);
    expect(restored[0]!.fingerprint.hostname).not.toBe(profileA.fingerprint.hostname);
    expect(restored[0]!.proxy.dedicatedMixedPort).not.toBe(profileA.proxy.dedicatedMixedPort);

    const allProfilesAfterRestore = await service.listProfiles();
    expect(allProfilesAfterRestore).toHaveLength(3);

    // shutdown closes any remaining isolated windows
    await service.shutdown();
    expect(closedWindowIds).toContain(winA.windowId);
    expect(await service.listIsolatedWindows()).toHaveLength(0);
  });

  it('recursively strips nested secrets (plugin-raw, plugin-opts.password, ws-opts.headers.Authorization, http-opts.headers, headers) and rehydrates them for Mihomo', async () => {
    // 1. Direct unit check on extractAndStripNodeSecrets
    const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets({
      type: 'ss',
      server: 'edge.example.net',
      port: 443,
      password: 'top-level-ss-password',
      'plugin-raw': 'mode=websocket;password=raw-plugin-secret',
      'plugin-opts': {
        mode: 'websocket',
        host: 'cdn.example.net',
        password: 'nested-plugin-password',
        token: 'nested-plugin-token',
      },
      'ws-opts': {
        path: '/ws',
        headers: {
          Host: 'cdn.example.net',
          Authorization: 'Bearer nested-ws-jwt-secret',
          Cookie: 'session=secret-cookie-value',
        },
      },
      'http-opts': {
        method: 'GET',
        headers: {
          'Proxy-Authorization': 'Basic c2VjcmV0OnBhc3M=',
          'User-Agent': 'CustomUA/1.0',
        },
      },
      headers: {
        secret: 'header-secret-val',
        passphrase: 'header-passphrase-val',
      },
    });

    expect(sanitizedOutbound).toEqual({
      type: 'ss',
      server: 'edge.example.net',
      port: 443,
      'plugin-opts': {
        mode: 'websocket',
        host: 'cdn.example.net',
      },
      'ws-opts': {
        path: '/ws',
        headers: {
          Host: 'cdn.example.net',
        },
      },
      'http-opts': {
        method: 'GET',
        headers: {
          'User-Agent': 'CustomUA/1.0',
        },
      },
    });
    expect(secretPayload).toEqual({
      password: 'top-level-ss-password',
      'plugin-raw': 'mode=websocket;password=raw-plugin-secret',
      'plugin-opts': {
        password: 'nested-plugin-password',
        token: 'nested-plugin-token',
      },
      'ws-opts': {
        headers: {
          Authorization: 'Bearer nested-ws-jwt-secret',
          Cookie: 'session=secret-cookie-value',
        },
      },
      'http-opts': {
        headers: {
          'Proxy-Authorization': 'Basic c2VjcmV0OnBhc3M=',
        },
      },
      headers: {
        secret: 'header-secret-val',
        passphrase: 'header-passphrase-val',
      },
    });

    // 2. End-to-end Clash YAML import -> state.json + IPC strip + Mihomo rehydration
    const dataDir = makeWorkspaceTemp('svc-nested-secrets-');
    let lastMihomoNodes: Array<{ name: string; outboundConfig: Record<string, unknown> }> = [];
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => lastMihomoNodes.length > 0,
      async applyConfig(params) {
        lastMihomoNodes = params.nodes.map((n) => ({
          name: n.name,
          outboundConfig: structuredClone(n.outboundConfig),
        }));
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {},
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
    });

    const clashYamlWithNestedSecrets = [
      'proxies:',
      '  - name: Nested-WS-Node',
      '    type: vless',
      '    server: ws-edge.example.net',
      '    port: 443',
      '    uuid: 11223344-5566-4777-8888-999900001111',
      '    tls: true',
      '    network: ws',
      '    plugin: v2ray-plugin',
      '    plugin-opts:',
      '      mode: websocket',
      '      password: plugin-opt-secret-888',
      '    ws-opts:',
      '      path: /socket',
      '      headers:',
      '        Host: ws-edge.example.net',
      '        Authorization: "Bearer super-secret-ws-auth-777"',
      '        Cookie: "sid=secret-cookie-666"',
      '    http-opts:',
      '      headers:',
      '        Proxy-Authorization: "Basic cHJveHk6c2VjcmV0"',
    ].join('\n');

    await service.importProxyContent({
      sourceName: 'Nested Secret YAML',
      kind: 'yaml-import',
      contentOrUrl: clashYamlWithNestedSecrets,
    });

    // Also test SS URI with plugin=... producing `plugin-raw`
    const ssAuthB64 = Buffer.from('aes-256-gcm:ss-pass-555', 'utf8').toString('base64');
    const snap = await service.importProxyContent({
      sourceName: 'SS Plugin Raw URI',
      kind: 'uri-list',
      contentOrUrl: `ss://${ssAuthB64}@ss-edge.example.net:8388?plugin=${encodeURIComponent(
        'obfs-local;obfs=tls;password=raw-plugin-secret-999',
      )}#SS-PluginRaw-Node`,
    });

    expect(snap.nodes).toHaveLength(2);
    const ipcWsNode = snap.nodes.find((n) => n.name === 'Nested-WS-Node')!;
    const ipcSsNode = snap.nodes.find((n) => n.name === 'SS-PluginRaw-Node')!;
    expect(JSON.stringify(snap.nodes)).not.toContain('raw-plugin-secret-999');
    expect(JSON.stringify(snap.nodes)).not.toContain('plugin-opt-secret-888');
    expect(JSON.stringify(snap.nodes)).not.toContain('super-secret-ws-auth-777');
    expect(JSON.stringify(snap.nodes)).not.toContain('secret-cookie-666');
    expect(JSON.stringify(snap.nodes)).not.toContain('cHJveHk6c2VjcmV0');
    expect(ipcSsNode.outboundConfig).not.toHaveProperty('plugin-raw');
    expect((ipcWsNode.outboundConfig['ws-opts'] as Record<string, unknown>)?.headers).toEqual({
      Host: 'ws-edge.example.net',
    });

    const rawState = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    expect(rawState).not.toContain('raw-plugin-secret-999');
    expect(rawState).not.toContain('plugin-opt-secret-888');
    expect(rawState).not.toContain('super-secret-ws-auth-777');
    expect(rawState).not.toContain('secret-cookie-666');
    expect(rawState).not.toContain('cHJveHk6c2VjcmV0');

    // Unbound nodes are not passed to Mihomo until bound by profiles
    expect(lastMihomoNodes).toHaveLength(0);
    await service.createProfile({
      name: 'Bind-Nested-WS',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: ipcWsNode.id,
      expectedCountryCode: null,
      initialMounts: [],
    });
    await service.createProfile({
      name: 'Bind-SS-PluginRaw',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: ipcSsNode.id,
      expectedCountryCode: null,
      initialMounts: [],
    });

    const mihomoWsNode = lastMihomoNodes.find((n) => n.name === 'Nested-WS-Node');
    const mihomoSsNode = lastMihomoNodes.find((n) => n.name === 'SS-PluginRaw-Node');
    expect(mihomoWsNode).toBeDefined();
    expect(mihomoSsNode?.outboundConfig.plugin).toBe('obfs');
    expect((mihomoSsNode?.outboundConfig['plugin-opts'] as Record<string, unknown>)?.mode).toBe(
      'tls',
    );
    expect((mihomoSsNode?.outboundConfig['plugin-opts'] as Record<string, unknown>)?.password).toBe(
      'raw-plugin-secret-999',
    );
    expect((mihomoWsNode?.outboundConfig['plugin-opts'] as Record<string, unknown>)?.password).toBe(
      'plugin-opt-secret-888',
    );
    expect((mihomoWsNode?.outboundConfig['plugin-opts'] as Record<string, unknown>)?.mode).toBe(
      'websocket',
    );
    expect(
      ((mihomoWsNode?.outboundConfig['ws-opts'] as Record<string, unknown>)?.headers as Record<string, unknown>)
        ?.Authorization,
    ).toBe('Bearer super-secret-ws-auth-777');
    expect(
      ((mihomoWsNode?.outboundConfig['ws-opts'] as Record<string, unknown>)?.headers as Record<string, unknown>)
        ?.Host,
    ).toBe('ws-edge.example.net');
    expect(
      ((mihomoWsNode?.outboundConfig['http-opts'] as Record<string, unknown>)?.headers as Record<string, unknown>)
        ?.['Proxy-Authorization'],
    ).toBe('Basic cHJveHk6c2VjcmV0');

    // 3. Cold-startup migration strips legacy nested plaintext secrets from state.json into SecretVault
    const migrateDataDir = makeWorkspaceTemp('svc-migrate-nested-');
    const legacyStore = new DeckStateStore({ dataDir: migrateDataDir });
    legacyStore.save({
      version: 1,
      profiles: [],
      proxySources: [
        {
          id: 'src_legacy',
          name: 'Legacy',
          kind: 'yaml-import',
          nodeCount: 1,
          secretRefId: null,
          updatedAt: new Date().toISOString(),
        },
      ],
      proxyNodes: [
        {
          id: 'node_legacy_1',
          name: 'Legacy-Nested-Node',
          sourceId: 'src_legacy',
          protocol: 'vless',
          server: 'legacy.example.net',
          port: 443,
          tls: true,
          skipCertVerify: false,
          transport: 'ws',
          outboundConfig: {
            type: 'vless',
            'ws-opts': {
              path: '/ws',
              headers: {
                Host: 'legacy.example.net',
                Authorization: 'Bearer legacy-disk-plaintext-secret',
              },
            },
          },
          secretRefId: null,
          latencyMs: null,
          lastError: null,
        },
      ],
      proxyChains: [],
    });

    const migratedService = new DeckService({
      dataDir: migrateDataDir,
      mihomoManager: createStubMihomo(),
    });
    const migratedStateRaw = fs.readFileSync(path.join(migrateDataDir, 'state.json'), 'utf8');
    expect(migratedStateRaw).not.toContain('legacy-disk-plaintext-secret');
    const migratedSnap = await migratedService.getProxiesState();
    expect(migratedSnap.nodes[0]!.secretRefId).toBeTruthy();
    expect(migratedService.vault.hasSecret(migratedSnap.nodes[0]!.secretRefId!)).toBe(true);
    await migratedService.shutdown();

    await service.shutdown();
  });

  it('auto-opens and rolls back tileIsolatedWindows, clears partitions on delete/full-reset, enforces strict sync + egress freshness + kill-switches, and sanitizes backup imports', async () => {
    const dataDir = makeWorkspaceTemp('svc-hardening-');
    let nextWinId = 900;
    const partitionClearCounts = new Map<
      string,
      { storage: number; cache: number; authCache: number }
    >();
    const boundsByWinId = new Map<number, Bounds>();

    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class FakeBrowserWindow implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds(bounds: Bounds) {
          boundsByWinId.set(this.id, bounds);
        }
        show() {}
        close() {
          if (!this.destroyed) {
            this.destroyed = true;
            for (const fn of this.listeners.get('closed') ?? []) {
              fn();
            }
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition(partition: string) {
          if (!partitionClearCounts.has(partition)) {
            partitionClearCounts.set(partition, { storage: 0, cache: 0, authCache: 0 });
          }
          const rec = partitionClearCounts.get(partition)!;
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: {
              onBeforeRequest() {},
            },
            async clearStorageData() {
              rec.storage += 1;
            },
            async clearCache() {
              rec.cache += 1;
            },
            async clearAuthCache() {
              rec.authCache += 1;
            },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 24, width: 1920, height: 1056 } };
        },
      },
    };

    let mihomoFailSync = false;
    let unexpectedExitCb: ((code: number | null, signal: NodeJS.Signals | null) => void) | null =
      null;
    const controllableMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => true,
      async applyConfig() {
        if (mihomoFailSync) {
          throw new Error('Mihomo sidecar failed to bind listener');
        }
        return {
          running: true,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {},
      setOnUnexpectedExit(handler) {
        unexpectedExitCb = handler;
      },
    };

    let verifyCallCount = 0;
    const isolatedWindowManager = new IsolatedWindowManager({
      electronModule: mockElectron,
    });

    const service = new DeckService({
      dataDir,
      mihomoManager: controllableMihomo,
      isolatedWindowManager,
      verifyExitFn: async () => {
        verifyCallCount += 1;
        return {
          ok: true,
          exitIp: '73.162.88.99',
          countryCode: 'US',
          countryName: 'United States',
          city: 'San Jose',
          asn: 'AS7922 Comcast',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 22,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      },
    });

    const proxies = await service.importProxyContent({
      sourceName: 'US Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u1:p1@us-1.example.net:1080#US-Node-1',
        'socks5://u2:p2@us-2.example.net:1080#US-Node-2',
      ].join('\n'),
    });
    const node1Id = proxies.nodes[0]!.id;
    const node2Id = proxies.nodes[1]!.id;
    const withChain = await service.saveProxyChain({
      name: 'US-2Hop',
      hopNodeIds: [node1Id, node2Id],
    });
    const chainId = withChain.chains[0]!.id;

    const pA = await service.createProfile({
      name: 'Tile-A',
      group: 'Team',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: node1Id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const pB = await service.createProfile({
      name: 'Tile-B',
      group: 'Team',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'chain',
      proxyTargetId: chainId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const pUnbound = await service.createProfile({
      name: 'Tile-Unbound',
      group: 'Team',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: null,
      expectedCountryCode: null,
      initialMounts: [],
    });

    // 1. tileIsolatedWindows rollback: pA auto-opens, pUnbound fails -> pA MUST be rolled back (closed)
    await expect(service.tileIsolatedWindows([pA.id, pUnbound.id])).rejects.toThrow(
      /no bound proxy/i,
    );
    expect(await service.listIsolatedWindows()).toHaveLength(0);

    // 2. tileIsolatedWindows auto-opens BOTH pA & pB and tiles side-by-side
    const tiled = await service.tileIsolatedWindows([pA.id, pB.id]);
    expect(tiled).toHaveLength(2);
    expect(await service.listIsolatedWindows()).toHaveLength(2);
    expect(boundsByWinId.get(tiled[0]!.windowId)?.x).toBe(0);
    expect(boundsByWinId.get(tiled[1]!.windowId)?.x).toBeGreaterThan(0);

    // 3. updateProfile blocks security-field edits while an isolated window is open (benign name edit allowed)
    await expect(
      service.updateProfile({ id: pA.id, proxyTargetId: node2Id }),
    ).rejects.toThrow(/open isolated window/i);
    const renamed = await service.updateProfile({ id: pA.id, name: 'Tile-A-Renamed' });
    expect(renamed.name).toBe('Tile-A-Renamed');

    // 4. deleteProxyChain closes open isolated window bound to that chain (leaving pA open)
    await service.deleteProxyChain(chainId);
    expect((await service.listIsolatedWindows()).map((w) => w.profileId)).toEqual([pA.id]);

    // 5. Mihomo onUnexpectedExit kill-switch immediately closes ALL open isolated windows
    expect(unexpectedExitCb).toBeTypeOf('function');
    unexpectedExitCb!(1, null);
    await vi.waitFor(
      async () => {
        expect(await service.listIsolatedWindows()).toHaveLength(0);
      },
      { interval: 5 },
    );

    // 6. openIsolatedWindow hard-fails when syncMihomoSidecar throws (never swallowed)
    mihomoFailSync = true;
    await expect(
      service.openIsolatedWindow({ profileId: pA.id, target: 'claude-web' }),
    ).rejects.toThrow(/Mihomo sidecar failed to bind listener/i);
    mihomoFailSync = false;

    // 7. openIsolatedWindow re-verifies egress when lastVerifiedAt is stale (> 5 min)
    await service.openIsolatedWindow({ profileId: pA.id, target: 'claude-web' });
    const countAfterFresh = verifyCallCount;
    // Mark stored lastVerifiedAt as 10 minutes old
    service.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === pA.id);
      if (target) {
        target.geo.lastVerifiedAt = new Date(Date.now() - 10 * 60 * 1000).toISOString();
      }
    });
    await service.openIsolatedWindow({ profileId: pA.id, target: 'self-test' });
    expect(verifyCallCount).toBe(countAfterFresh + 1);

    // 8. deleteProxySource closes open isolated windows bound to deleted nodes
    await service.deleteProxySource(proxies.sources[0]!.id);
    expect(await service.listIsolatedWindows()).toHaveLength(0);

    // 9. resetProfileIdentity('quick') does NOT wipe partition; 'full' wipes old epoch & increments partitionEpoch; deleteProfile wipes active epoch
    const partKeyA = `persist:claudedeck-p-${pA.id}`;
    await service.resetProfileIdentity(pA.id, 'quick');
    expect(partitionClearCounts.get(partKeyA)?.storage ?? 0).toBe(0);

    const fullResetA = await service.resetProfileIdentity(pA.id, 'full');
    expect(fullResetA.partitionEpoch).toBe(1);
    expect(partitionClearCounts.get(partKeyA)).toEqual({ storage: 1, cache: 1, authCache: 1 });

    await service.deleteProfile(pA.id);
    expect(partitionClearCounts.get(`${partKeyA}-e1`)).toEqual({
      storage: 1,
      cache: 1,
      authCache: 1,
    });

    // 10. importProfilesBackup clears stale geo AND nulls dangling proxy.targetId on fresh DeckService
    const freshProxies = await service.importProxyContent({
      sourceName: 'Backup Node Source',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u1:p1@us-backup.example.net:1080#US-Backup-Node',
    });
    const backupNodeId = freshProxies.nodes[0]!.id;
    const pExport = await service.createProfile({
      name: 'Export-Bound',
      group: 'Team',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: backupNodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    await service.verifyProfileEgress(pExport.id);

    const exported = await service.exportProfilesBackup({
      profileIds: [pExport.id],
      passphrase: 'backup-secret-passphrase-2026',
    });

    // Import into a brand-new DeckService with NO proxy nodes -> dangling proxy.targetId MUST be null + geo cleared
    const freshDataDir = makeWorkspaceTemp('svc-fresh-import-');
    const freshService = new DeckService({
      dataDir: freshDataDir,
      mihomoManager: createStubMihomo(),
    });
    const importedFresh = await freshService.importProfilesBackup({
      payload: exported.payload,
      passphrase: 'backup-secret-passphrase-2026',
      regenerateFingerprints: false,
    });
    expect(importedFresh).toHaveLength(1);
    expect(importedFresh[0]!.proxy.targetId).toBeNull();
    expect(importedFresh[0]!.geo.resolvedExitIp).toBeNull();
    expect(importedFresh[0]!.geo.resolvedCountryCode).toBeNull();
    expect(importedFresh[0]!.geo.resolvedCity).toBeNull();
    expect(importedFresh[0]!.geo.resolvedAsn).toBeNull();
    expect(importedFresh[0]!.geo.resolvedTimezone).toBeNull();
    expect(importedFresh[0]!.geo.lastVerifiedAt).toBeNull();

    await freshService.shutdown();
    await service.shutdown();
  });

  it('wires updateClaudeAccountMeta, dispatchNextClaudeAccount, and installMihomoBinary with strict Zod validation and Mihomo resync', async () => {
    const dataDir = makeWorkspaceTemp('svc-m4-ipc39-');
    let mihomoApplyCount = 0;
    let installedBinaryPath: string | null = null;
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => installedBinaryPath,
      isRunning: () => installedBinaryPath !== null,
      async applyConfig() {
        mihomoApplyCount += 1;
        return {
          running: installedBinaryPath !== null,
          binaryPath: installedBinaryPath,
          configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {},
    };

    const installCalls: Array<{
      workDir: string;
      downloadUrl?: string;
      expectedSha256?: string;
    }> = [];
    const expectedSha = crypto.createHash('sha256').update('fake-mihomo-binary').digest('hex');

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.77',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Los Angeles',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 18,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
      installMihomoFn: async (opts) => {
        installCalls.push({
          workDir: opts.workDir,
          downloadUrl: opts.downloadUrl,
          expectedSha256: opts.expectedSha256,
        });
        installedBinaryPath = path.join(opts.workDir, 'bin', 'mihomo');
        return {
          installed: true,
          binaryPath: installedBinaryPath,
          sha256: expectedSha,
          bytesWritten: 2048,
          installedAt: new Date().toISOString(),
        };
      },
    });

    // 1. Add proxy node & create 3 profiles for dispatch pool tests
    const proxies = await service.addManualProxy({
      name: 'US-LA-Proxy',
      protocol: 'http',
      server: 'us-la.example.net',
      port: 8080,
      tls: false,
    });
    const nodeId = proxies.nodes[0]!.id;

    const pAlpha = await service.createProfile({
      name: 'Account-Alpha',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const pBeta = await service.createProfile({
      name: 'Account-Beta',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const pUnverified = await service.createProfile({
      name: 'Account-Unverified',
      group: 'Pool',
      tags: [],
      notes: '',
      accentColor: '#f59e0b',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeId,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    // 2. Verify updateClaudeAccountMeta validation & persistence
    await expect(
      service.updateClaudeAccountMeta({
        profileId: pAlpha.id,
        email: 'not-an-email',
      }),
    ).rejects.toThrow();

    await expect(
      service.updateClaudeAccountMeta({
        profileId: pAlpha.id,
        fiveHourUsagePercent: 150,
      }),
    ).rejects.toThrow();

    await expect(
      service.updateClaudeAccountMeta({
        profileId: crypto.randomUUID(),
        autoDispatch: true,
      }),
    ).rejects.toThrow(/not found/i);

    const updatedAlpha = await service.updateClaudeAccountMeta({
      profileId: pAlpha.id,
      email: 'alpha@example.com',
      plan: 'Max 20x',
      desktopAuthorized: true,
      codeAuthorized: true,
      autoDispatch: true,
      priority: 10,
      fiveHourUsagePercent: 60,
      sevenDayUsagePercent: 40,
      activeSessionCount: 1,
    });
    expect(updatedAlpha.claudeAccount.email).toBe('alpha@example.com');
    expect(updatedAlpha.claudeAccount.plan).toBe('Max 20x');
    expect(updatedAlpha.claudeAccount.autoDispatch).toBe(true);
    expect(updatedAlpha.claudeAccount.priority).toBe(10);
    expect(updatedAlpha.claudeAccount.fiveHourUsagePercent).toBe(60);

    await service.updateClaudeAccountMeta({
      profileId: pBeta.id,
      email: 'beta@example.com',
      plan: 'Pro',
      desktopAuthorized: true,
      autoDispatch: true,
      priority: 50,
      fiveHourUsagePercent: 15,
      sevenDayUsagePercent: 10,
      activeSessionCount: 0,
    });
    await service.updateClaudeAccountMeta({
      profileId: pUnverified.id,
      email: 'unverified@example.com',
      desktopAuthorized: true,
      autoDispatch: true,
      priority: 1,
      fiveHourUsagePercent: 0,
    });

    // Verify egress ONLY on Alpha & Beta (leave pUnverified unverified)
    await service.verifyProfileEgress(pAlpha.id);
    await service.verifyProfileEgress(pBeta.id);

    // 3. dispatchNextClaudeAccount: balanced picks Beta (lower usage score), skips Unverified
    const balancedDecision = await service.dispatchNextClaudeAccount({ strategy: 'balanced' });
    expect(balancedDecision.selectedProfileId).toBe(pBeta.id);
    expect(balancedDecision.skippedProfiles.some((s) => s.profileId === pUnverified.id)).toBe(true);

    // priority-order picks Alpha (priority 10 < 50)
    const priorityDecision = await service.dispatchNextClaudeAccount({
      strategy: 'priority-order',
    });
    expect(priorityDecision.selectedProfileId).toBe(pAlpha.id);

    // excludeProfileIds excludes Alpha -> falls back to Beta
    const excludedDecision = await service.dispatchNextClaudeAccount({
      strategy: 'priority-order',
      excludeProfileIds: [pAlpha.id],
    });
    expect(excludedDecision.selectedProfileId).toBe(pBeta.id);

    // 4. installMihomoBinary validates input, installs into <dataDir>/mihomo, and triggers sidecar sync
    await expect(
      service.installMihomoBinary({ expectedSha256: 'not-a-sha256' }),
    ).rejects.toThrow();

    const applyCountBeforeInstall = mihomoApplyCount;
    const installRes = await service.installMihomoBinary({
      downloadUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest/download/mihomo-darwin-arm64.gz',
      expectedSha256: expectedSha,
    });
    expect(installRes.installed).toBe(true);
    expect(installRes.binaryPath).toBe(path.join(dataDir, 'mihomo', 'bin', 'mihomo'));
    expect(installRes.sha256).toBe(expectedSha);
    expect(installCalls).toEqual([
      {
        workDir: path.join(dataDir, 'mihomo'),
        downloadUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest/download/mihomo-darwin-arm64.gz',
        expectedSha256: expectedSha,
      },
    ]);
    expect(mihomoApplyCount).toBe(applyCountBeforeInstall + 1);

    // Verify default installer (without test override) strictly blocks untrusted hosts
    const defaultService = new DeckService({
      dataDir: makeWorkspaceTemp('svc-m4-default-mihomo-'),
      mihomoManager: createStubMihomo(),
    });
    await expect(
      defaultService.installMihomoBinary({
        downloadUrl: 'https://evil.example.net/mihomo.gz',
      }),
    ).rejects.toThrow(/Blocked Mihomo download host/i);

    await defaultService.shutdown();
    await service.shutdown();
  });

  it('verifies extracted proxy-secrets and subscription-fetcher modules and hidden isolated-window smoke inspection', async () => {
    // 1. Extracted proxy-secrets module & backward-compatible re-exports
    expect(SENSITIVE_OUTBOUND_KEYS).toContain('password');
    expect(extractSecretsDirect).toBe(extractAndStripNodeSecrets);
    const merged = deepMergeOutboundRecords(
      { type: 'vless', 'ws-opts': { path: '/ws', headers: { Host: 'a.example' } } },
      { uuid: 'secret-uuid', 'ws-opts': { headers: { Authorization: 'Bearer tok' } } },
    );
    expect(merged).toEqual({
      type: 'vless',
      uuid: 'secret-uuid',
      'ws-opts': { path: '/ws', headers: { Host: 'a.example', Authorization: 'Bearer tok' } },
    });

    const nodeWithSecretRef: ProxyNode = {
      id: 'node-rehydrate-1',
      name: 'Rehydrate-Test',
      sourceId: 'src-1',
      protocol: 'trojan',
      server: 'edge.example.net',
      port: 443,
      tls: true,
      skipCertVerify: false,
      transport: 'tcp',
      outboundConfig: { type: 'trojan', server: 'edge.example.net', port: 443 },
      secretRefId: 'sec_abc',
      latencyMs: null,
      lastError: null,
    };
    const rehydrated = rehydrateProxyNode(nodeWithSecretRef, (id) =>
      id === 'sec_abc' ? JSON.stringify({ password: 'rehydrated-pass-999' }) : null,
    );
    expect(rehydrated.outboundConfig.password).toBe('rehydrated-pass-999');

    // 2. Extracted subscription-fetcher module & SSRF guards
    expect(isForbiddenIpDirect).toBe(isForbiddenSubscriptionIp);
    expect(isPrivateHostDirect).toBe(isPrivateOrLoopbackHost);
    await expect(defaultFetchHttpsText('http://example.com/sub.yaml')).rejects.toThrow(/https:\/\//i);
    await expect(defaultFetchHttpsText('https://127.0.0.1/sub.yaml')).rejects.toThrow(
      /private or loopback/i,
    );

    // 3. IsolatedWindowManager show: false + about:blank renderer bootstrap + inspectWindowForSmoke
    let capturedShowOption: unknown;
    const bootstrapUrls: string[] = [];
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class FakeHiddenWindow implements IsolatedBrowserWindowLike {
        public readonly id = 777;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
          async loadURL(url: string) {
            bootstrapUrls.push(url);
          },
          isLoadingMainFrame() {
            return false;
          },
          async executeJavaScript() {
            return {
              observedTimeZone: 'America/Los_Angeles',
              observedLanguage: 'en-US',
              hasClaudeDeckBridge: false,
              hasNodeRequire: false,
              observedScreenWidth: 1920,
              observedScreenHeight: 1080,
              selfTestStatuses: { tz: 'PASS', locale: 'PASS', ipc: 'PASS' },
            };
          },
        };
        constructor(options?: { show?: boolean }) {
          capturedShowOption = options?.show;
        }
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };

    const hiddenMgr = new IsolatedWindowManager({
      electronModule: mockElectron,
      show: false,
    });
    const profileId = crypto.randomUUID();
    const fp = generateFingerprint({ screenWidth: 1920, screenHeight: 1080 });
    const nowIso = new Date().toISOString();
    await hiddenMgr.openWindow(
      {
        id: profileId,
        name: 'Hidden-Smoke-Profile',
        group: 'Smoke',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        fingerprint: fp,
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode: 'en_US',
          resolvedExitIp: '198.51.100.77',
          resolvedCountryCode: 'US',
          resolvedCity: 'Los Angeles',
          resolvedAsn: 'AS15169',
          resolvedTimezone: 'America/Los_Angeles',
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'en-US',
          lastVerifiedAt: nowIso,
        },
        proxy: {
          mode: 'node',
          targetId: 'node-1',
          expectedCountryCode: 'US',
          dedicatedMixedPort: 24100,
          dedicatedDnsPort: 34100,
        },
        authorizedMounts: [],
        remoteVps: null,
        claudeAccount: {
          email: null,
          plan: null,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
          priority: 100,
          fiveHourUsagePercent: 0,
          sevenDayUsagePercent: 0,
          quotaResetAt: null,
          activeSessionCount: 0,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      {
        tz: 'America/Los_Angeles',
        posixLocale: 'en_US.UTF-8',
        browserLang: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
      },
      { profileId, target: 'self-test' },
    );

    expect(capturedShowOption).toBe(false);
    expect(bootstrapUrls).toEqual(['about:blank']);
    const inspection = await hiddenMgr.inspectWindowForSmoke(profileId);
    expect(inspection.observedTimeZone).toBe('America/Los_Angeles');
    expect(inspection.observedLanguage).toBe('en-US');
    expect(inspection.hasClaudeDeckBridge).toBe(false);
    expect(inspection.hasNodeRequire).toBe(false);
    expect(inspection.observedScreenWidth).toBe(1920);
    expect(inspection.selfTestStatuses.tz).toBe('PASS');
    await hiddenMgr.closeAll();
  });

  it('fails closed on depth > 12, strips/rehydrates secrets in arrays & new sensitive keys, and filters proto keys on base in proxy-secrets', () => {
    // 1. Depth > 12 fails closed: deep subtree moved to secretPayload, zero leak in sanitizedOutbound
    let deepNode: Record<string, unknown> = { password: 'super-deep-password', host: 'deep.example' };
    for (let level = 14; level >= 1; level -= 1) {
      deepNode = { [`lvl_${level}`]: deepNode };
    }
    const deepOutbound: Record<string, unknown> = {
      type: 'vless',
      server: 'edge.example.net',
      port: 443,
      deepRoot: deepNode,
    };
    const deepExtracted = extractSecretsDirect(deepOutbound);
    expect(JSON.stringify(deepExtracted.sanitizedOutbound)).not.toContain('super-deep-password');
    expect(JSON.stringify(deepExtracted.sanitizedOutbound)).not.toContain('deep.example');
    expect(JSON.stringify(deepExtracted.secretPayload)).toContain('super-deep-password');

    // Rehydrating restores full deep subtree cleanly
    const deepRehydrated = deepMergeOutboundRecords(
      deepExtracted.sanitizedOutbound,
      JSON.parse(JSON.stringify(deepExtracted.secretPayload)) as Record<string, unknown>,
    );
    expect(deepRehydrated).toEqual(deepOutbound);

    // 2. Arrays containing plain objects & new sensitive keys (private_key, api-key, apikey, x-api-key)
    const arrayOutbound: Record<string, unknown> = {
      type: 'wireguard',
      server: 'wg.example.net',
      port: 51820,
      private_key: 'wg-private-key-secret',
      'api-key': 'top-api-key-1',
      apikey: 'top-apikey-2',
      headers: {
        Host: 'wg.example.net',
        'X-API-Key': 'header-x-api-key-3',
      },
      peers: [
        {
          server: 'peer1.example.net',
          port: 51820,
          private_key: 'peer1-priv-secret',
          headers: { 'x-api-key': 'peer1-x-api-key', Host: 'peer1.example.net' },
        },
        {
          server: 'peer2.example.net',
          port: 51820,
        },
        {
          server: 'peer3.example.net',
          apikey: 'peer3-apikey',
        },
      ],
      alpn: ['h2', 'http/1.1'],
    };
    const arrayExtracted = extractSecretsDirect(arrayOutbound);
    const sanitizedJson = JSON.stringify(arrayExtracted.sanitizedOutbound);
    expect(sanitizedJson).not.toContain('wg-private-key-secret');
    expect(sanitizedJson).not.toContain('top-api-key-1');
    expect(sanitizedJson).not.toContain('top-apikey-2');
    expect(sanitizedJson).not.toContain('header-x-api-key-3');
    expect(sanitizedJson).not.toContain('peer1-priv-secret');
    expect(sanitizedJson).not.toContain('peer1-x-api-key');
    expect(sanitizedJson).not.toContain('peer3-apikey');
    expect(arrayExtracted.sanitizedOutbound.alpn).toEqual(['h2', 'http/1.1']);
    expect(arrayExtracted.sanitizedOutbound.peers).toEqual([
      { server: 'peer1.example.net', port: 51820, headers: { Host: 'peer1.example.net' } },
      { server: 'peer2.example.net', port: 51820 },
      { server: 'peer3.example.net' },
    ]);

    // Roundtrip rehydration via JSON serialization (matching SecretVault storage)
    const rehydratedArr = deepMergeOutboundRecords(
      arrayExtracted.sanitizedOutbound,
      JSON.parse(JSON.stringify(arrayExtracted.secretPayload)) as Record<string, unknown>,
    );
    expect(rehydratedArr).toEqual(arrayOutbound);

    // 3. FORBIDDEN_PROTO_KEYS filtered on BOTH base and patch in deepMergeOutboundRecords
    const hostileBase = JSON.parse(
      '{"__proto__":{"pollutedBase":true},"constructor":{"pollutedCtor":true},"prototype":{"x":1},"safe":"ok"}',
    ) as Record<string, unknown>;
    const hostilePatch = JSON.parse(
      '{"__proto__":{"pollutedPatch":true},"password":"pw"}',
    ) as Record<string, unknown>;
    const safeMerged = deepMergeOutboundRecords(hostileBase, hostilePatch);
    expect(Object.prototype.hasOwnProperty.call(safeMerged, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(safeMerged, 'constructor')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(safeMerged, 'prototype')).toBe(false);
    expect(safeMerged).toEqual({ safe: 'ok', password: 'pw' });
    expect(({} as Record<string, unknown>).pollutedBase).toBeUndefined();
    expect(({} as Record<string, unknown>).pollutedPatch).toBeUndefined();
  });

  it('hardens subscription-fetcher against credentials in URL, malformed redirect Location, oversized Content-Length, aborted/incomplete streams, and enforces agent: false', async () => {
    // 1. Rejects URLs with embedded credentials
    await expect(
      defaultFetchHttpsText('https://alice:secret@sub.example.com/profile.yaml'),
    ).rejects.toThrow(/embedded credentials/i);

    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);

    let capturedOptions: https.RequestOptions | undefined;

    const mockHttpsImmediate = (
      init: {
        statusCode: number;
        headers?: http.IncomingHttpHeaders;
        complete?: boolean;
        afterCallback?: (
          res: EventEmitter & {
            statusCode: number;
            headers: http.IncomingHttpHeaders;
            complete: boolean;
            resume: () => void;
          },
        ) => void;
      },
    ): void => {
      vi.spyOn(https, 'get').mockImplementation(((
        _url: unknown,
        opts: https.RequestOptions,
        cb: (res: http.IncomingMessage) => void,
      ) => {
        capturedOptions = opts;
        const req = new EventEmitter() as http.ClientRequest;
        req.destroy = ((err?: Error) => {
          if (err) {
            queueMicrotask(() => req.emit('error', err));
          }
          return req;
        }) as http.ClientRequest['destroy'];
        const res = Object.assign(new EventEmitter(), {
          statusCode: init.statusCode,
          headers: init.headers ?? {},
          complete: init.complete ?? true,
          resume: () => undefined,
        });
        queueMicrotask(() => {
          cb(res as unknown as http.IncomingMessage);
          init.afterCallback?.(res);
        });
        return req;
      }) as unknown as typeof https.get);
    };

    mockHttpsImmediate({
      statusCode: 302,
      headers: { location: 'http://[::1' },
    });
    await expect(defaultFetchHttpsText('https://sub.example.com/redirect')).rejects.toThrow(
      /Invalid redirect Location/i,
    );
    expect(capturedOptions?.agent).toBe(false);

    // 3. Oversized Content-Length pre-check rejects immediately
    mockHttpsImmediate({
      statusCode: 200,
      headers: { 'content-length': String(9 * 1024 * 1024) },
    });
    await expect(defaultFetchHttpsText('https://sub.example.com/huge')).rejects.toThrow(
      /8 MiB safety limit/i,
    );

    // 4. Truncated stream (res.complete === false on end) rejects
    mockHttpsImmediate({
      statusCode: 200,
      complete: false,
      afterCallback: (res) => {
        res.emit('data', Buffer.from('proxies:\n'));
        res.emit('end');
      },
    });
    await expect(defaultFetchHttpsText('https://sub.example.com/truncated')).rejects.toThrow(
      /ended prematurely/i,
    );

    // 5. Aborted response rejects cleanly
    mockHttpsImmediate({
      statusCode: 200,
      complete: false,
      afterCallback: (res) => {
        res.emit('aborted');
      },
    });
    await expect(defaultFetchHttpsText('https://sub.example.com/aborted')).rejects.toThrow(
      /aborted/i,
    );
  });

  it('hardens DeckService lifecycle: saveProxyChain stop+geo clear, failed verifyProfileEgress geo clear, stopped diagnostics guard, installMihomo stop-first, mount running guard, localeMode reset, scratch-tools cleanup, shutdown stopAll, and Mihomo crash stop', async () => {
    const dataDir = makeWorkspaceTemp('svc-m4-hardening-');
    const projectParent = makeWorkspaceTemp('claudedeck_m4_proj_');
    const projectDir = path.join(projectParent, 'repo-one');
    fs.mkdirSync(projectDir, { recursive: true });

    const callOrder: string[] = [];
    let mihomoRunning = false;
    let unexpectedExitCb: ((code: number | null, signal: NodeJS.Signals | null) => void) | null =
      null;
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => mihomoRunning,
      async applyConfig(params) {
        callOrder.push('mihomo.applyConfig');
        mihomoRunning = params.nodes.length > 0;
        return {
          running: mihomoRunning,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        callOrder.push('mihomo.stop');
        mihomoRunning = false;
      },
      setOnUnexpectedExit(handler) {
        unexpectedExitCb = handler;
      },
    };

    const statuses = new Map<string, ReturnType<RuntimeDriverLike['getStatus']>>();
    let stopAllCalls = 0;
    const spyRuntime: RuntimeDriverLike = {
      async start(profile) {
        const info = {
          profileId: profile.id,
          status: 'running' as const,
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics' as const],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profile.id.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: {
            TZ: profile.geo.resolvedTimezone ?? 'America/Los_Angeles',
            LANG: profile.geo.resolvedLocale,
            LC_ALL: profile.geo.resolvedLocale,
            HOME: profile.fingerprint.guestUsers.workspaceHome,
            USER: profile.fingerprint.guestUsers.workspaceUser,
            LOGNAME: profile.fingerprint.guestUsers.workspaceUser,
            PATH: '/usr/local/bin:/usr/bin:/bin',
          },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        statuses.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        const prev = statuses.get(profileId);
        const stopped = {
          profileId,
          status: 'stopped' as const,
          runtimeMode: prev?.runtimeMode ?? ('preview-sandbox' as const),
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
        statuses.set(profileId, stopped);
        return stopped;
      },
      async stopAll() {
        stopAllCalls += 1;
        for (const [id, info] of statuses.entries()) {
          if (info?.status === 'running') {
            await this.stop(id);
          }
        }
      },
      async openSurface(profileId) {
        return statuses.get(profileId)!;
      },
      getStatus(profileId) {
        return statuses.get(profileId) ?? null;
      },
    };

    let clearPartitionCalls = 0;
    let nextWinId = 1200;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class FakeWindow implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
            async clearStorageData() {
              clearPartitionCalls += 1;
            },
            async clearCache() {},
            async clearAuthCache() {},
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    let egressMode: 'uk' | 'fail' = 'uk';
    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      runtimeManager: spyRuntime,
      isolatedWindowManager,
      installMihomoFn: async (opts) => {
        callOrder.push('installMihomoFn');
        return {
          installed: true,
          binaryPath: path.join(opts.workDir, 'bin', 'mihomo'),
          sha256: 'a'.repeat(64),
          bytesWritten: 1024,
          installedAt: new Date().toISOString(),
        };
      },
      verifyExitFn: async () => {
        if (egressMode === 'fail') {
          return {
            ok: false,
            exitIp: null,
            countryCode: null,
            countryName: null,
            city: null,
            asn: null,
            timezone: null,
            alignedLocale: null,
            alignedBrowserLang: null,
            latencyMs: null,
            checkedAt: new Date().toISOString(),
            error: 'Upstream proxy unreachable',
          };
        }
        return {
          ok: true,
          exitIp: '81.2.69.160',
          countryCode: 'GB',
          countryName: 'United Kingdom',
          city: 'London',
          asn: 'AS2856',
          timezone: 'Europe/London',
          alignedLocale: 'en_GB.UTF-8',
          alignedBrowserLang: 'en-GB',
          latencyMs: 25,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      },
    });

    const imported = await service.importProxyContent({
      sourceName: 'Three Nodes',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u1:p1@n1.example.net:1080#Node-1',
        'socks5://u2:p2@n2.example.net:1080#Node-2',
        'socks5://u3:p3@n3.example.net:1080#Node-3',
      ].join('\n'),
    });
    const [n1, n2, n3] = imported.nodes;
    const withChain = await service.saveProxyChain({
      name: 'Chain-12',
      hopNodeIds: [n1!.id, n2!.id],
    });
    const chainId = withChain.chains[0]!.id;

    const profile = await service.createProfile({
      name: 'Chain-Profile',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'auto-english-by-country',
      proxyMode: 'chain',
      proxyTargetId: chainId,
      expectedCountryCode: 'GB',
      initialMounts: [],
    });

    // 1. Verify egress (UK -> en_GB.UTF-8 / en-GB), open isolated window, start runtime
    await service.verifyProfileEgress(profile.id);
    await service.openIsolatedWindow({ profileId: profile.id, target: 'self-test' });
    await service.startProfileRuntime(profile.id);
    expect(spyRuntime.getStatus(profile.id)?.status).toBe('running');
    expect(await service.listIsolatedWindows()).toHaveLength(1);

    // 2. addAuthorizedMount / removeAuthorizedMount blocked while running
    await expect(
      service.addAuthorizedMount(profile.id, {
        hostPath: projectDir,
        guestAlias: 'repo-one',
        readOnly: true,
      }),
    ).rejects.toThrow(/while profile runtime is running/i);
    await expect(service.removeAuthorizedMount(profile.id, 'nonexistent')).rejects.toThrow(
      /while profile runtime is running/i,
    );

    // 3. saveProxyChain with changed hops stops running runtime, closes isolated window, and clears geo
    await service.saveProxyChain({
      id: chainId,
      name: 'Chain-13',
      hopNodeIds: [n1!.id, n3!.id],
    });
    expect(spyRuntime.getStatus(profile.id)?.status).toBe('stopped');
    expect(await service.listIsolatedWindows()).toHaveLength(0);
    const afterChainEdit = (await service.listProfiles()).find((p) => p.id === profile.id)!;
    expect(afterChainEdit.geo.resolvedExitIp).toBeNull();
    expect(afterChainEdit.geo.resolvedCountryCode).toBeNull();
    expect(afterChainEdit.geo.resolvedCity).toBeNull();
    expect(afterChainEdit.geo.resolvedAsn).toBeNull();
    expect(afterChainEdit.geo.resolvedTimezone).toBeNull();
    expect(afterChainEdit.geo.resolvedLocale).toBe('en_US.UTF-8');
    expect(afterChainEdit.geo.resolvedBrowserLang).toBe('en-US');
    expect(afterChainEdit.geo.lastVerifiedAt).toBeNull();

    // 4. Stopped runtime with empty appliedEnv: {} must NOT fail diagnostics once egress is verified
    await service.verifyProfileEgress(profile.id);
    const diagStopped = await service.getProfileDiagnostics(profile.id);
    expect(diagStopped.securityChecks.every((c) => c.passed)).toBe(true);

    // 5. updateProfile resets resolvedLocale / resolvedBrowserLang when localeMode changes
    const afterLocaleReset = await service.updateProfile({
      id: profile.id,
      localeMode: 'en_US',
    });
    expect(afterLocaleReset.geo.resolvedLocale).toBe('en_US.UTF-8');
    expect(afterLocaleReset.geo.resolvedBrowserLang).toBe('en-US');

    // 6. Failed verifyProfileEgress clears stale geo fields
    egressMode = 'fail';
    const failRes = await service.verifyProfileEgress(profile.id);
    expect(failRes.ok).toBe(false);
    const afterFailEgress = (await service.listProfiles()).find((p) => p.id === profile.id)!;
    expect(afterFailEgress.geo.resolvedExitIp).toBeNull();
    expect(afterFailEgress.geo.resolvedCountryCode).toBeNull();
    expect(afterFailEgress.geo.resolvedCity).toBeNull();
    expect(afterFailEgress.geo.resolvedAsn).toBeNull();
    expect(afterFailEgress.geo.resolvedTimezone).toBeNull();
    expect(afterFailEgress.geo.lastVerifiedAt).toBeNull();
    egressMode = 'uk';

    // 7. installMihomoBinary stops running sidecar BEFORE writing new binary, then re-syncs
    expect(mihomoRunning).toBe(true);
    callOrder.length = 0;
    await service.installMihomoBinary({ expectedSha256: 'a'.repeat(64) });
    expect(callOrder).toEqual(['mihomo.stop', 'installMihomoFn', 'mihomo.applyConfig']);

    // 8. handleMihomoUnexpectedExit stops running runtimes too
    await service.verifyProfileEgress(profile.id);
    await service.startProfileRuntime(profile.id);
    expect(spyRuntime.getStatus(profile.id)?.status).toBe('running');
    unexpectedExitCb!(1, null);
    await vi.waitFor(
      () => {
        expect(spyRuntime.getStatus(profile.id)?.status).toBe('stopped');
      },
      { interval: 5 },
    );

    // 9. resetProfileIdentity validates existence BEFORE clearProfilePartition & removes scratch-tools
    const clearBeforeUnknown = clearPartitionCalls;
    await expect(service.resetProfileIdentity(crypto.randomUUID(), 'full')).rejects.toThrow(
      /not found/i,
    );
    expect(clearPartitionCalls).toBe(clearBeforeUnknown);

    const scratchRootName =
      process.platform === 'win32'
        ? 'claudedeck-scratch'
        : `claudedeck-scratch-${process.getuid?.() ?? 'user'}`;
    const tmpScratchDir = path.join(os.tmpdir(), scratchRootName, 'scratch-tools', profile.id);
    const legacyScratchDir = path.join(dataDir, 'scratch-tools', profile.id);
    fs.mkdirSync(tmpScratchDir, { recursive: true });
    fs.mkdirSync(legacyScratchDir, { recursive: true });
    await service.resetProfileIdentity(profile.id, 'full');
    expect(fs.existsSync(tmpScratchDir)).toBe(false);
    expect(fs.existsSync(legacyScratchDir)).toBe(false);

    fs.mkdirSync(tmpScratchDir, { recursive: true });
    fs.mkdirSync(legacyScratchDir, { recursive: true });
    await service.deleteProfile(profile.id);
    expect(fs.existsSync(tmpScratchDir)).toBe(false);
    expect(fs.existsSync(legacyScratchDir)).toBe(false);

    // 10. shutdown() invokes runtimeManager.stopAll()
    await service.shutdown();
    expect(stopAllCalls).toBeGreaterThanOrEqual(1);
  });

  it('enforces Stream C security hardenings: pre-validated vault mutations, stale egress race rejection, active-session drift kill-switch, Mihomo install guards, and non-entry chain hop probe skip', async () => {
    const dataDir = makeWorkspaceTemp('svc-streamc-hardening-');

    let mihomoStopCalls = 0;
    let mihomoRunning = true;
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => mihomoRunning,
      async applyConfig() {
        mihomoRunning = true;
        return {
          running: true,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        mihomoStopCalls += 1;
        mihomoRunning = false;
      },
    };

    const statuses = new Map<string, ReturnType<RuntimeDriverLike['getStatus']>>();
    const spyRuntime: RuntimeDriverLike = {
      async start(profile) {
        const info = {
          profileId: profile.id,
          status: 'running' as const,
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics' as const],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profile.id.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: {
            TZ: profile.geo.resolvedTimezone ?? 'America/Los_Angeles',
            LANG: profile.geo.resolvedLocale,
            LC_ALL: profile.geo.resolvedLocale,
            HOME: profile.fingerprint.guestUsers.workspaceHome,
            USER: profile.fingerprint.guestUsers.workspaceUser,
            LOGNAME: profile.fingerprint.guestUsers.workspaceUser,
            PATH: '/usr/local/bin:/usr/bin:/bin',
          },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        statuses.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        const stopped = {
          profileId,
          status: 'stopped' as const,
          runtimeMode: 'preview-sandbox' as const,
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
        statuses.set(profileId, stopped);
        return stopped;
      },
      async openSurface(profileId) {
        return statuses.get(profileId)!;
      },
      getStatus(profileId) {
        return statuses.get(profileId) ?? null;
      },
    };

    let nextWinId = 2000;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    const probedServers: string[] = [];
    let verifyResponder: () => Promise<{
      ok: boolean;
      exitIp: string | null;
      countryCode: string | null;
      countryName: string | null;
      city: string | null;
      asn: string | null;
      timezone: string | null;
      alignedLocale: string | null;
      alignedBrowserLang: string | null;
      latencyMs: number | null;
      checkedAt: string;
      error: string | null;
    }> = async () => ({
      ok: true,
      exitIp: '198.51.100.10',
      countryCode: 'US',
      countryName: 'United States',
      city: 'Los Angeles',
      asn: 'AS15169',
      timezone: 'America/Los_Angeles',
      alignedLocale: 'en_US.UTF-8',
      alignedBrowserLang: 'en-US',
      latencyMs: 20,
      checkedAt: new Date().toISOString(),
      error: null,
    });

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      runtimeManager: spyRuntime,
      isolatedWindowManager,
      probeLatencyFn: async (target) => {
        probedServers.push(target.server);
        return 42;
      },
      verifyExitFn: async () => verifyResponder(),
      installMihomoFn: async (opts) => ({
        installed: true,
        binaryPath: path.join(opts.workDir, 'bin', 'mihomo'),
        sha256: 'b'.repeat(64),
        bytesWritten: 1024,
        installedAt: new Date().toISOString(),
      }),
    });

    const proxies = await service.importProxyContent({
      sourceName: 'Chain Probe Pool',
      kind: 'uri-list',
      contentOrUrl: [
        'socks5://u1:p1@entry-hop.example.net:1080#Entry-Hop',
        'socks5://u2:p2@exit-only-hop.example.net:1080#Exit-Only-Hop',
        'socks5://u3:p3@standalone.example.net:1080#Standalone-Node',
      ].join('\n'),
    });
    const entryNode = proxies.nodes.find((n) => n.name === 'Entry-Hop')!;
    const exitOnlyNode = proxies.nodes.find((n) => n.name === 'Exit-Only-Hop')!;
    const standaloneNode = proxies.nodes.find((n) => n.name === 'Standalone-Node')!;

    await service.saveProxyChain({
      name: 'Two-Hop-Residential',
      hopNodeIds: [entryNode.id, exitOnlyNode.id],
    });

    // 1. High Security #7: probeNodesLatency MUST skip direct TCP probe for non-entry-only chain hop
    const afterProbe = await service.probeNodesLatency();
    expect(probedServers).toContain('entry-hop.example.net');
    expect(probedServers).toContain('standalone.example.net');
    expect(probedServers).not.toContain('exit-only-hop.example.net');

    const probedExitOnly = afterProbe.nodes.find((n) => n.id === exitOnlyNode.id)!;
    expect(probedExitOnly.latencyMs).toBeNull();
    expect(probedExitOnly.lastError).toMatch(/skipped.*non-entry/i);

    // 2. Important #8: Invalid RemoteVpsConfig in createProfile & updateProfile MUST NOT leak or delete SecretVault entries
    const vaultPath = path.join(dataDir, 'secrets.enc.json');
    const vaultCountBeforeCreate = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    ).length;

    await expect(
      service.createProfile({
        name: 'Bad-VPS-Create',
        group: 'Test',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'remote-vps',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: standaloneNode.id,
        expectedCountryCode: 'US',
        remoteVps: {
          endpointUrl: 'wss://vps.example.com:8443/tunnel',
          pinnedCertSha256: 'not-valid-64-hex',
          credentialToken: 'super-secret-token-should-not-persist',
        },
        initialMounts: [],
      }),
    ).rejects.toThrow();

    const vaultCountAfterBadCreate = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    ).length;
    expect(vaultCountAfterBadCreate).toBe(vaultCountBeforeCreate);

    const validProfile = await service.createProfile({
      name: 'Valid-VPS-Profile',
      group: 'Test',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'remote-vps',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: standaloneNode.id,
      expectedCountryCode: 'US',
      remoteVps: {
        endpointUrl: 'wss://vps.example.com:8443/tunnel',
        pinnedCertSha256: 'a'.repeat(64),
        credentialToken: 'initial-valid-token-1234',
      },
      initialMounts: [],
    });
    const originalSecretId = validProfile.remoteVps!.credentialSecretId;
    expect(service.vault.getSecret(originalSecretId)).toBe('initial-valid-token-1234');

    // Failed updateProfile with invalid pinnedCertSha256 MUST preserve original vault secret and write zero orphans
    const vaultKeysBeforeBadUpdate = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    );
    await expect(
      service.updateProfile({
        id: validProfile.id,
        remoteVps: {
          endpointUrl: 'wss://vps2.example.com:8443/tunnel',
          pinnedCertSha256: 'bad-sha',
          credentialToken: 'new-token-must-not-write',
        },
      }),
    ).rejects.toThrow();
    expect(service.vault.getSecret(originalSecretId)).toBe('initial-valid-token-1234');
    const vaultKeysAfterBadUpdate = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    );
    expect(vaultKeysAfterBadUpdate).toEqual(vaultKeysBeforeBadUpdate);

    // Valid credential rotation writes new secret and deletes superseded secret ONLY after commit
    const rotatedProfile = await service.updateProfile({
      id: validProfile.id,
      remoteVps: {
        endpointUrl: 'wss://vps2.example.com:8443/tunnel',
        pinnedCertSha256: 'b'.repeat(64),
        credentialToken: 'rotated-valid-token-5678',
      },
    });
    const rotatedSecretId = rotatedProfile.remoteVps!.credentialSecretId;
    expect(rotatedSecretId).not.toBe(originalSecretId);
    expect(service.vault.getSecret(rotatedSecretId)).toBe('rotated-valid-token-5678');
    expect(service.vault.hasSecret(originalSecretId)).toBe(false);

    // 3. Important #9: verifyProfileEgress discards stale result when proxy binding changes mid-flight
    let releaseVerify!: () => void;
    let notifyVerifyEntered!: () => void;
    const verifyEntered = new Promise<void>((resolve) => {
      notifyVerifyEntered = resolve;
    });
    verifyResponder = () =>
      new Promise((resolve) => {
        notifyVerifyEntered();
        releaseVerify = () =>
          resolve({
            ok: true,
            exitIp: '198.51.100.99',
            countryCode: 'US',
            countryName: 'United States',
            city: 'Los Angeles',
            asn: 'AS15169',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 15,
            checkedAt: new Date().toISOString(),
            error: null,
          });
      });

    const inFlightVerify = service.verifyProfileEgress(validProfile.id);
    await verifyEntered;
    await service.updateProfile({
      id: validProfile.id,
      proxyTargetId: entryNode.id,
    });
    releaseVerify();
    await expect(inFlightVerify).rejects.toThrow(/binding changed during egress verification/i);
    const afterStaleDiscard = (await service.listProfiles()).find((p) => p.id === validProfile.id)!;
    expect(afterStaleDiscard.geo.resolvedExitIp).toBeNull();
    expect(afterStaleDiscard.geo.resolvedTimezone).toBeNull();

    // 4. Medium #13: installMihomoBinary refuses when runtime running OR isolated window open OR missing expectedSha256
    verifyResponder = async () => ({
      ok: true,
      exitIp: '198.51.100.10',
      countryCode: 'US',
      countryName: 'United States',
      city: 'Los Angeles',
      asn: 'AS15169',
      timezone: 'America/Los_Angeles',
      alignedLocale: 'en_US.UTF-8',
      alignedBrowserLang: 'en-US',
      latencyMs: 20,
      checkedAt: new Date().toISOString(),
      error: null,
    });
    await service.verifyProfileEgress(validProfile.id);
    await service.openIsolatedWindow({ profileId: validProfile.id, target: 'self-test' });
    await service.startProfileRuntime(validProfile.id);

    const stopsBeforeBlockedInstall = mihomoStopCalls;
    await expect(
      service.installMihomoBinary({ expectedSha256: 'b'.repeat(64) }),
    ).rejects.toThrow(/while a profile runtime is running or an isolated window is open/i);
    expect(mihomoStopCalls).toBe(stopsBeforeBlockedInstall);

    // 5. Medium #13: verifyProfileEgress detects timezone/country drift while running/open -> fail-closed stop + close window!
    verifyResponder = async () => ({
      ok: true,
      exitIp: '81.2.69.160',
      countryCode: 'GB',
      countryName: 'United Kingdom',
      city: 'London',
      asn: 'AS2856',
      timezone: 'Europe/London',
      alignedLocale: 'en_GB.UTF-8',
      alignedBrowserLang: 'en-GB',
      latencyMs: 25,
      checkedAt: new Date().toISOString(),
      error: null,
    });
    await service.verifyProfileEgress(validProfile.id);
    expect(spyRuntime.getStatus(validProfile.id)?.status).toBe('stopped');
    expect(await service.listIsolatedWindows()).toHaveLength(0);

    // Also test failure while running/open -> fail-closed stop + close window
    await service.updateProfile({
      id: validProfile.id,
      expectedCountryCode: 'GB',
    });
    await service.verifyProfileEgress(validProfile.id);
    await service.openIsolatedWindow({ profileId: validProfile.id, target: 'self-test' });
    await service.startProfileRuntime(validProfile.id);
    expect(spyRuntime.getStatus(validProfile.id)?.status).toBe('running');
    expect(await service.listIsolatedWindows()).toHaveLength(1);

    verifyResponder = async () => ({
      ok: false,
      exitIp: null,
      countryCode: null,
      countryName: null,
      city: null,
      asn: null,
      timezone: null,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: null,
      checkedAt: new Date().toISOString(),
      error: 'Proxy timed out',
    });
    await service.verifyProfileEgress(validProfile.id);
    expect(spyRuntime.getStatus(validProfile.id)?.status).toBe('stopped');
    expect(await service.listIsolatedWindows()).toHaveLength(0);

    // Missing expectedSha256 rejected BEFORE touching live Mihomo sidecar
    const stopsBeforeMissingSha = mihomoStopCalls;
    await expect(service.installMihomoBinary({})).rejects.toThrow(/expectedSha256/i);
    expect(mihomoStopCalls).toBe(stopsBeforeMissingSha);

    await service.shutdown();
  });

  it('redacts os.homedir(), dataDir, and Bearer tokens before persisting target.lastError on runtime start failure', async () => {
    const dataDir = makeWorkspaceTemp('svc-redact-lasterror-');
    const homeDir = os.homedir();
    const failingRuntime: RuntimeManagerLike = {
      async start() {
        throw new Error(
          `EACCES opening ${path.join(dataDir, '.vault.key')} under ${path.join(homeDir, 'Library', 'Keychains')} (Authorization: Bearer secret_tok_123)`,
        );
      },
      async stop(profileId) {
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface(profileId) {
        throw new Error(`Not running: ${profileId}`);
      },
      getStatus() {
        return null;
      },
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      runtimeManager: failingRuntime,
    });

    const proxies = await service.importProxyContent({
      sourceName: 'Redact Error Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-err.example.net:1080#US-Err',
    });
    const profile = await service.createProfile({
      name: 'Redact-Error-Profile',
      group: 'Audit',
      tags: [],
      notes: '',
      accentColor: '#ef4444',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    await expect(service.startProfileRuntime(profile.id)).rejects.toThrow(/EACCES/);

    const updated = (await service.listProfiles()).find((p) => p.id === profile.id)!;
    expect(updated.status).toBe('error');
    expect(updated.lastError).toBeTruthy();
    expect(updated.lastError).not.toContain(dataDir);
    expect(updated.lastError).not.toContain(homeDir);
    expect(updated.lastError).not.toContain('secret_tok_123');
    expect(updated.lastError).toContain('[REDACTED_PATH]');
    expect(updated.lastError).toContain('Bearer [REDACTED]');

    const rawStateOnDisk = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    expect(rawStateOnDisk).not.toContain(dataDir);
    expect(rawStateOnDisk).not.toContain(homeDir);
    expect(rawStateOnDisk).not.toContain('secret_tok_123');

    await service.shutdown();
  });

  it('refreshes subscription proxy sources preserving matching node IDs, rotating SecretVault creds post-commit, clearing stale geo/active sessions, and rejecting non-subscriptions', async () => {
    const dataDir = makeWorkspaceTemp('svc-refresh-sub-');
    const subUrl = 'https://sub.example.net/feed/team-pool.txt';

    const oldPassB = 'old-tr0jan-secret-111';
    const newPassB = 'rotated-tr0jan-secret-999';
    const passA = 'stable-socks-pass-000';
    const passC = 'removed-node-pass-222';
    const passD = 'added-node-pass-333';

    let currentFeed = [
      `socks5://userA:${passA}@node-a.example.net:1080#US-Stable-A`,
      `trojan://${oldPassB}@node-b.example.net:443?sni=b.example.net#US-Rotate-B`,
      `trojan://${passC}@node-c.example.net:443?sni=c.example.net#US-Remove-C`,
    ].join('\n');

    let fetchedUrls: string[] = [];
    let lastAppliedNodes: Array<{ id: string; name: string; outboundConfig: Record<string, unknown> }> = [];
    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => lastAppliedNodes.length > 0,
      async applyConfig(params) {
        lastAppliedNodes = params.nodes.map((n) => ({
          id: n.id,
          name: n.name,
          outboundConfig: structuredClone(n.outboundConfig),
        }));
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        lastAppliedNodes = [];
      },
    };

    const statuses = new Map<string, ReturnType<RuntimeDriverLike['getStatus']>>();
    const stoppedProfileIds: string[] = [];
    const spyRuntime: RuntimeDriverLike = {
      async start(profile) {
        const info = {
          profileId: profile.id,
          status: 'running' as const,
          runtimeMode: profile.runtimeMode,
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        statuses.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        stoppedProfileIds.push(profileId);
        const info = {
          profileId,
          status: 'stopped' as const,
          runtimeMode: 'preview-sandbox' as const,
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
        statuses.set(profileId, info);
        return info;
      },
      async openSurface(profileId) {
        throw new Error(`Unsupported surface in spy: ${profileId}`);
      },
      getStatus(profileId) {
        return statuses.get(profileId) ?? null;
      },
    };

    let nextWinId = 4000;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      runtimeManager: spyRuntime,
      isolatedWindowManager,
      fetchSubscriptionFn: async (url) => {
        fetchedUrls.push(url);
        return currentFeed;
      },
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.22',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Los Angeles',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 22,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    // 1. Import subscription source + a non-subscription manual source
    const initialSnap = await service.importProxyContent({
      sourceName: 'Team Subscription',
      kind: 'subscription-url',
      contentOrUrl: subUrl,
    });
    const subSource = initialSnap.sources.find((s) => s.kind === 'subscription-url')!;
    const nodeA = initialSnap.nodes.find((n) => n.name === 'US-Stable-A')!;
    const nodeB = initialSnap.nodes.find((n) => n.name === 'US-Rotate-B')!;
    const nodeC = initialSnap.nodes.find((n) => n.name === 'US-Remove-C')!;
    const oldSecretB = nodeB.secretRefId!;
    const oldSecretC = nodeC.secretRefId!;

    const withManual = await service.addManualProxy({
      name: 'Manual-NonSub',
      protocol: 'http',
      server: 'manual.example.net',
      port: 8080,
      tls: false,
    });
    const manualSource = withManual.sources.find((s) => s.kind === 'manual')!;

    // Reject refreshing non-subscription and unknown sources
    await expect(service.refreshProxySource(manualSource.id)).rejects.toThrow(
      /not a refreshable subscription/i,
    );
    await expect(service.refreshProxySource('src_does_not_exist')).rejects.toThrow(/not found/i);

    // Build a chain using Node C (will be broken when Node C is removed)
    const withChain = await service.saveProxyChain({
      name: 'Chain-With-C',
      hopNodeIds: [nodeA.id, nodeC.id],
    });
    expect(withChain.chains).toHaveLength(1);

    // Bind 3 profiles: P1 -> Node A (unchanged), P2 -> Node B (updated), P3 -> Node C (removed)
    const p1 = await service.createProfile({
      name: 'P1-Stable',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeA.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const p2 = await service.createProfile({
      name: 'P2-Rotated',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeB.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });
    const p3 = await service.createProfile({
      name: 'P3-Removed',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: nodeC.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    await service.verifyProfileEgress(p1.id);
    await service.verifyProfileEgress(p2.id);
    await service.verifyProfileEgress(p3.id);
    await service.startProfileRuntime(p2.id);
    await service.openIsolatedWindow({ profileId: p2.id, target: 'self-test' });
    await service.startProfileRuntime(p3.id);

    // 2. Empty/invalid refresh MUST fail cleanly without destroying existing nodes or secrets
    currentFeed = '# empty invalid feed';
    await expect(service.refreshProxySource(subSource.id)).rejects.toThrow(/0 supported proxy nodes/i);
    expect((await service.getProxiesState()).nodes.filter((n) => n.sourceId === subSource.id)).toHaveLength(3);
    expect(service.vault.hasSecret(oldSecretB)).toBe(true);

    // 3. M5 Important #8 rollback proof: if store.mutate throws, new secrets are rolled back & old secrets remain intact
    currentFeed = [
      `socks5://userA:${passA}@node-a.example.net:1080#US-Stable-A`,
      `trojan://${newPassB}@node-b.example.net:443?sni=b.example.net#US-Rotate-B`,
      `trojan://${passD}@node-d.example.net:443?sni=d.example.net#US-Added-D`,
    ].join('\n');

    const vaultPath = path.join(dataDir, 'secrets.enc.json');
    const vaultKeysBeforeRollback = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    ).sort();
    const origMutate = service.store.mutate.bind(service.store);
    const mutateSpy = vi.spyOn(service.store, 'mutate').mockImplementationOnce(() => {
      throw new Error('Simulated disk write failure');
    });
    await expect(service.refreshProxySource(subSource.id)).rejects.toThrow(
      /Simulated disk write failure/,
    );
    mutateSpy.mockImplementation(origMutate);
    mutateSpy.mockRestore();

    const vaultKeysAfterRollback = Object.keys(
      (JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { records: Record<string, unknown> })
        .records,
    ).sort();
    expect(vaultKeysAfterRollback).toEqual(vaultKeysBeforeRollback);
    expect(service.vault.hasSecret(oldSecretB)).toBe(true);
    expect(service.vault.hasSecret(oldSecretC)).toBe(true);

    // Re-open P2 active window & runtime before happy-path refresh
    await service.startProfileRuntime(p2.id);
    await service.openIsolatedWindow({ profileId: p2.id, target: 'self-test' });
    await service.startProfileRuntime(p3.id);
    fetchedUrls = [];

    // 4. Happy-path refresh: A unchanged, B secret rotated (ID preserved!), C removed, D added
    const refreshResult = await service.refreshProxySource(subSource.id);
    expect(fetchedUrls).toEqual([subUrl]);
    expect(refreshResult.sourceId).toBe(subSource.id);
    expect(refreshResult.addedCount).toBe(1);
    expect(refreshResult.updatedCount).toBe(1);
    expect(refreshResult.removedCount).toBe(1);

    const refreshedNodes = refreshResult.snapshot.nodes.filter((n) => n.sourceId === subSource.id);
    expect(refreshedNodes).toHaveLength(3);
    const refreshedA = refreshedNodes.find((n) => n.name === 'US-Stable-A')!;
    const refreshedB = refreshedNodes.find((n) => n.name === 'US-Rotate-B')!;
    const refreshedD = refreshedNodes.find((n) => n.name === 'US-Added-D')!;

    // Existing matching node IDs MUST be preserved
    expect(refreshedA.id).toBe(nodeA.id);
    expect(refreshedB.id).toBe(nodeB.id);
    expect(refreshedNodes.find((n) => n.name === 'US-Remove-C')).toBeUndefined();

    // Secret rotation: new secret written for B, old secrets for B & C deleted AFTER commit, zero plaintext in state/snapshot
    expect(refreshedB.secretRefId).toBeTruthy();
    expect(refreshedB.secretRefId).not.toBe(oldSecretB);
    expect(service.vault.hasSecret(refreshedB.secretRefId!)).toBe(true);
    expect(service.vault.hasSecret(oldSecretB)).toBe(false);
    expect(service.vault.hasSecret(oldSecretC)).toBe(false);
    expect(refreshedD.secretRefId).toBeTruthy();
    expect(service.vault.hasSecret(refreshedD.secretRefId!)).toBe(true);

    const stateJsonRaw = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    expect(stateJsonRaw).not.toContain(newPassB);
    expect(stateJsonRaw).not.toContain(passD);
    expect(stateJsonRaw).not.toContain(subUrl);
    expect(refreshedB.outboundConfig).not.toHaveProperty('password');

    // Mihomo sidecar re-synced with rotated secret for bound Node B
    const mihomoB = lastAppliedNodes.find((n) => n.id === nodeB.id);
    expect(mihomoB?.outboundConfig.password).toBe(newPassB);

    // Broken chain referencing removed Node C was pruned
    expect(refreshResult.snapshot.chains).toHaveLength(0);

    // Profile impact assertions
    const profilesAfter = await service.listProfiles();
    const afterP1 = profilesAfter.find((p) => p.id === p1.id)!;
    const afterP2 = profilesAfter.find((p) => p.id === p2.id)!;
    const afterP3 = profilesAfter.find((p) => p.id === p3.id)!;

    // P1 (unchanged Node A): binding and verified geo preserved!
    expect(afterP1.proxy.targetId).toBe(nodeA.id);
    expect(afterP1.geo.resolvedTimezone).toBe('America/Los_Angeles');
    expect(afterP1.geo.lastVerifiedAt).toBeTruthy();

    // P2 (updated Node B): binding preserved, runtime stopped, isolated window closed, geo cleared!
    expect(afterP2.proxy.targetId).toBe(nodeB.id);
    expect(afterP2.geo.resolvedTimezone).toBeNull();
    expect(afterP2.geo.resolvedExitIp).toBeNull();
    expect(afterP2.geo.lastVerifiedAt).toBeNull();
    expect(afterP2.geo.resolvedLocale).toBe('en_US.UTF-8');
    expect(afterP2.geo.resolvedBrowserLang).toBe('en-US');
    expect(stoppedProfileIds).toContain(p2.id);
    expect(await service.listIsolatedWindows()).toHaveLength(0);

    // P3 (removed Node C): runtime stopped, targetId cleared to null, geo cleared!
    expect(afterP3.proxy.targetId).toBeNull();
    expect(afterP3.geo.resolvedTimezone).toBeNull();
    expect(afterP3.geo.lastVerifiedAt).toBeNull();
    expect(stoppedProfileIds).toContain(p3.id);

    // Source metadata updated
    const updatedSource = refreshResult.snapshot.sources.find((s) => s.id === subSource.id)!;
    expect(updatedSource.nodeCount).toBe(3);

    await service.shutdown();
  });

  it('verifies all profiles egress with bounded concurrency (<=3), skipping unbound and tallying verified vs failed/country-mismatch', async () => {
    const dataDir = makeWorkspaceTemp('svc-batch-egress-');
    let inFlight = 0;
    let peakConcurrency = 0;

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      verifyExitFn: async ({ mixedPort, expectedCountryCode }) => {
        inFlight += 1;
        peakConcurrency = Math.max(peakConcurrency, inFlight);
        try {
          await new Promise((r) => setTimeout(r, 25));
          // Port 24103 simulates proxy timeout with sensitive path/token in error
          if (mixedPort === 24103) {
            return {
              ok: false,
              exitIp: null,
              countryCode: null,
              countryName: null,
              city: null,
              asn: null,
              timezone: null,
              alignedLocale: null,
              alignedBrowserLang: null,
              latencyMs: null,
              checkedAt: new Date().toISOString(),
              error: `Timeout reading ${dataDir} Bearer secret_batch_tok_999`,
            };
          }
          // Port 24104 simulates country mismatch (expected GB, exited US)
          if (expectedCountryCode === 'GB') {
            return {
              ok: false,
              exitIp: '198.51.100.55',
              countryCode: 'US',
              countryName: 'United States',
              city: 'Los Angeles',
              asn: 'AS15169',
              timezone: 'America/Los_Angeles',
              alignedLocale: null,
              alignedBrowserLang: null,
              latencyMs: 30,
              checkedAt: new Date().toISOString(),
              error: 'Exit country mismatch: expected "GB", but proxy exited in "US".',
            };
          }
          return {
            ok: true,
            exitIp: `198.51.100.${mixedPort - 24090}`,
            countryCode: 'US',
            countryName: 'United States',
            city: 'Los Angeles',
            asn: 'AS15169',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 18,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        } finally {
          inFlight -= 1;
        }
      },
    });

    const proxies = await service.importProxyContent({
      sourceName: 'Batch Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-batch.example.net:1080#US-Batch',
    });
    const nodeId = proxies.nodes[0]!.id;

    // Ports allocated sequentially: 24100, 24101, 24102 (ok), 24103 (fail), 24104 (country mismatch), 24105 (unbound)
    const mk = (name: string, targetId: string | null, expectedCountryCode: string | null) =>
      service.createProfile({
        name,
        group: 'Batch',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: targetId,
        expectedCountryCode,
        initialMounts: [],
      });

    const pOk1 = await mk('Batch-OK-1', nodeId, 'US');
    const pOk2 = await mk('Batch-OK-2', nodeId, 'US');
    const pOk3 = await mk('Batch-OK-3', nodeId, 'US');
    const pFail = await mk('Batch-Fail', nodeId, 'US');
    const pMismatch = await mk('Batch-Mismatch', nodeId, 'GB');
    const pUnbound = await mk('Batch-Unbound', null, null);

    const batch = await service.verifyAllProfilesEgress();
    expect(batch.total).toBe(6);
    expect(batch.verifiedCount).toBe(3);
    expect(batch.failedCount).toBe(2);
    expect(batch.skippedCount).toBe(1);
    expect(batch.results).toHaveLength(6);

    // Bounded concurrency strictly <= 3 (and actually ran concurrently > 1)
    expect(peakConcurrency).toBeGreaterThan(1);
    expect(peakConcurrency).toBeLessThanOrEqual(3);

    const byId = new Map(batch.results.map((r) => [r.profileId, r]));
    expect(byId.get(pOk1.id)?.status).toBe('verified');
    expect(byId.get(pOk2.id)?.status).toBe('verified');
    expect(byId.get(pOk3.id)?.status).toBe('verified');
    expect(byId.get(pFail.id)?.status).toBe('failed');
    expect(byId.get(pFail.id)?.reason).not.toContain(dataDir);
    expect(byId.get(pFail.id)?.reason).not.toContain('secret_batch_tok_999');
    expect(byId.get(pFail.id)?.reason).toContain('[REDACTED_PATH]');
    expect(byId.get(pFail.id)?.reason).toContain('Bearer [REDACTED]');
    // egress.error returned over IPC MUST also be redacted (never raw host paths or Bearer tokens)
    expect(byId.get(pFail.id)?.egress?.error).not.toContain(dataDir);
    expect(byId.get(pFail.id)?.egress?.error).not.toContain('secret_batch_tok_999');
    expect(byId.get(pFail.id)?.egress?.error).toContain('[REDACTED_PATH]');
    expect(byId.get(pFail.id)?.egress?.error).toContain('Bearer [REDACTED]');
    const failDiag = await service.getProfileDiagnostics(pFail.id);
    expect(failDiag.lastEgress?.error).not.toContain(dataDir);
    expect(failDiag.lastEgress?.error).not.toContain('secret_batch_tok_999');
    expect(byId.get(pMismatch.id)?.status).toBe('failed');
    expect(byId.get(pMismatch.id)?.reason).toMatch(/country mismatch/i);
    expect(byId.get(pUnbound.id)).toEqual({
      profileId: pUnbound.id,
      profileName: 'Batch-Unbound',
      status: 'skipped',
      egress: null,
      reason: 'No proxy node or chain bound',
    });

    // Subset filtering via profileIds
    const subset = await service.verifyAllProfilesEgress({
      profileIds: [pOk1.id, pUnbound.id],
    });
    expect(subset.total).toBe(2);
    expect(subset.verifiedCount).toBe(1);
    expect(subset.failedCount).toBe(0);
    expect(subset.skippedCount).toBe(1);

    await service.shutdown();
  });

  it('serializes concurrent refreshProxySource commits, prunes chains created mid-refresh, redacts configured homeDir, and fails closed on null timezone', async () => {
    const dataDir = makeWorkspaceTemp('svc-concurrent-refresh-');
    const fakeHome = makeWorkspaceTemp('svc-fake-home-');
    let fetchCount = 0;
    let firstStopStarted!: () => void;
    const firstStopStartedPromise = new Promise<void>((resolve) => {
      firstStopStarted = resolve;
    });
    let releaseFirstStop!: () => void;
    const releaseFirstStopPromise = new Promise<void>((resolve) => {
      releaseFirstStop = resolve;
    });
    let runningProfileId: string | null = null;
    let stopCalls = 0;

    const service = new DeckService({
      dataDir,
      homeDir: fakeHome,
      mihomoManager: createStubMihomo(),
      fetchSubscriptionFn: async () => {
        fetchCount += 1;
        if (fetchCount === 1) {
          return [
            'socks5://u1:pass-v1@us-1.example.net:1080#US-Node-1',
            'socks5://u2:pass-v1@us-2.example.net:1080#US-Node-2',
          ].join('\n');
        }
        if (fetchCount === 2) {
          // Refresh #1 rotates pass-v1 -> pass-v2 and removes US-Node-2
          return 'socks5://u1:pass-v2@us-1.example.net:1080#US-Node-1';
        }
        // Concurrent Refresh #2 rotates pass-v2 -> pass-v3
        return 'socks5://u1:pass-v3@us-1.example.net:1080#US-Node-1';
      },
      runtimeManager: {
        start: async () => {
          throw new Error('unused');
        },
        stop: async (profileId) => {
          stopCalls += 1;
          if (stopCalls === 1) {
            firstStopStarted();
            await releaseFirstStopPromise;
          }
          if (runningProfileId === profileId) {
            runningProfileId = null;
          }
          return {
            profileId,
            mode: 'preview-sandbox',
            status: 'stopped',
            startedAt: null,
            activeSurfaces: [],
            bundleDir: '/tmp/b',
            appliedEnv: {},
            tunnelConnected: false,
          };
        },
        openSurface: async () => {
          throw new Error('unused');
        },
        getStatus: (profileId) =>
          runningProfileId === profileId
            ? {
                profileId,
                mode: 'preview-sandbox',
                status: 'running',
                startedAt: new Date().toISOString(),
                activeSurfaces: ['desktop'],
                bundleDir: '/tmp/b',
                appliedEnv: { TZ: 'America/Los_Angeles' },
                tunnelConnected: false,
              }
            : null,
        inspectDiagnostics: async () => ({ securityChecks: [] }),
      },
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.55',
        countryCode: 'US',
        countryName: 'United States',
        city: null,
        asn: null,
        timezone: null, // Invalid: missing IANA TZ must fail closed even if ok=true
        alignedLocale: null,
        alignedBrowserLang: null,
        latencyMs: 12,
        checkedAt: new Date().toISOString(),
        error: `probe failed near ${fakeHome}/secret-dir`,
      }),
    });

    const initial = await service.importProxyContent({
      sourceName: 'Concurrent Sub',
      kind: 'subscription-url',
      contentOrUrl: 'https://sub.example.net/concurrent',
    });
    const sourceId = initial.sources[0]!.id;
    const node1Id = initial.nodes.find((n) => n.name === 'US-Node-1')!.id;
    const node2Id = initial.nodes.find((n) => n.name === 'US-Node-2')!.id;

    const pBound = await service.createProfile({
      name: 'Concurrent-Bound',
      group: 'Sub',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: node1Id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    // 1. Missing timezone must fail closed in BOTH verifyProfileEgress & verifyAllProfilesEgress,
    // and configured homeDir must be redacted from returned egress.error & reason.
    const singleNullTz = await service.verifyProfileEgress(pBound.id);
    expect(singleNullTz.ok).toBe(false);
    expect(singleNullTz.error).not.toContain(fakeHome);
    expect(singleNullTz.error).toContain('[REDACTED_PATH]');

    const batchNullTz = await service.verifyAllProfilesEgress({ profileIds: [pBound.id] });
    expect(batchNullTz.verifiedCount).toBe(0);
    expect(batchNullTz.failedCount).toBe(1);
    expect(batchNullTz.results[0]?.status).toBe('failed');
    expect(batchNullTz.results[0]?.egress?.ok).toBe(false);
    expect(batchNullTz.results[0]?.egress?.error).not.toContain(fakeHome);
    expect(batchNullTz.results[0]?.reason).not.toContain(fakeHome);

    // 2. Concurrent refreshProxySource must serialize commits & prune chains created during await
    runningProfileId = pBound.id;
    const refresh1Promise = service.refreshProxySource(sourceId);
    await firstStopStartedPromise;

    // While refresh #1 is awaiting stopProfileRuntime, create a chain referencing removed node2Id
    // and kick off concurrent refresh #2.
    await service.saveProxyChain({
      name: 'Mid-Refresh-Chain',
      hopNodeIds: [node1Id, node2Id],
    });
    const refresh2Promise = service.refreshProxySource(sourceId);

    releaseFirstStop();
    const [r1, r2] = await Promise.all([refresh1Promise, refresh2Promise]);
    expect(r1.removedCount).toBe(1);
    expect(r2.updatedCount).toBe(1);

    // Final persisted state must contain pass-v3 in Vault, zero dangling chains, and valid secretRefId
    const finalProxies = await service.getProxiesState();
    expect(finalProxies.chains).toHaveLength(0);
    expect(finalProxies.nodes).toHaveLength(1);
    const survivingSecretRef = finalProxies.nodes[0]!.secretRefId;
    expect(survivingSecretRef).toBeTruthy();
    expect(service.vault.getSecret(survivingSecretRef!)).toContain('pass-v3');

    await service.shutdown();
  });

  it('imports Webshare ip:port:user:pass list with defaultProtocol & deduplicate, strips username/password into SecretVault, and skips duplicates cleanly', async () => {
    const dataDir = makeWorkspaceTemp('svc-webshare-auto-');
    let lastMihomoNodes: Array<{ name: string; outboundConfig: Record<string, unknown> }> = [];

    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => lastMihomoNodes.length > 0,
      async applyConfig(params) {
        lastMihomoNodes = params.nodes.map((n) => ({
          name: n.name,
          outboundConfig: structuredClone(n.outboundConfig),
        }));
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        lastMihomoNodes = [];
      },
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
    });

    const webshareBatch = [
      '198.51.100.10:6224:fakeuser1:fakepass1',
      '198.51.100.11:6225:fakeuser2:fakepass2',
      '198.51.100.12:6226:fakeuser3:fakepass3:extra',
      '198.51.100.13:6227:fakeuser4:fakepass4',
      '198.51.100.14:6228:fakeuser5:fakepass5',
    ].join('\n');

    // 1. Initial import with defaultProtocol='socks5' and deduplicate=true
    const afterFirst = await service.importProxyContent({
      sourceName: 'Webshare Batch 1',
      kind: 'uri-list',
      contentOrUrl: webshareBatch,
      defaultProtocol: 'socks5',
      deduplicate: true,
    });

    expect(afterFirst.sources).toHaveLength(1);
    expect(afterFirst.sources[0]?.nodeCount).toBe(5);
    expect(afterFirst.nodes).toHaveLength(5);

    // Hard Invariant #4: ALL username & password values stripped from IPC snapshot and state.json into SecretVault
    for (const node of afterFirst.nodes) {
      expect(node.protocol).toBe('socks5');
      expect(node.tls).toBe(false);
      expect(node.outboundConfig).not.toHaveProperty('username');
      expect(node.outboundConfig).not.toHaveProperty('password');
      expect(node.secretRefId).toBeTruthy();
      expect(service.vault.hasSecret(node.secretRefId!)).toBe(true);
    }

    const stateJsonRaw = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
    const persistedState = JSON.parse(stateJsonRaw) as {
      proxyNodes: Array<{ dedupKey?: string; outboundConfig: Record<string, unknown> }>;
    };
    expect(persistedState.proxyNodes).toHaveLength(5);
    for (let i = 1; i <= 5; i += 1) {
      expect(stateJsonRaw).not.toContain(`fakepass${i}`);
      for (const persistedNode of persistedState.proxyNodes) {
        expect(persistedNode.dedupKey).toBeTruthy();
        expect(JSON.stringify(persistedNode.outboundConfig)).not.toContain(`fakeuser${i}`);
        expect(JSON.stringify(persistedNode.outboundConfig)).not.toContain(`fakepass${i}`);
      }
    }

    // Rehydration into Mihomo in-memory restores both username and password when bound to a profile
    const thirdNode = afterFirst.nodes.find((n) => n.server === '198.51.100.12')!;
    await service.createProfile({
      name: 'Webshare-Bound-Profile',
      group: 'Default',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'preview-sandbox',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: thirdNode.id,
      expectedCountryCode: null,
      initialMounts: [],
    });
    expect(lastMihomoNodes).toHaveLength(1);
    expect(lastMihomoNodes[0]?.outboundConfig).toMatchObject({
      username: 'fakeuser3',
      password: 'fakepass3:extra',
      udp: true,
    });

    // 2. Re-importing the exact same 5-line list with deduplicate=true adds 0 duplicates and creates no empty source
    const afterReimport = await service.importProxyContent({
      sourceName: 'Webshare Batch 1 Duplicate',
      kind: 'uri-list',
      contentOrUrl: webshareBatch,
      defaultProtocol: 'socks5',
      deduplicate: true,
    });
    expect(afterReimport.sources).toHaveLength(1);
    expect(afterReimport.nodes).toHaveLength(5);

    // 3. Partial overlap + intra-batch duplicate imports only the 1 genuinely new node
    const afterPartial = await service.importProxyContent({
      sourceName: 'Webshare Batch 2',
      kind: 'uri-list',
      contentOrUrl: [
        '198.51.100.10:6224:fakeuser1:fakepass1', // existing duplicate
        '203.0.113.50:8000:fakeuser6:fakepass6{US-New}', // new node
        '203.0.113.50:8000:fakeuser6:fakepass6{IntraBatchDup}', // intra-batch duplicate
      ].join('\n'),
      defaultProtocol: 'socks5',
      deduplicate: true,
    });
    expect(afterPartial.sources).toHaveLength(2);
    expect(afterPartial.sources[1]?.nodeCount).toBe(1);
    expect(afterPartial.nodes).toHaveLength(6);
    expect(afterPartial.nodes.some((n) => n.name === 'US-New')).toBe(true);

    // 4. Same host:port imported with defaultProtocol='https' has distinct protocol/tls key and imports cleanly
    const afterHttps = await service.importProxyContent({
      sourceName: 'Webshare HTTPS',
      kind: 'uri-list',
      contentOrUrl: '198.51.100.10:6224:fakeuser1:fakepass1{TLS-Node}',
      defaultProtocol: 'https',
      deduplicate: true,
    });
    expect(afterHttps.sources).toHaveLength(3);
    expect(afterHttps.nodes).toHaveLength(7);
    const httpsNode = afterHttps.nodes.find((n) => n.name === 'TLS-Node');
    expect(httpsNode).toMatchObject({
      protocol: 'http',
      tls: true,
      server: '198.51.100.10',
      port: 6224,
    });
    expect(httpsNode?.outboundConfig).not.toHaveProperty('username');
    expect(httpsNode?.outboundConfig).not.toHaveProperty('password');

    await service.shutdown();
  });

  it('supports explicit opt-in localeMode zh_CN end-to-end across create, egress verify, launch, diagnostics, reset, clone, and update without inheriting host env', async () => {
    const dataDir = makeWorkspaceTemp('deck-zh-cn-');
    const prevHostLang = process.env.LANG;
    const prevHostSecret = process.env.ANTHROPIC_API_KEY;
    process.env.LANG = 'ja_JP.UTF-8';
    process.env.ANTHROPIC_API_KEY = 'sk-ant-host-leak-guard-zh-test';

    let shouldFailEgress = false;
    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      verifyExitFn: async ({ localeMode }) => {
        if (shouldFailEgress) {
          return {
            ok: false,
            exitIp: null,
            countryCode: null,
            countryName: null,
            city: null,
            asn: null,
            timezone: null,
            alignedLocale: null,
            alignedBrowserLang: null,
            latencyMs: null,
            checkedAt: new Date().toISOString(),
            error: 'Simulated upstream proxy outage',
          };
        }
        const isZh = localeMode === 'zh_CN';
        return {
          ok: true,
          exitIp: '198.51.100.77',
          countryCode: 'US',
          countryName: 'United States',
          city: 'San Jose',
          asn: 'AS13335',
          timezone: 'America/Los_Angeles',
          alignedLocale: isZh ? 'zh_CN.UTF-8' : 'en_US.UTF-8',
          alignedBrowserLang: isZh ? 'zh-CN' : 'en-US',
          latencyMs: 32,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      },
    });

    try {
      const proxies = await service.addManualProxy({
        name: 'US-West-Node',
        protocol: 'socks5',
        server: '198.51.100.77',
        port: 1080,
      });
      const nodeId = proxies.nodes[0]!.id;

      // 1. Create profile with explicit localeMode: 'zh_CN' -> initializes to zh_CN.UTF-8 / zh-CN
      const created = await service.createProfile({
        name: 'Zh-OptIn-Workspace',
        group: 'Default',
        tags: ['zh-opt-in'],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'local-container',
        localeMode: 'zh_CN',
        proxyMode: 'node',
        proxyTargetId: nodeId,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      expect(created.geo.localeMode).toBe('zh_CN');
      expect(created.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(created.geo.resolvedBrowserLang).toBe('zh-CN');

      // 2. Verify egress locks TZ to proxy exit (America/Los_Angeles) while keeping zh_CN.UTF-8 / zh-CN
      const egress = await service.verifyProfileEgress(created.id);
      expect(egress.ok).toBe(true);
      expect(egress.timezone).toBe('America/Los_Angeles');
      expect(egress.alignedLocale).toBe('zh_CN.UTF-8');
      expect(egress.alignedBrowserLang).toBe('zh-CN');

      const afterVerify = (await service.listProfiles()).find((p) => p.id === created.id)!;
      expect(afterVerify.geo.resolvedTimezone).toBe('America/Los_Angeles');
      expect(afterVerify.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(afterVerify.geo.resolvedBrowserLang).toBe('zh-CN');

      // 3. Launch runtime -> clean-room appliedEnv has LANG=zh_CN.UTF-8, LC_ALL=zh_CN.UTF-8, LANGUAGE=zh_CN, and zero host env leak
      const instance = await service.startProfileRuntime(created.id);
      expect(instance.status).toBe('running');
      expect(instance.appliedEnv.TZ).toBe('America/Los_Angeles');
      expect(instance.appliedEnv.LANG).toBe('zh_CN.UTF-8');
      expect(instance.appliedEnv.LC_ALL).toBe('zh_CN.UTF-8');
      expect(instance.appliedEnv.LANGUAGE).toBe('zh_CN');
      expect(instance.appliedEnv.ANTHROPIC_API_KEY).toBeUndefined();

      // 4. Diagnostics pass all security checks cleanly
      const diag = await service.getProfileDiagnostics(created.id);
      expect(diag.securityChecks.every((c) => c.passed)).toBe(true);
      const tzLocaleCheck = diag.securityChecks.find((c) => c.id === 'tz-locale-aligned');
      expect(tzLocaleCheck?.label).toContain('zh_CN.UTF-8');
      expect(tzLocaleCheck?.detail).toContain('LANG=zh_CN.UTF-8');
      expect(tzLocaleCheck?.detail).toContain('Browser=zh-CN');

      // 5. Resetting identity (quick and full) stops runtime and preserves valid zh_CN.UTF-8 / zh-CN geo state
      const afterQuickReset = await service.resetProfileIdentity(created.id, 'quick');
      expect(afterQuickReset.status).toBe('stopped');
      expect(afterQuickReset.geo.localeMode).toBe('zh_CN');
      expect(afterQuickReset.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(afterQuickReset.geo.resolvedBrowserLang).toBe('zh-CN');

      const afterFullReset = await service.resetProfileIdentity(created.id, 'full');
      expect(afterFullReset.geo.localeMode).toBe('zh_CN');
      expect(afterFullReset.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(afterFullReset.geo.resolvedBrowserLang).toBe('zh-CN');

      // Stopped diagnostics still validate clean-room env for zh_CN
      const stoppedDiag = await service.getProfileDiagnostics(created.id);
      expect(stoppedDiag.securityChecks.find((c) => c.id === 'env-sanitized')?.passed).toBe(true);

      // 6. Clone preserves localeMode: 'zh_CN' with schema-valid zh_CN.UTF-8 / zh-CN defaults
      const cloned = await service.cloneProfile(created.id, 'Zh-OptIn-Clone');
      expect(cloned.geo.localeMode).toBe('zh_CN');
      expect(cloned.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(cloned.geo.resolvedBrowserLang).toBe('zh-CN');
      expect(cloned.geo.resolvedTimezone).toBeNull();

      // 7. Failed egress clears exit metadata while keeping zh_CN.UTF-8 / zh-CN defaults
      shouldFailEgress = true;
      const failedEgress = await service.verifyProfileEgress(created.id);
      expect(failedEgress.ok).toBe(false);
      const afterFail = (await service.listProfiles()).find((p) => p.id === created.id)!;
      expect(afterFail.geo.resolvedTimezone).toBeNull();
      expect(afterFail.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(afterFail.geo.resolvedBrowserLang).toBe('zh-CN');

      // 8. Switching localeMode from zh_CN -> en_US resets resolvedLocale/resolvedBrowserLang cleanly to en_US.UTF-8 / en-US
      const switchedToEn = await service.updateProfile({
        id: created.id,
        localeMode: 'en_US',
      });
      expect(switchedToEn.geo.localeMode).toBe('en_US');
      expect(switchedToEn.geo.resolvedLocale).toBe('en_US.UTF-8');
      expect(switchedToEn.geo.resolvedBrowserLang).toBe('en-US');

      // Switching back en_US -> zh_CN resets cleanly to zh_CN.UTF-8 / zh-CN
      const switchedBackZh = await service.updateProfile({
        id: created.id,
        localeMode: 'zh_CN',
      });
      expect(switchedBackZh.geo.localeMode).toBe('zh_CN');
      expect(switchedBackZh.geo.resolvedLocale).toBe('zh_CN.UTF-8');
      expect(switchedBackZh.geo.resolvedBrowserLang).toBe('zh-CN');
    } finally {
      await service.shutdown();
      if (prevHostLang === undefined) {
        delete process.env.LANG;
      } else {
        process.env.LANG = prevHostLang;
      }
      if (prevHostSecret === undefined) {
        delete process.env.ANTHROPIC_API_KEY;
      } else {
        process.env.ANTHROPIC_API_KEY = prevHostSecret;
      }
    }
  });

  it('does not crash deduplicated proxy imports when an unrelated existing pool node has an undecryptable vault secret', async () => {
    const dataDir = makeWorkspaceTemp('keychain-dedup-');
    let shouldFailDecryptForLegacyKey = false;
    const legacyTag = 'LEGACY:';
    const currentTag = 'CURRENT:';
    const keychainSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => true,
      encryptString: (text: string) =>
        Buffer.from(`${shouldFailDecryptForLegacyKey ? currentTag : legacyTag}${text}`, 'utf8'),
      decryptString: (buf: Buffer) => {
        const decoded = buf.toString('utf8');
        if (decoded.startsWith(legacyTag)) {
          if (shouldFailDecryptForLegacyKey) {
            throw new Error(
              'Error while decrypting the ciphertext provided to safeStorage.decryptString.',
            );
          }
          return decoded.slice(legacyTag.length);
        }
        if (decoded.startsWith(currentTag)) {
          return decoded.slice(currentTag.length);
        }
        throw new Error('Unknown ciphertext prefix');
      },
    };

    const service1 = new DeckService({
      dataDir,
      safeStorage: keychainSafeStorage,
      mihomoManager: createStubMihomo(),
    });
    await service1.importProxyContent({
      sourceName: 'Old Unbound Node',
      kind: 'uri-list',
      contentOrUrl: '198.51.100.88:7001:olduser:oldpass',
      defaultProtocol: 'socks5',
      deduplicate: true,
    });
    await service1.shutdown();

    // Simulate an unrelated stale node whose keychain entry can no longer be decrypted
    shouldFailDecryptForLegacyKey = true;
    const service2 = new DeckService({
      dataDir,
      safeStorage: keychainSafeStorage,
      mihomoManager: createStubMihomo(),
    });
    try {
      const imported = await service2.importProxyContent({
        sourceName: 'Fresh Webshare Proxy',
        kind: 'uri-list',
        contentOrUrl: '198.51.100.89:7002:newuser:newpass',
        defaultProtocol: 'socks5',
        deduplicate: true,
      });
      expect(imported.nodes).toHaveLength(2);
      expect(imported.nodes.some((n) => n.server === '198.51.100.89')).toBe(true);
    } finally {
      await service2.shutdown();
    }
  });

  it('enforces fleet-unique fingerprints & /30 subnet slots, resets cloned claudeAccount auth, pre-stages allConfiguredMounts, and tracks live activeSessionCount', async () => {
    const dataDir = makeWorkspaceTemp('wave2a-fp-mounts-sessions-');
    const projRoot = makeWorkspaceTemp('claudedeck_w2a_proj_');
    const mountDirA = path.join(projRoot, 'repo-vm-a');
    const mountDirB = path.join(projRoot, 'repo-vm-b');
    fs.mkdirSync(mountDirA, { recursive: true });
    fs.mkdirSync(mountDirB, { recursive: true });

    let nextWinId = 700;
    const createdWinRefs: IsolatedBrowserWindowLike[] = [];
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        constructor() {
          createdWinRefs.push(this);
        }
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          if (!this.destroyed) {
            this.destroyed = true;
            for (const fn of this.listeners.get('closed') ?? []) {
              fn();
            }
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 24, width: 1920, height: 1056 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    const runningProfileIds = new Set<string>();
    const capturedStartOptions: Array<{
      profileId: string;
      allConfiguredMounts: unknown;
    }> = [];

    const spyRuntime: RuntimeDriverLike = {
      async start(profile, _secretLookup, options) {
        capturedStartOptions.push({
          profileId: profile.id,
          allConfiguredMounts: options?.allConfiguredMounts,
        });
        await service.verifyProfileEgress(profile.id);
        runningProfileIds.add(profile.id);
        return {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['claude-desktop'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profile.id.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: {
            TZ: 'America/Los_Angeles',
            LANG: 'en_US.UTF-8',
          },
          mountedPaths: [],
          bundleDir: path.join(dataDir, 'runtimes', profile.id),
          startedAt: new Date().toISOString(),
        };
      },
      async stop(profileId) {
        runningProfileIds.delete(profileId);
        return {
          profileId,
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
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface(profileId) {
        return this.getStatus(profileId)!;
      },
      getStatus(profileId) {
        if (!runningProfileIds.has(profileId)) return null;
        return {
          profileId,
          status: 'running',
          runtimeMode: 'local-vm',
          activeSurfaces: ['claude-desktop'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profileId.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: path.join(dataDir, 'runtimes', profileId),
          startedAt: new Date().toISOString(),
        };
      },
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      runtimeManager: spyRuntime,
      isolatedWindowManager,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.44',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 18,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const proxies = await service.addManualProxy({
        name: 'VM-Proxy-US',
        protocol: 'socks5',
        server: '198.51.100.44',
        port: 1080,
      });
      const nodeId = proxies.nodes[0]!.id;

      const vmA = await service.createProfile({
        name: 'VM-Alpha',
        group: 'Fleet',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: nodeId,
        expectedCountryCode: 'US',
        initialMounts: [{ hostPath: mountDirA, guestAlias: 'repo-vm-a', readOnly: false }],
      });
      const vmB = await service.createProfile({
        name: 'VM-Beta',
        group: 'Fleet',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: nodeId,
        expectedCountryCode: 'US',
        initialMounts: [{ hostPath: mountDirB, guestAlias: 'repo-vm-b', readOnly: true }],
      });

      // Configure rich authenticated claudeAccount metadata on vmA, then clone
      await service.updateClaudeAccountMeta({
        profileId: vmA.id,
        email: 'primary-team@example.com',
        plan: 'Max 20x',
        desktopAuthorized: true,
        codeAuthorized: true,
        autoDispatch: true,
        priority: 15,
        fiveHourUsagePercent: 50,
        sevenDayUsagePercent: 35,
        quotaResetAt: '2099-01-01T00:00:00.000Z',
        activeSessionCount: 3,
      });
      await service.updateClaudeAccountMeta({
        profileId: vmB.id,
        email: 'secondary-team@example.com',
        plan: 'Max 20x',
        desktopAuthorized: true,
        codeAuthorized: true,
        autoDispatch: true,
        priority: 15,
        fiveHourUsagePercent: 10,
        sevenDayUsagePercent: 10,
      });

      const cloned = await service.cloneProfile(vmA.id, 'VM-Alpha-Clone');
      expect(cloned.claudeAccount).toEqual({
        email: null,
        plan: 'Max 20x',
        desktopAuthorized: false,
        codeAuthorized: false,
        autoDispatch: false,
        priority: 15,
        fiveHourUsagePercent: 0,
        sevenDayUsagePercent: 0,
        quotaResetAt: null,
        rateLimitedUntil: null,
        lastTelemetryAt: null,
        telemetrySource: 'manual',
        activeSessionCount: 0,
      });

      // Rotate identities & preview fingerprints across fleet -> zero collisions on audit
      await service.resetProfileIdentity(cloned.id, 'quick');
      await service.resetProfileIdentity(cloned.id, 'full');
      const previewFp = await service.previewFingerprint();
      const allProfiles = await service.listProfiles();
      expect(allProfiles.some((p) => p.fingerprint.hostname === previewFp.hostname)).toBe(false);
      expect(allProfiles.some((p) => p.fingerprint.machineId === previewFp.machineId)).toBe(false);

      const slots = new Set(allProfiles.map((p) => computeProfileSubnetSlot(p.proxy.dedicatedMixedPort)));
      expect(slots.size).toBe(allProfiles.length);

      const audit = await service.runFleetIsolationAudit();
      expect(
        audit.findings.filter(
          (f) => f.category === 'fingerprint-collision' || f.category === 'network-collision',
        ),
      ).toEqual([]);

      // Start vmB -> pre-stages allConfiguredMounts from BOTH vmA & vmB AND updates activeSessionCount: 1
      await service.verifyProfileEgress(vmA.id);
      await service.startProfileRuntime(vmB.id);
      expect(capturedStartOptions).toHaveLength(1);
      expect(capturedStartOptions[0]!.allConfiguredMounts).toEqual([
        ...vmA.authorizedMounts.map((m) => ({ ...m, profileId: vmA.id })),
        ...vmB.authorizedMounts.map((m) => ({ ...m, profileId: vmB.id })),
        ...cloned.authorizedMounts.map((m) => ({ ...m, profileId: cloned.id })),
      ]);

      let listedVmB = (await service.listProfiles()).find((p) => p.id === vmB.id)!;
      expect(listedVmB.claudeAccount.activeSessionCount).toBe(1);

      // Also open isolated browser window for vmB -> activeSessionCount becomes 2
      await service.openIsolatedWindow({ profileId: vmB.id, target: 'claude-web' });
      listedVmB = (await service.listProfiles()).find((p) => p.id === vmB.id)!;
      expect(listedVmB.claudeAccount.activeSessionCount).toBe(2);

      // dispatchNextClaudeAccount sees vmB's live activeSessionCount=2 (+24 load penalty) and skips unauthorized clone
      const dispatchWhileBusy = await service.dispatchNextClaudeAccount({ strategy: 'balanced' });
      expect(dispatchWhileBusy.skippedProfiles.some((s) => s.profileId === cloned.id)).toBe(true);
      const rankedVmB = dispatchWhileBusy.rankedCandidates.find((c) => c.profileId === vmB.id)!;
      // 10*1.0 + 10*0.4 + 2*12 + (15-100)*0.05 = 10 + 4 + 24 - 4.25 = 33.75
      expect(rankedVmB.score).toBe(33.75);

      // Simulate native BrowserWindow close (user clicking window X) -> reconciles activeSessionCount to 1
      createdWinRefs[0]!.close();
      listedVmB = (await service.listProfiles()).find((p) => p.id === vmB.id)!;
      expect(listedVmB.claudeAccount.activeSessionCount).toBe(1);

      // Stop runtime -> activeSessionCount becomes 0
      await service.stopProfileRuntime(vmB.id);
      listedVmB = (await service.listProfiles()).find((p) => p.id === vmB.id)!;
      expect(listedVmB.claudeAccount.activeSessionCount).toBe(0);
    } finally {
      await service.shutdown();
    }
  });

  it('persists pre-vault dedupKey on ProxyNode, deduplicates even when vault decryption fails, and fails closed on strict bound-node secret failure', async () => {
    const dataDir = makeWorkspaceTemp('wave2a-dedup-strict-rehydrate-');
    let failBoundDecryption = false;
    const boundTag = 'BOUND_ENC:';
    const okTag = 'OK_ENC:';

    const selectiveSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => true,
      encryptString: (plain) =>
        Buffer.from(`${plain.includes('boundpass') ? boundTag : okTag}${plain}`, 'utf8'),
      decryptString: (buf) => {
        const text = buf.toString('utf8');
        if (text.startsWith(boundTag)) {
          if (failBoundDecryption) {
            throw new Error('Simulated keychain entry lost');
          }
          return text.slice(boundTag.length);
        }
        if (text.startsWith(okTag)) {
          return text.slice(okTag.length);
        }
        throw new Error('Malformed encrypted buffer');
      },
    };

    const service = new DeckService({
      dataDir,
      safeStorage: selectiveSafeStorage,
      mihomoManager: createStubMihomo(),
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '203.0.113.10',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Seattle',
        asn: 'AS16509',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 15,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const snap1 = await service.importProxyContent({
        sourceName: 'Bound Source',
        kind: 'uri-list',
        contentOrUrl: '198.51.100.200:9000:bounduser:boundpass{Bound-Socks-Node}',
        defaultProtocol: 'socks5',
        deduplicate: true,
      });
      const boundNode = snap1.nodes[0]!;
      const expectedDedupKey = buildAutoProxyDedupKey({
        protocol: 'socks5',
        tls: false,
        server: '198.51.100.200',
        port: 9000,
        username: 'bounduser',
        password: 'boundpass',
      });
      expect(boundNode.dedupKey).toBe(expectedDedupKey);
      expect(boundNode.dedupKey).not.toContain('boundpass');

      const manualSnap = await service.addManualProxy({
        name: 'Manual-Auth-Socks',
        protocol: 'socks5',
        server: '198.51.100.201',
        port: 9001,
        username: 'manualuser',
        password: 'manualsecret999',
      });
      const manualNode = manualSnap.nodes.find((n) => n.name === 'Manual-Auth-Socks')!;
      expect(manualNode.dedupKey).toBeTruthy();
      expect(manualNode.dedupKey).not.toContain('manualsecret999');

      const profile = await service.createProfile({
        name: 'Strict-Bound-Profile',
        group: 'Sec',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: boundNode.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      // Break decryption of boundNode's secret
      failBoundDecryption = true;

      // 1. Deduplicated import of the EXACT same node STILL deduplicates cleanly via persisted dedupKey without crashing!
      const afterDupImport = await service.importProxyContent({
        sourceName: 'Duplicate Reimport',
        kind: 'uri-list',
        contentOrUrl: '198.51.100.200:9000:bounduser:boundpass{Dup-Copy}',
        defaultProtocol: 'socks5',
        deduplicate: true,
      });
      expect(afterDupImport.nodes).toHaveLength(2);

      // 2. verifyProfileEgress & startProfileRuntime on the bound profile MUST fail closed with descriptive SecretVault error!
      await expect(service.verifyProfileEgress(profile.id)).rejects.toThrow(
        'Proxy credentials for node "Bound-Socks-Node" could not be decrypted from SecretVault; re-import the proxy node.',
      );
      await expect(service.startProfileRuntime(profile.id)).rejects.toThrow(
        'Proxy credentials for node "Bound-Socks-Node" could not be decrypted from SecretVault; re-import the proxy node.',
      );
      const afterFailedStart = (await service.listProfiles()).find((p) => p.id === profile.id)!;
      expect(afterFailedStart.status).toBe('error');
      expect(afterFailedStart.lastError).toContain(
        'Proxy credentials for node "Bound-Socks-Node" could not be decrypted from SecretVault',
      );
    } finally {
      await service.shutdown();
    }
  });

  it('invokes vncPopoutCloser & onStateBroadcast on all runtime stops, Mihomo crashes, and remote-vps tunnel reconnect exhaustion', async () => {
    const dataDir = makeWorkspaceTemp('wave2a-callbacks-tunnel-');
    const closedPopoutIds: string[] = [];
    const broadcastReasons: string[] = [];

    let mihomoExitHandler: ((code: number | null, signal: NodeJS.Signals | null) => void) | null =
      null;
    let tunnelExhaustedHandler: ((profileId: string, err: Error) => void) | null = null;
    const runningIds = new Set<string>();

    const controllableMihomo: MihomoManagerLike = {
      ...createStubMihomo(),
      setOnUnexpectedExit(handler) {
        mihomoExitHandler = handler;
      },
    };

    const controllableRuntime: RuntimeDriverLike = {
      setOnReconnectExhausted(handler) {
        tunnelExhaustedHandler = handler;
      },
      async start(profile) {
        await service.verifyProfileEgress(profile.id);
        runningIds.add(profile.id);
        return {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['claude-code'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profile.id.slice(0, 8)}`,
          tunnelConnected: profile.runtimeMode === 'remote-vps',
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: path.join(dataDir, 'runtimes', profile.id),
          startedAt: new Date().toISOString(),
        };
      },
      async stop(profileId) {
        runningIds.delete(profileId);
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'remote-vps',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface(profileId) {
        return this.getStatus(profileId)!;
      },
      getStatus(profileId) {
        if (!runningIds.has(profileId)) return null;
        return {
          profileId,
          status: 'running',
          runtimeMode: 'remote-vps',
          activeSurfaces: ['claude-code'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profileId.slice(0, 8)}`,
          tunnelConnected: true,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: path.join(dataDir, 'runtimes', profileId),
          startedAt: new Date().toISOString(),
        };
      },
    };

    let failEgress = false;
    const service = new DeckService({
      dataDir,
      mihomoManager: controllableMihomo,
      runtimeManager: controllableRuntime,
      vncPopoutCloser: (profileId) => {
        closedPopoutIds.push(profileId);
      },
      onStateBroadcast: (reason) => {
        broadcastReasons.push(reason);
      },
      verifyExitFn: async () =>
        failEgress
          ? {
              ok: false,
              exitIp: null,
              countryCode: null,
              countryName: null,
              city: null,
              asn: null,
              timezone: null,
              alignedLocale: null,
              alignedBrowserLang: null,
              latencyMs: null,
              checkedAt: new Date().toISOString(),
              error: 'Proxy outage',
            }
          : {
              ok: true,
              exitIp: '198.51.100.50',
              countryCode: 'US',
              countryName: 'United States',
              city: 'San Jose',
              asn: 'AS15169',
              timezone: 'America/Los_Angeles',
              alignedLocale: 'en_US.UTF-8',
              alignedBrowserLang: 'en-US',
              latencyMs: 12,
              checkedAt: new Date().toISOString(),
              error: null,
            },
    });

    try {
      const proxies = await service.importProxyContent({
        sourceName: 'Tunnel Pool',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://u:p@hop1.example.net:1080#Hop-1',
          'socks5://u:p@hop2.example.net:1080#Hop-2',
          'socks5://u:p@hop3.example.net:1080#Hop-3',
        ].join('\n'),
      });
      const chainSnap = await service.saveProxyChain({
        name: 'Hop1-Hop2',
        hopNodeIds: [proxies.nodes[0]!.id, proxies.nodes[1]!.id],
      });
      const chainId = chainSnap.chains[0]!.id;

      const remoteProfile = await service.createProfile({
        name: 'Remote-VPS-Prod',
        group: 'Remote',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'remote-vps',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: chainId,
        expectedCountryCode: 'US',
        remoteVps: {
          endpointUrl: 'wss://remote.example.net:8443/tunnel',
          pinnedCertSha256: 'b'.repeat(64),
          credentialToken: 'super-secret-remote-bearer-token',
        },
        initialMounts: [],
      });

      // 1. Explicit stopProfileRuntime closes VNC popout
      await service.startProfileRuntime(remoteProfile.id);
      await service.stopProfileRuntime(remoteProfile.id);
      expect(closedPopoutIds).toContain(remoteProfile.id);

      // 2. Fail-closed verifyProfileEgress closes VNC popout & broadcasts state
      closedPopoutIds.length = 0;
      broadcastReasons.length = 0;
      await service.startProfileRuntime(remoteProfile.id);
      failEgress = true;
      await service.verifyProfileEgress(remoteProfile.id);
      expect(closedPopoutIds).toContain(remoteProfile.id);
      expect(broadcastReasons).toContain('egress-fail-closed');
      failEgress = false;

      // 3. Mihomo unexpected exit closes VNC popout, stops runtime, and broadcasts
      closedPopoutIds.length = 0;
      broadcastReasons.length = 0;
      await service.startProfileRuntime(remoteProfile.id);
      expect(mihomoExitHandler).toBeTypeOf('function');
      mihomoExitHandler!(1, null);
      await vi.waitFor(
        async () => {
          expect(closedPopoutIds).toContain(remoteProfile.id);
          expect(broadcastReasons).toContain('mihomo-unexpected-exit');
          expect((await service.listProfiles())[0]!.status).toBe('stopped');
        },
        { interval: 5 },
      );

      // 4. Remote tunnel onReconnectExhausted transitions profile out of 'running' fail-closed, redacts token, closes VNC popout, and broadcasts
      closedPopoutIds.length = 0;
      broadcastReasons.length = 0;
      await service.startProfileRuntime(remoteProfile.id);
      expect((await service.listProfiles())[0]!.status).toBe('running');
      expect(tunnelExhaustedHandler).toBeTypeOf('function');
      tunnelExhaustedHandler!(
        remoteProfile.id,
        new Error('WSS handshake rejected Bearer super-secret-remote-bearer-token'),
      );
      await vi.waitFor(
        async () => {
          expect(closedPopoutIds).toContain(remoteProfile.id);
          expect(broadcastReasons).toContain('remote-tunnel-reconnect-exhausted');
          expect((await service.listProfiles())[0]!.status).toBe('stopped');
        },
        { interval: 5 },
      );
      const afterTunnelExhausted = (await service.listProfiles())[0]!;
      expect(afterTunnelExhausted.status).toBe('stopped');
      expect(afterTunnelExhausted.claudeAccount.activeSessionCount).toBe(0);
      expect(afterTunnelExhausted.lastError).toContain('Remote VPS tunnel reconnects exhausted');
      expect(afterTunnelExhausted.lastError).not.toContain('super-secret-remote-bearer-token');

      // 5. Chain hop mutation & deleteProxyChain & deleteProxySource also close VNC popout
      closedPopoutIds.length = 0;
      await service.startProfileRuntime(remoteProfile.id);
      await service.saveProxyChain({
        id: chainId,
        name: 'Hop1-Hop3',
        hopNodeIds: [proxies.nodes[0]!.id, proxies.nodes[2]!.id],
      });
      expect(closedPopoutIds).toContain(remoteProfile.id);
    } finally {
      await service.shutdown();
    }
  });

  it('serializes out-of-order refreshProxySource calls with async mutex and remaps proxy targetId during async .cdeck backup import', async () => {
    const dataDir = makeWorkspaceTemp('wave2a-mutex-async-backup-');
    let fetchAttempt = 0;

    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      fetchSubscriptionFn: async () => {
        fetchAttempt += 1;
        if (fetchAttempt === 1) {
          return 'socks5://u1:pass-initial@edge.example.net:1080#Edge-1';
        }
        if (fetchAttempt === 2) {
          // Slow refresh #1 (50ms) would lose race without full-method mutex!
          await new Promise((r) => setTimeout(r, 50));
          return 'socks5://u1:pass-older@edge.example.net:1080#Edge-1';
        }
        // Fast refresh #2 (5ms) carries newer rotated credential
        await new Promise((r) => setTimeout(r, 5));
        return 'socks5://u1:pass-newer@edge.example.net:1080#Edge-1';
      },
    });

    try {
      const subImported = await service.importProxyContent({
        sourceName: 'OutOfOrder Sub',
        kind: 'subscription-url',
        contentOrUrl: 'https://sub.example.net/feed',
      });
      const subSourceId = subImported.sources[0]!.id;

      // Fire two concurrent refreshes: #1 must fetch+commit BEFORE #2 starts fetching, so pass-newer wins!
      const [res1, res2] = await Promise.all([
        service.refreshProxySource(subSourceId),
        service.refreshProxySource(subSourceId),
      ]);
      expect(res1.updatedCount).toBe(1);
      expect(res2.updatedCount).toBe(1);
      const latestSubNode = (await service.getProxiesState()).nodes[0]!;
      expect(service.vault.getSecret(latestSubNode.secretRefId!)).toContain('pass-newer');

      // Async .cdeck backup + proxy node/chain targetId remapping when proxy content is re-imported with new IDs
      const uriSnap1 = await service.importProxyContent({
        sourceName: 'Backup Proxies v1',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://backupu:backupp@n1.example.net:1080#Node-One',
          'socks5://backupu:backupp@n2.example.net:1080#Node-Two',
        ].join('\n'),
      });
      const oldNode1 = uriSnap1.nodes.find((n) => n.name === 'Node-One')!;
      const oldNode2 = uriSnap1.nodes.find((n) => n.name === 'Node-Two')!;
      const chainSnap1 = await service.saveProxyChain({
        name: 'Two-Hop-Backup-Chain',
        hopNodeIds: [oldNode1.id, oldNode2.id],
      });
      const oldChain = chainSnap1.chains[0]!;

      const profNodeBound = await service.createProfile({
        name: 'Node-Bound-Backup',
        group: 'Backup',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: oldNode1.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      const profChainBound = await service.createProfile({
        name: 'Chain-Bound-Backup',
        group: 'Backup',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: oldChain.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      await service.updateClaudeAccountMeta({
        profileId: profNodeBound.id,
        activeSessionCount: 4,
      });

      const backup = await service.exportProfilesBackup({
        profileIds: [profNodeBound.id, profChainBound.id],
        passphrase: 'async-scrypt-passphrase-2026',
      });
      expect(backup.count).toBe(2);

      // Delete original proxy source (which also removes oldChain) and re-import the same URIs & chain under brand-new IDs!
      await service.deleteProxySource(uriSnap1.sources.find((s) => s.name === 'Backup Proxies v1')!.id);
      const uriSnap2 = await service.importProxyContent({
        sourceName: 'Backup Proxies Reimported',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://backupu:backupp@n1.example.net:1080#Node-One',
          'socks5://backupu:backupp@n2.example.net:1080#Node-Two',
        ].join('\n'),
      });
      const newNode1 = uriSnap2.nodes.find((n) => n.name === 'Node-One')!;
      const newNode2 = uriSnap2.nodes.find((n) => n.name === 'Node-Two')!;
      expect(newNode1.id).not.toBe(oldNode1.id);
      const chainSnap2 = await service.saveProxyChain({
        name: 'Two-Hop-Backup-Chain',
        hopNodeIds: [newNode1.id, newNode2.id],
      });
      const newChain = chainSnap2.chains[0]!;
      expect(newChain.id).not.toBe(oldChain.id);

      const importedProfiles = await service.importProfilesBackup({
        payload: backup.payload,
        passphrase: 'async-scrypt-passphrase-2026',
        regenerateFingerprints: true,
      });
      expect(importedProfiles).toHaveLength(2);
      const restoredNodeProf = importedProfiles.find((p) => p.name === 'Node-Bound-Backup')!;
      const restoredChainProf = importedProfiles.find((p) => p.name === 'Chain-Bound-Backup')!;
      expect(restoredNodeProf.proxy.targetId).toBe(newNode1.id);
      expect(restoredChainProf.proxy.targetId).toBe(newChain.id);
      expect(restoredNodeProf.claudeAccount.activeSessionCount).toBe(0);
      expect(restoredChainProf.claudeAccount.activeSessionCount).toBe(0);

      // Also verify direct exportEncryptedProfilesBackupAsync / importEncryptedProfilesBackupAsync / prepareImportedProfiles
      const directAsyncExport = await exportEncryptedProfilesBackupAsync(
        [restoredNodeProf],
        'direct-async-passphrase',
      );
      const directAsyncImport = await importEncryptedProfilesBackupAsync({
        payload: directAsyncExport.payload,
        passphrase: 'direct-async-passphrase',
        existingProfiles: [],
        proxyNodeIdMap: { [newNode1.id]: 'node-mapped-target' },
      });
      expect(directAsyncImport[0]!.proxy.targetId).toBe('node-mapped-target');
      expect(directAsyncImport[0]!.claudeAccount.activeSessionCount).toBe(0);

      const remappedPrepared = prepareImportedProfiles([restoredNodeProf], {
        existingProfiles: [restoredNodeProf],
        validNodeIds: new Set(['node-remapped-2']),
        proxyNodeIdMap: new Map([[newNode1.id, 'node-remapped-2']]),
      });
      expect(remappedPrepared[0]!.proxy.targetId).toBe('node-remapped-2');
      expect(
        computeProfileSubnetSlot(remappedPrepared[0]!.proxy.dedicatedMixedPort),
      ).not.toBe(computeProfileSubnetSlot(restoredNodeProf.proxy.dedicatedMixedPort));
    } finally {
      await service.shutdown();
    }
  });

  it('exposes dedupKey on getProxiesState(), passes local-vm & local-container allConfiguredMounts with profileId, and fail-closes isolated-window-only profiles on Mihomo crash', async () => {
    const dataDir = makeWorkspaceTemp('svc-polish-b-');
    const mountVmDir = path.join(dataDir, 'proj-vm');
    const mountContainerDir = path.join(dataDir, 'proj-container');
    fs.mkdirSync(mountVmDir, { recursive: true });
    fs.mkdirSync(mountContainerDir, { recursive: true });

    let triggerUnexpectedExit: (() => void) | null = null;
    let runningMihomo = false;
    const crashableMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => runningMihomo,
      setOnUnexpectedExit(handler) {
        triggerUnexpectedExit = () => handler(1, null);
      },
      async applyConfig(params) {
        runningMihomo = params.nodes.length > 0;
        return {
          running: runningMihomo,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        runningMihomo = false;
      },
    };

    let capturedAllConfiguredMounts:
      | readonly { id: string; hostPath: string; guestAlias: string; readOnly: boolean; profileId?: string }[]
      | undefined;
    const statuses = new Map<string, ReturnType<RuntimeDriverLike['getStatus']>>();
    const spyRuntime: RuntimeDriverLike = {
      async start(profile, _resolveSecret, options) {
        capturedAllConfiguredMounts = options?.allConfiguredMounts;
        const info = {
          profileId: profile.id,
          status: 'running' as const,
          runtimeMode: profile.runtimeMode,
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        statuses.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        const stopped = {
          profileId,
          status: 'stopped' as const,
          runtimeMode: 'local-vm' as const,
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
        statuses.set(profileId, stopped);
        return stopped;
      },
      async openSurface(profileId) {
        return statuses.get(profileId)!;
      },
      getStatus(profileId) {
        return statuses.get(profileId) ?? null;
      },
    };

    let nextWinId = 7000;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    const service = new DeckService({
      dataDir,
      mihomoManager: crashableMihomo,
      runtimeManager: spyRuntime,
      isolatedWindowManager,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.88',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Seattle',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 18,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const snap = await service.importProxyContent({
        sourceName: 'Dedup Check Pool',
        kind: 'uri-list',
        contentOrUrl: 'socks5://u1:p1@198.51.100.55:1080#US-Dedup-Node',
      });
      const stateWithDedup = await service.getProxiesState();
      expect(stateWithDedup.nodes[0]!.dedupKey).toBe(
        buildAutoProxyDedupKey({
          protocol: 'socks5',
          server: '198.51.100.55',
          port: 1080,
          username: 'u1',
          password: 'p1',
        }),
      );

      const pVm = await service.createProfile({
        name: 'VM-With-Mount',
        group: 'Fleet',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: snap.nodes[0]!.id,
        expectedCountryCode: 'US',
        initialMounts: [{ hostPath: mountVmDir, guestAlias: 'vm-app', readOnly: false }],
      });
      const pContainer = await service.createProfile({
        name: 'Container-With-Mount',
        group: 'Fleet',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'local-container',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: snap.nodes[0]!.id,
        expectedCountryCode: 'US',
        initialMounts: [
          { hostPath: mountContainerDir, guestAlias: 'container-app', readOnly: true },
        ],
      });

      await service.startProfileRuntime(pVm.id);
      expect(capturedAllConfiguredMounts).toEqual([
        expect.objectContaining({
          hostPath: fs.realpathSync(mountVmDir),
          guestAlias: 'vm-app',
          profileId: pVm.id,
        }),
        expect.objectContaining({
          hostPath: fs.realpathSync(mountContainerDir),
          guestAlias: 'container-app',
          profileId: pContainer.id,
        }),
      ]);
      await service.stopProfileRuntime(pVm.id);

      // Open ONLY an isolated window on pContainer (runtime is stopped!)
      await service.verifyProfileEgress(pContainer.id);
      await service.openIsolatedWindow({ profileId: pContainer.id, target: 'claude-web' });
      expect((await service.listProfiles()).find((p) => p.id === pContainer.id)!.claudeAccount.activeSessionCount).toBe(1);

      // Simulate unexpected Mihomo crash -> closedWindowIds snapshot must reset activeSessionCount & set fail-closed lastError
      triggerUnexpectedExit!();
      await vi.waitFor(
        async () => {
          expect(await service.listIsolatedWindows()).toHaveLength(0);
          const cur = (await service.listProfiles()).find((p) => p.id === pContainer.id)!;
          expect(cur.claudeAccount.activeSessionCount).toBe(0);
        },
        { interval: 5 },
      );

      const afterCrash = (await service.listProfiles()).find((p) => p.id === pContainer.id)!;
      expect(afterCrash.claudeAccount.activeSessionCount).toBe(0);
      expect(afterCrash.lastError).toMatch(/Mihomo proxy sidecar exited unexpectedly/i);
      expect(await service.listIsolatedWindows()).toHaveLength(0);
    } finally {
      await service.shutdown();
    }
  });

  it('probes exact 2x VNC ports per slot, preserves /30 slots on DNS-only conflicts, and serializes concurrent profile allocations', async () => {
    const tempDir = makeWorkspaceTemp('port-alloc-');

    // Occupy:
    // - slot 1 DNS port 34100 (should NOT waste slot 1; should allocate 24100 + 34101)
    // - slot 2 workspaceVncPort 5904 (should skip slot 2 -> move to slot 3)
    // - slot 3 primary mixedPort 24102 (should stay on slot 3 using 24102 + 250 = 24352!)
    const busyPorts = new Set<number>([34100, 5904, 24102]);
    const probedPorts: number[] = [];

    const service = new DeckService({
      dataDir: tempDir,
      mihomoManager: createStubMihomo(),
      probeHostPorts: true,
      portFreeProbe: async (port) => {
        probedPorts.push(port);
        await new Promise((r) => setTimeout(r, 2));
        return !busyPorts.has(port);
      },
    });

    try {
      const [first, second, third] = await Promise.all([
        service.createProfile({
          name: 'Slot-One-Dns-Shifted',
          group: 'Ports',
          tags: [],
          notes: '',
          accentColor: '#0ea5e9',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: null,
          initialMounts: [],
        }),
        service.createProfile({
          name: 'Slot-Three-Vnc5904-Skipped',
          group: 'Ports',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: null,
          initialMounts: [],
        }),
        service.createProfile({
          name: 'Slot-Four-Clean',
          group: 'Ports',
          tags: [],
          notes: '',
          accentColor: '#10b981',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: null,
          initialMounts: [],
        }),
      ]);

      // Slot 1 preserved despite 34100 being busy
      expect(first.proxy.dedicatedMixedPort).toBe(24100);
      expect(first.proxy.dedicatedDnsPort).toBe(34101);
      expect(probedPorts).toContain(5902);
      expect(probedPorts).toContain(5903);

      // Slot 2 skipped because 5904 (workspaceVncPort for slot 2) is busy;
      // Slot 3 used with fallback mixedPort 24352 because 24102 is busy while 5906 & 5907 are free!
      expect(second.proxy.dedicatedMixedPort).toBe(24352);
      expect(second.proxy.dedicatedDnsPort).toBe(34102);
      expect(probedPorts).toContain(5904);
      expect(probedPorts).toContain(5905);
      expect(probedPorts).toContain(5906);
      expect(probedPorts).toContain(5907);

      // Slot 4 allocated cleanly
      expect(third.proxy.dedicatedMixedPort).toBe(24103);
      expect(third.proxy.dedicatedDnsPort).toBe(34103);

      const cloned = await service.cloneProfile(first.id, 'Slot-Five-Cloned');
      expect(cloned.proxy.dedicatedMixedPort).toBe(24104);
      expect(cloned.proxy.dedicatedDnsPort).toBe(34104);
    } finally {
      await service.shutdown();
    }
  });

  it('guards in-flight runtime provisioning against concurrent config mutations and tears down deleted profiles cleanly', async () => {
    const tempDir = makeWorkspaceTemp('inflight-boot-');

    let releaseStart!: () => void;
    const startGate = new Promise<void>((resolve) => {
      releaseStart = resolve;
    });
    let startEntered!: () => void;
    const enteredPromise = new Promise<void>((resolve) => {
      startEntered = resolve;
    });

    const stopCalls: string[] = [];
    let liveStatus: RuntimeInstanceInfo | null = null;

    const slowRuntimeManager = {
      async start(profile: Profile): Promise<RuntimeInstanceInfo> {
        startEntered();
        await startGate;
        liveStatus = {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: 'code-boot',
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        return liveStatus;
      },
      async stop(profileId: string): Promise<RuntimeInstanceInfo> {
        stopCalls.push(profileId);
        await startGate;
        liveStatus = null;
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      getStatus(): RuntimeInstanceInfo | null {
        return liveStatus;
      },
      async openSurface(): Promise<RuntimeInstanceInfo> {
        throw new Error('not used');
      },
      async inspectDiagnostics(): Promise<Record<string, unknown>> {
        return {};
      },
      async removeProfileArtifacts(): Promise<void> {
        // noop
      },
    };

    const service = new DeckService({
      dataDir: tempDir,
      mihomoManager: createStubMihomo(),
      runtimeManager: slowRuntimeManager,
    });

    try {
      const profile = await service.createProfile({
        name: 'Boot-Race-Guard',
        group: 'Race',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: null,
        initialMounts: [],
      });

      const bootPromise = service.startProfileRuntime(profile.id);
      await enteredPromise;

      // Status must be provisioning while runtimeManager.getStatus() is still null
      const listedDuringBoot = await service.listProfiles();
      expect(listedDuringBoot.find((p) => p.id === profile.id)?.status).toBe('provisioning');

      // Security-sensitive mutation must be rejected mid-provisioning
      await expect(
        service.updateProfile({
          id: profile.id,
          localeMode: 'zh_CN',
        }),
      ).rejects.toThrow(/Cannot modify proxy, locale, display, or runtime target/i);

      // Deleting the profile mid-provisioning must queue stop() and tear down the booted runtime cleanly
      const deletePromise = service.deleteProfile(profile.id);
      releaseStart();

      await deletePromise;
      await expect(bootPromise).rejects.toThrow(/deleted during runtime provisioning/i);
      expect(stopCalls).toContain(profile.id);
      expect(liveStatus).toBeNull();
      expect(await service.listProfiles()).toHaveLength(0);
    } finally {
      releaseStart();
      await service.shutdown();
    }
  });

  it('coalesces concurrent startProfileRuntime calls, sweeps cold-start orphans once, and aborts in-flight starts on Mihomo crash or shutdown', async () => {
    const dataDir = makeWorkspaceTemp('wave2c-coalesce-abort-');

    let orphanSweepCalls = 0;
    let startCalls = 0;
    let stopAllCalls = 0;
    const stopCalls: string[] = [];
    const liveStatuses = new Map<string, RuntimeInstanceInfo>();

    let releaseBoot!: () => void;
    let bootGate = new Promise<void>((resolve) => {
      releaseBoot = resolve;
    });
    let notifyEntered!: () => void;
    let enteredGate = new Promise<void>((resolve) => {
      notifyEntered = resolve;
    });

    let triggerUnexpectedMihomoExit: (() => void) | null = null;
    const mihomoStub: MihomoManagerLike = {
      ...createStubMihomo(),
      setOnUnexpectedExit(handler) {
        triggerUnexpectedMihomoExit = () => handler(1, null);
      },
    };

    const runtimeStub: RuntimeDriverLike = {
      async cleanupColdStartOrphans() {
        orphanSweepCalls += 1;
        return [];
      },
      async start(profile) {
        startCalls += 1;
        const callNumber = startCalls;
        notifyEntered();
        await bootGate;
        const info: RuntimeInstanceInfo = {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: 'ws://127.0.0.1:49999',
          vncWsToken: `vnc-token-${callNumber}`,
          codeSessionId: `code-${callNumber}`,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
        liveStatuses.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        stopCalls.push(profileId);
        liveStatuses.delete(profileId);
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async stopAll() {
        stopAllCalls += 1;
        liveStatuses.clear();
      },
      async openSurface(profileId) {
        return liveStatuses.get(profileId)!;
      },
      getStatus(profileId) {
        return liveStatuses.get(profileId) ?? null;
      },
    };

    const service = new DeckService({
      dataDir,
      autoExecLima: true,
      mihomoManager: mihomoStub,
      runtimeManager: runtimeStub,
    });

    try {
      await service.init();
      expect(orphanSweepCalls).toBe(1);

      const profile = await service.createProfile({
        name: 'Coalesce-Boot-Profile',
        group: 'Wave2C',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: null,
        initialMounts: [],
      });

      // 1. Concurrent startProfileRuntime(id) calls coalesce onto a single runtimeManager.start
      const p1 = service.startProfileRuntime(profile.id);
      const p2 = service.startProfileRuntime(profile.id);
      const p3 = service.startProfileRuntime(profile.id);
      await enteredGate;
      expect(startCalls).toBe(1);

      releaseBoot();
      const [res1, res2, res3] = await Promise.all([p1, p2, p3]);
      expect(startCalls).toBe(1);
      expect(orphanSweepCalls).toBe(1);
      expect(res1.vncWsToken).toBe('vnc-token-1');
      expect(res2.vncWsToken).toBe('vnc-token-1');
      expect(res3.vncWsToken).toBe('vnc-token-1');

      await service.stopProfileRuntime(profile.id);

      // 2. Unexpected Mihomo exit mid-boot aborts the in-flight start, stops late runtime, and keeps status='stopped'
      bootGate = new Promise<void>((resolve) => {
        releaseBoot = resolve;
      });
      enteredGate = new Promise<void>((resolve) => {
        notifyEntered = resolve;
      });

      const crashedBoot = service.startProfileRuntime(profile.id);
      await enteredGate;
      expect((await service.listProfiles())[0]?.status).toBe('provisioning');

      triggerUnexpectedMihomoExit!();
      await vi.waitFor(
        async () => {
          expect((await service.listProfiles())[0]?.status).toBe('stopped');
        },
        { interval: 5 },
      );

      releaseBoot();
      await expect(crashedBoot).rejects.toThrow(/Mihomo proxy sidecar exited unexpectedly/i);
      expect(liveStatuses.has(profile.id)).toBe(false);
      const afterCrashBoot = (await service.listProfiles())[0]!;
      expect(afterCrashBoot.status).toBe('stopped');
      expect(afterCrashBoot.lastError).toMatch(/Mihomo proxy sidecar exited unexpectedly/i);

      // 3. shutdown() mid-boot aborts the in-flight start and invokes runtimeManager.stopAll() once cleanly
      bootGate = new Promise<void>((resolve) => {
        releaseBoot = resolve;
      });
      enteredGate = new Promise<void>((resolve) => {
        notifyEntered = resolve;
      });
      stopAllCalls = 0;

      const shutdownBoot = service.startProfileRuntime(profile.id);
      await enteredGate;
      await service.shutdown();
      expect(stopAllCalls).toBe(1);

      releaseBoot();
      await expect(shutdownBoot).rejects.toThrow(/shutting down/i);
      expect(liveStatuses.has(profile.id)).toBe(false);
      expect(service.store.getState().profiles[0]?.status).not.toBe('running');
    } finally {
      releaseBoot();
      await service.shutdown();
    }
  });

  it('detects wildcard 0.0.0.0 TCP listeners and occupied 127.0.0.1 UDP DNS ports in isLoopbackPortFree and port allocation', async () => {
    const dataDir = makeWorkspaceTemp('wave2c-ports-');
    const service = new DeckService({
      dataDir,
      probeHostPorts: true,
    });

    const wildcardTcp = net.createServer();
    const udpDns = dgram.createSocket('udp4');

    try {
      // 1. Wildcard 0.0.0.0 TCP listener MUST be detected by isLoopbackPortFree
      const wildcardPort = await new Promise<number>((resolve, reject) => {
        wildcardTcp.once('error', reject);
        wildcardTcp.listen({ port: 0, host: '0.0.0.0' }, () => {
          const addr = wildcardTcp.address();
          if (!addr || typeof addr === 'string') {
            reject(new Error('Expected TCP AddressInfo'));
            return;
          }
          resolve(addr.port);
        });
      });

      expect(await service.isLoopbackPortFree(wildcardPort, false)).toBe(false);
      await new Promise<void>((resolve) => wildcardTcp.close(() => resolve()));
      expect(await service.isLoopbackPortFree(wildcardPort, false)).toBe(true);

      // 2. UDP listener on 127.0.0.1 MUST be detected when checkUdp=true
      const occupiedUdpPort = await new Promise<number>((resolve, reject) => {
        udpDns.once('error', reject);
        udpDns.bind({ port: 0, address: '127.0.0.1', exclusive: true }, () => {
          const addr = udpDns.address();
          resolve(addr.port);
        });
      });

      expect(await service.isLoopbackPortFree(occupiedUdpPort, false)).toBe(true);
      expect(await service.isLoopbackPortFree(occupiedUdpPort, true)).toBe(false);

      await new Promise<void>((resolve) => udpDns.close(() => resolve()));
      expect(await service.isLoopbackPortFree(occupiedUdpPort, true)).toBe(true);

      // 3. Occupying UDP 127.0.0.1:34100 causes allocateHostAvailablePorts to skip 34100 for dedicatedDnsPort
      const udp34100 = dgram.createSocket('udp4');
      let bound34100 = false;
      try {
        await new Promise<void>((resolve, reject) => {
          udp34100.once('error', reject);
          udp34100.bind({ port: 34100, address: '127.0.0.1', exclusive: true }, () => {
            bound34100 = true;
            resolve();
          });
        });
      } catch {
        // 34100 already occupied on host; either way profile allocation must not pick 34100!
      }
      try {
        const allocated = await service.createProfile({
          name: 'UDP-DNS-Skip-34100',
          group: 'Ports',
          tags: [],
          notes: '',
          accentColor: '#10b981',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: null,
          initialMounts: [],
        });
        expect(allocated.proxy.dedicatedDnsPort).not.toBe(34100);
      } finally {
        if (bound34100) {
          await new Promise<void>((resolve) => udp34100.close(() => resolve()));
        } else {
          try {
            udp34100.close();
          } catch {
            // already unbound
          }
        }
      }
    } finally {
      try {
        wildcardTcp.close();
      } catch {
        // already closed
      }
      try {
        udpDns.close();
      } catch {
        // already closed
      }
      await service.shutdown();
    }
  });

  it('serializes saveProxyChain, deleteProxyChain, and deleteProxySource under proxyPoolMutationLock, stops affected profiles, and fails closed when real Mihomo binary fails to bind', async () => {
    const dataDir = makeWorkspaceTemp('wave2c-proxy-lock-');

    let failBinaryStart = false;
    const controllableMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo',
      isRunning: () => !failBinaryStart,
      async applyConfig(params) {
        if (failBinaryStart) {
          return {
            running: false,
            binaryPath: '/usr/local/bin/mihomo',
            usingBinary: true,
            configPath: '/tmp/mihomo.yaml',
            fallbackBridgePorts: [],
          };
        }
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo',
          usingBinary: true,
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {},
    };

    const runningIds = new Set<string>();
    const stopOrder: string[] = [];
    const runtimeStub: RuntimeDriverLike = {
      async start(profile) {
        runningIds.add(profile.id);
        return {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: 'code-1',
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
      },
      async stop(profileId) {
        await new Promise((r) => setTimeout(r, 15));
        stopOrder.push(profileId);
        runningIds.delete(profileId);
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface(profileId) {
        return this.getStatus(profileId)!;
      },
      getStatus(profileId) {
        if (!runningIds.has(profileId)) {
          return null;
        }
        return {
          profileId,
          status: 'running',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: 'code-1',
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
      },
    };

    let nextWinId = 9100;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });

    const service = new DeckService({
      dataDir,
      mihomoManager: controllableMihomo,
      runtimeManager: runtimeStub,
      isolatedWindowManager,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.90',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Seattle',
        asn: 'AS16509',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 14,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const snap1 = await service.importProxyContent({
        sourceName: 'Source One',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://u1:p1@s1-a.example.net:1080#S1-A',
          'socks5://u2:p2@s1-b.example.net:1080#S1-B',
          'socks5://u3:p3@s1-c.example.net:1080#S1-C',
        ].join('\n'),
      });
      const source1Id = snap1.sources[0]!.id;
      const [nodeA, nodeB, nodeC] = snap1.nodes;

      const snap2 = await service.importProxyContent({
        sourceName: 'Source Two',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://u4:p4@s2-a.example.net:1080#S2-A',
          'socks5://u5:p5@s2-b.example.net:1080#S2-B',
        ].join('\n'),
      });
      const source2Nodes = snap2.nodes.filter((n) => n.sourceId !== source1Id);

      const chainsInit = await service.saveProxyChain({
        name: 'Chain-AB',
        hopNodeIds: [nodeA!.id, nodeB!.id],
      });
      const chainAbId = chainsInit.chains[0]!.id;

      const chainsTwo = await service.saveProxyChain({
        name: 'Chain-S2',
        hopNodeIds: [source2Nodes[0]!.id, source2Nodes[1]!.id],
      });
      const chainS2Id = chainsTwo.chains.find((c) => c.name === 'Chain-S2')!.id;

      const pChainAb = await service.createProfile({
        name: 'Prof-Chain-AB',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: chainAbId,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      const pChainS2 = await service.createProfile({
        name: 'Prof-Chain-S2',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'chain',
        proxyTargetId: chainS2Id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      const pNodeA = await service.createProfile({
        name: 'Prof-Node-A',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: nodeA!.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      // 1. Fail-closed check when real Mihomo binary returns running: false with bound profile
      failBinaryStart = true;
      await expect(service.verifyProfileEgress(pNodeA.id)).rejects.toThrow(
        /Mihomo proxy sidecar failed to start required profile listeners; aborting fail-closed/i,
      );
      failBinaryStart = false;

      // 2. Start all 3 profiles + open isolated windows on pChainAb and pChainS2
      await service.verifyProfileEgress(pChainAb.id);
      await service.verifyProfileEgress(pChainS2.id);
      await service.verifyProfileEgress(pNodeA.id);
      await service.startProfileRuntime(pChainAb.id);
      await service.startProfileRuntime(pChainS2.id);
      await service.startProfileRuntime(pNodeA.id);
      await service.openIsolatedWindow({ profileId: pChainAb.id, target: 'self-test' });
      await service.openIsolatedWindow({ profileId: pChainS2.id, target: 'self-test' });
      expect(await service.listIsolatedWindows()).toHaveLength(2);

      // 3. Fire saveProxyChain, deleteProxyChain, and deleteProxySource CONCURRENTLY:
      // All three must serialize cleanly under proxyPoolMutationLock and stop all affected profiles + windows!
      await Promise.all([
        service.saveProxyChain({
          id: chainAbId,
          name: 'Chain-AC',
          hopNodeIds: [nodeA!.id, nodeC!.id],
        }),
        service.deleteProxyChain(chainS2Id),
        service.deleteProxySource(source1Id),
      ]);

      expect(runningIds.size).toBe(0);
      expect(await service.listIsolatedWindows()).toHaveLength(0);
      expect(stopOrder).toContain(pChainAb.id);
      expect(stopOrder).toContain(pChainS2.id);
      expect(stopOrder).toContain(pNodeA.id);

      const finalProfiles = await service.listProfiles();
      for (const prof of finalProfiles) {
        expect(prof.status).toBe('stopped');
        expect(prof.proxy.targetId).toBeNull();
      }
      const finalProxies = await service.getProxiesState();
      expect(finalProxies.chains).toHaveLength(0);
      expect(finalProxies.sources).toHaveLength(1);
    } finally {
      await service.shutdown();
    }
  });

  it('allows Windows .zip Mihomo URLs on win32 and blocks concurrent installs and profile operations while installing', async () => {
    const dataDir = makeWorkspaceTemp('wave2c-mihomo-zip-mutex-');
    const validSha = 'c'.repeat(64);
    const winZipUrl =
      'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-windows-amd64-compatible-v1.19.10.zip';

    let releaseInstall!: () => void;
    const installGate = new Promise<void>((resolve) => {
      releaseInstall = resolve;
    });
    let notifyInstallStarted!: () => void;
    const installStarted = new Promise<void>((resolve) => {
      notifyInstallStarted = resolve;
    });

    const installUrls: Array<string | undefined> = [];
    const service = new DeckService({
      dataDir,
      mihomoManager: createStubMihomo(),
      installMihomoFn: async (opts) => {
        installUrls.push(opts.downloadUrl);
        notifyInstallStarted();
        await installGate;
        return {
          installed: true,
          binaryPath: path.join(opts.workDir, 'bin', 'mihomo.exe'),
          sha256: validSha,
          bytesWritten: 4096,
          installedAt: new Date().toISOString(),
        };
      },
    });

    const origPlatformDesc = Object.getOwnPropertyDescriptor(process, 'platform');
    try {
      const profile = await service.createProfile({
        name: 'Install-Mutex-Profile',
        group: 'Win',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: null,
        initialMounts: [],
      });

      // 1. Non-Windows platform rejects .zip URL
      Object.defineProperty(process, 'platform', { value: 'darwin', configurable: true });
      await expect(
        service.installMihomoBinary({
          downloadUrl: winZipUrl,
          expectedSha256: validSha,
        }),
      ).rejects.toThrow(/ZIP archives are not supported/i);

      // 2. Windows (win32) platform ALLOWS .zip URL, and while in flight blocks concurrent install + profile actions
      Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
      const activeInstall = service.installMihomoBinary({
        downloadUrl: winZipUrl,
        expectedSha256: validSha,
      });
      await installStarted;

      await expect(
        service.installMihomoBinary({
          downloadUrl: winZipUrl,
          expectedSha256: validSha,
        }),
      ).rejects.toThrow(/already in progress/i);

      await expect(service.startProfileRuntime(profile.id)).rejects.toThrow(
        /installation is in progress/i,
      );
      await expect(service.verifyProfileEgress(profile.id)).rejects.toThrow(
        /installation is in progress/i,
      );
      await expect(
        service.openIsolatedWindow({ profileId: profile.id, target: 'self-test' }),
      ).rejects.toThrow(/installation is in progress/i);

      releaseInstall();
      const installResult = await activeInstall;
      expect(installResult.installed).toBe(true);
      expect(installUrls).toEqual([winZipUrl]);

      // 3. Mutex resets cleanly in finally -> verifyProfileEgress is no longer blocked by installingMihomo
      const egressAfter = await service.verifyProfileEgress(profile.id);
      expect(egressAfter.error).toMatch(/No proxy node or chain/i);
    } finally {
      releaseInstall();
      if (origPlatformDesc) {
        Object.defineProperty(process, 'platform', origPlatformDesc);
      }
      await service.shutdown();
    }
  });

  it('hardens SecretVault (.bak recovery, per-record validation, atomic-before-memory commit, 0o700/0o600/O_NOFOLLOW) and preserves empty password in proxy-secrets', () => {
    // 1. proxy-secrets preserves empty string password: "" (e.g. TUIC v5) instead of deleting the key
    const tuicExtracted = extractSecretsDirect({
      type: 'tuic',
      server: 'tuic.example.net',
      port: 443,
      uuid: '11111111-2222-4333-8444-555555555555',
      password: '',
    });
    expect(tuicExtracted.sanitizedOutbound).toHaveProperty('password', '');
    expect(tuicExtracted.secretPayload).toEqual({
      uuid: '11111111-2222-4333-8444-555555555555',
    });

    // 2. SecretVault maintains secrets.enc.json.bak and recovers automatically when primary file is corrupted
    const vaultDir = makeWorkspaceTemp('vault-bak-recovery-');
    const vault1 = new SecretVault({ dataDir: vaultDir, safeStorage: null });
    const s1 = vault1.putSecret('alpha-secret-token');
    const s2 = vault1.putSecret('beta-secret-token');
    expect(fs.existsSync(path.join(vaultDir, 'secrets.enc.json.bak'))).toBe(true);

    if (process.platform !== 'win32') {
      const dirMode = fs.statSync(vaultDir).mode & 0o777;
      const keyMode = fs.statSync(path.join(vaultDir, '.vault.key')).mode & 0o777;
      expect(dirMode).toBe(0o700);
      expect(keyMode).toBe(0o600);
    }

    // Corrupt primary secrets.enc.json -> reload recovers both secrets from secrets.enc.json.bak!
    fs.writeFileSync(path.join(vaultDir, 'secrets.enc.json'), '{corrupt-json!!!', 'utf8');
    const vaultRecovered = new SecretVault({ dataDir: vaultDir, safeStorage: null });
    expect(vaultRecovered.getSecret(s1)).toBe('alpha-secret-token');
    expect(vaultRecovered.getSecret(s2)).toBe('beta-secret-token');

    // 3. Individual malformed records in envelope are skipped on load without brick-crashing startup
    const rawPrimary = JSON.parse(
      fs.readFileSync(path.join(vaultDir, 'secrets.enc.json.bak'), 'utf8'),
    ) as { version: number; records: Record<string, unknown> };
    rawPrimary.records['bad-missing-iv-id'] = {
      scheme: 'aes-256-gcm',
      iv: 12345,
      tag: Buffer.alloc(16).toString('base64'),
      payload: Buffer.from('abcd').toString('base64'),
      updatedAt: new Date().toISOString(),
    };
    rawPrimary.records['bad-b64-id'] = {
      scheme: 'aes-256-gcm',
      iv: Buffer.alloc(12).toString('base64'),
      tag: Buffer.alloc(16).toString('base64'),
      payload: '!!!not-valid-b64!!!',
      updatedAt: new Date().toISOString(),
    };
    const mixedJson = JSON.stringify(rawPrimary, null, 2);
    fs.writeFileSync(path.join(vaultDir, 'secrets.enc.json'), mixedJson, 'utf8');
    fs.writeFileSync(path.join(vaultDir, 'secrets.enc.json.bak'), mixedJson, 'utf8');

    const vaultPartial = new SecretVault({ dataDir: vaultDir, safeStorage: null });
    expect(vaultPartial.getSecret(s1)).toBe('alpha-secret-token');
    expect(vaultPartial.hasSecret('bad-missing-iv-id')).toBe(false);
    expect(vaultPartial.hasSecret('bad-b64-id')).toBe(false);

    // 4. Failed atomic persist does NOT mutate in-memory this.records
    const openSpy = vi.spyOn(fs, 'openSync').mockImplementationOnce(() => {
      throw new Error('ENOSPC: simulated disk full');
    });
    expect(() => vaultPartial.deleteSecret(s1)).toThrow(/ENOSPC/);
    openSpy.mockRestore();
    expect(vaultPartial.getSecret(s1)).toBe('alpha-secret-token');

    // 5. Symlink .vault.key is rejected on POSIX via O_NOFOLLOW / lstat guard
    if (process.platform !== 'win32') {
      const symDir = makeWorkspaceTemp('vault-symlink-guard-');
      const outsideTarget = path.join(makeWorkspaceTemp('vault-outside-'), 'stolen.key');
      fs.writeFileSync(outsideTarget, crypto.randomBytes(32), { mode: 0o600 });
      fs.symlinkSync(outsideTarget, path.join(symDir, '.vault.key'));
      const symVault = new SecretVault({ dataDir: symDir, safeStorage: null });
      expect(() => symVault.putSecret('must-not-follow-symlink')).toThrow();
    }
  });

  it('scopes Mihomo per-profile crash handling, validates chain compatibility & missing-binary protocols, passes verifySocks5Handshake, resets display: null, orders shutdown(), and validates IDs', async () => {
    const dataDir = makeWorkspaceTemp('wave2b-scoped-crash-');
    const eventOrder: string[] = [];

    let crashCb:
      | ((
          code: number | null,
          signal: NodeJS.Signals | null,
          context?: MihomoUnexpectedExitContext,
        ) => void)
      | null = null;
    let simulateNoMihomoBinary = false;

    const controllableMihomo: MihomoManagerLike = {
      findBinaryPath: () => (simulateNoMihomoBinary ? null : '/usr/local/bin/mihomo'),
      isRunning: () => !simulateNoMihomoBinary,
      async applyConfig(params) {
        if (simulateNoMihomoBinary) {
          return {
            running: false,
            binaryPath: null,
            usingBinary: false,
            configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
            fallbackBridgePorts: [],
          };
        }
        return {
          running: params.nodes.length > 0,
          binaryPath: '/usr/local/bin/mihomo',
          usingBinary: true,
          configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        eventOrder.push('mihomo.stop');
      },
      setOnUnexpectedExit(handler) {
        crashCb = handler;
      },
    };

    const runningIds = new Set<string>();
    const stopAllCallsReceived: Array<{
      stopBaseVm?: boolean;
      armIdleVmShutdownMinutes?: number;
    }> = [];
    const runtimeStub: RuntimeDriverLike & {
      stopAll(options?: { stopBaseVm?: boolean; armIdleVmShutdownMinutes?: number }): Promise<void>;
    } = {
      async start(profile) {
        runningIds.add(profile.id);
        return {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profile.id.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
      },
      async stop(profileId) {
        runningIds.delete(profileId);
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async stopAll(options) {
        eventOrder.push('runtime.stopAll');
        stopAllCallsReceived.push({
          stopBaseVm: options?.stopBaseVm,
          armIdleVmShutdownMinutes: options?.armIdleVmShutdownMinutes,
        });
        runningIds.clear();
      },
      async openSurface(profileId) {
        return this.getStatus(profileId)!;
      },
      getStatus(profileId) {
        if (!runningIds.has(profileId)) return null;
        return {
          profileId,
          status: 'running',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: ['diagnostics'],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: `code-${profileId.slice(0, 8)}`,
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: null,
          startedAt: new Date().toISOString(),
        };
      },
    };

    let nextWinId = 9500;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class MockWin implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };
    const isolatedWindowManager = new IsolatedWindowManager({ electronModule: mockElectron });
    const origCloseAll = isolatedWindowManager.closeAll.bind(isolatedWindowManager);
    vi.spyOn(isolatedWindowManager, 'closeAll').mockImplementation(async () => {
      eventOrder.push('windows.closeAll');
      await origCloseAll();
    });

    const observedSocksFlags: Array<boolean | undefined> = [];
    const service = new DeckService({
      dataDir,
      mihomoManager: controllableMihomo,
      runtimeManager: runtimeStub,
      isolatedWindowManager,
      verifyExitFn: async (opts) => {
        observedSocksFlags.push(opts.verifySocks5Handshake);
        return {
          ok: true,
          exitIp: '198.51.100.77',
          countryCode: 'US',
          countryName: 'United States',
          city: 'Denver',
          asn: 'AS15169',
          timezone: 'America/Denver',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 16,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      },
    });

    try {
      // 1. Public ID arguments validate bounds via Zod
      await expect(service.deleteProfile('')).rejects.toThrow();
      await expect(service.verifyProfileEgress('x'.repeat(200))).rejects.toThrow();

      // 2. Import http + socks5 + trojan + hysteria2 nodes; validateProxyChainCompatibility blocks QUIC/UDP hop over TCP-only HTTP entry
      const imported = await service.importProxyContent({
        sourceName: 'Mixed Pool',
        kind: 'uri-list',
        contentOrUrl: [
          'http://u0:p0@h1.example.net:8080#Http-Entry',
          'socks5://u1:p1@s1.example.net:1080#Socks-Entry',
          'socks5://u2:p2@s2.example.net:1080#Socks-Sibling',
          'trojan://secretpass@tr.example.net:443?sni=tr.example.net#Trojan-Node',
          'hysteria2://hy2pass@hy2.example.net:443?sni=hy2.example.net#Hy2-Exit',
        ].join('\n'),
      });
      const httpEntry = imported.nodes.find((n) => n.name === 'Http-Entry')!;
      const socksEntry = imported.nodes.find((n) => n.name === 'Socks-Entry')!;
      const socksSibling = imported.nodes.find((n) => n.name === 'Socks-Sibling')!;
      const trojanNode = imported.nodes.find((n) => n.name === 'Trojan-Node')!;
      const hy2Node = imported.nodes.find((n) => n.name === 'Hy2-Exit')!;

      await expect(
        service.saveProxyChain({
          name: 'Invalid-QUIC-Over-HTTP-Hop',
          hopNodeIds: [httpEntry.id, hy2Node.id],
        }),
      ).rejects.toThrow(/hysteria2|QUIC|UDP|HTTP/i);

      // 3. Fail-early actionable error when Mihomo binary is missing and profile uses Trojan
      const pTrojan = await service.createProfile({
        name: 'Trojan-Profile',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: trojanNode.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      simulateNoMihomoBinary = true;
      await expect(service.verifyProfileEgress(pTrojan.id)).rejects.toThrow(
        /Mihomo proxy binary is not installed.*Install Mihomo/i,
      );
      await expect(service.startProfileRuntime(pTrojan.id)).rejects.toThrow(
        /Mihomo proxy binary is not installed.*Install Mihomo/i,
      );
      simulateNoMihomoBinary = false;

      // 4. Scoped Mihomo crash stops ONLY crashed profile (status='error' + sanitized recentStderr) and leaves sibling running!
      const pA = await service.createProfile({
        name: 'Scoped-Crash-A',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: socksEntry.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      const pB = await service.createProfile({
        name: 'Scoped-Healthy-B',
        group: 'Pool',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: socksSibling.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      await service.verifyProfileEgress(pA.id);
      await service.verifyProfileEgress(pB.id);
      expect(observedSocksFlags).toEqual([true, true]);

      await service.startProfileRuntime(pA.id);
      await service.startProfileRuntime(pB.id);
      await service.openIsolatedWindow({ profileId: pA.id, target: 'self-test' });
      await service.openIsolatedWindow({ profileId: pB.id, target: 'self-test' });

      crashCb!(1, null, {
        profileId: pA.id,
        mixedPort: pA.proxy.dedicatedMixedPort,
        recentStderr: `fatal panic: Bearer super-secret-jwt-123 at ${dataDir}/mihomo/config.yaml`,
      });

      await vi.waitFor(
        async () => {
          const curA = (await service.listProfiles()).find((p) => p.id === pA.id)!;
          expect(curA.status).toBe('error');
        },
        { interval: 5 },
      );

      const afterScopedProfiles = await service.listProfiles();
      const afterA = afterScopedProfiles.find((p) => p.id === pA.id)!;
      const afterB = afterScopedProfiles.find((p) => p.id === pB.id)!;
      expect(afterA.status).toBe('error');
      expect(afterA.lastError).toMatch(/Mihomo proxy sidecar exited unexpectedly/i);
      expect(afterA.lastError).not.toContain('super-secret-jwt-123');
      expect(afterA.lastError).not.toContain(dataDir);

      // Sibling pB MUST still be running with its isolated window open!
      expect(afterB.status).toBe('running');
      expect(runningIds.has(pB.id)).toBe(true);
      expect((await service.listIsolatedWindows()).map((w) => w.profileId)).toEqual([pB.id]);

      // 5. Display mutation blocked while pB is running; once stopped, custom display sets customConfigured=true and display: null resets it
      await expect(
        service.updateProfile({
          id: pB.id,
          display: { screenWidth: 2560, screenHeight: 1440, pixelRatio: 2 },
        }),
      ).rejects.toThrow(
        /Cannot modify proxy, locale, display, or runtime target while profile is running/i,
      );

      await service.stopProfileRuntime(pB.id);
      await service.closeIsolatedWindow(pB.id);

      const customDisp = await service.updateProfile({
        id: pB.id,
        display: { screenWidth: 2560, screenHeight: 1440, pixelRatio: 2 },
      });
      expect(customDisp.fingerprint.display.screenWidth).toBe(2560);
      expect(customDisp.fingerprint.display.customConfigured).toBe(true);

      const resetDisp = await service.updateProfile({
        id: pB.id,
        display: null,
      });
      expect(resetDisp.fingerprint.display.customConfigured).toBeUndefined();

      // 6. shutdown() strictly orders windows.closeAll -> immediate mihomo.stop -> runtime.stopAll (default 20m keep-warm) -> belt-and-braces mihomo.stop
      eventOrder.length = 0;
      stopAllCallsReceived.length = 0;
      await service.shutdown();
      expect(eventOrder).toEqual([
        'windows.closeAll',
        'mihomo.stop',
        'runtime.stopAll',
        'mihomo.stop',
      ]);
      expect(stopAllCallsReceived).toEqual([
        { stopBaseVm: false, armIdleVmShutdownMinutes: 20 },
      ]);
    } finally {
      await service.shutdown();
    }
  });

  it('reports 6-category getStorageDiagnostics without leaking host paths and safely prunes caches without touching Cookies, Local Storage, IndexedDB, or secrets', async () => {
    const fakeHome = makeWorkspaceTemp('storage-home-');
    const userDataDir = path.join(fakeHome, 'AppSupport', 'Claude-VM');
    const dataDir = path.join(userDataDir, 'claude-vm-data');
    const appBundleDir = path.join(fakeHome, 'Apps', 'Claude-VM.app');
    fs.mkdirSync(path.join(appBundleDir, 'Contents', 'MacOS'), { recursive: true });
    fs.writeFileSync(
      path.join(appBundleDir, 'Contents', 'MacOS', 'Claude-VM'),
      Buffer.alloc(4096, 0x7f),
    );

    let vmPruneOptions: unknown = null;
    const storageRuntime: RuntimeDriverLike & {
      inspectStorageFootprint(knownIds?: readonly string[]): Promise<{
        vmStatus: 'stopped';
        vmAllocatedBytes: number;
        vmLogicalBytes: number;
        vmReclaimableBytes: number;
        guestRootUsedBytes: number;
        guestRootTotalBytes: number;
        limaCacheAllocatedBytes: number;
        limaCacheReclaimableBytes: number;
        statusNote: string;
      }>;
      pruneStorageCaches(opts?: unknown): Promise<{
        limaReclaimedBytes: number;
        guestReclaimedBytes: number;
        limaStatus: 'pruned';
        limaDetail: string;
        guestStatus: 'pruned';
        guestDetail: string;
      }>;
    } = {
      async start() {
        throw new Error('not started');
      },
      async stop(profileId) {
        return {
          profileId,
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
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface() {
        throw new Error('not used');
      },
      getStatus() {
        return null;
      },
      async inspectStorageFootprint() {
        return {
          vmStatus: 'stopped',
          vmAllocatedBytes: 2 * 1024 * 1024 * 1024,
          vmLogicalBytes: 10 * 1024 * 1024 * 1024,
          vmReclaimableBytes: 128 * 1024 * 1024,
          guestRootUsedBytes: 1500 * 1024 * 1024,
          guestRootTotalBytes: 10 * 1024 * 1024 * 1024,
          limaCacheAllocatedBytes: 350 * 1024 * 1024,
          limaCacheReclaimableBytes: 350 * 1024 * 1024,
          statusNote: `Base VM stopped at ${fakeHome}/.lima/claudedeck-base`,
        };
      },
      async pruneStorageCaches(opts) {
        vmPruneOptions = opts;
        return {
          limaReclaimedBytes: 350 * 1024 * 1024,
          guestReclaimedBytes: 128 * 1024 * 1024,
          limaStatus: 'pruned',
          limaDetail: `Removed cached ISO under ${fakeHome}/Library/Caches/lima`,
          guestStatus: 'pruned',
          guestDetail: 'Trimmed apt & journald logs inside guest VM.',
        };
      },
    };

    const service = new DeckService({
      dataDir,
      userDataDir,
      appBundlePath: appBundleDir,
      homeDir: fakeHome,
      mihomoManager: createStubMihomo(),
      runtimeManager: storageRuntime,
    });

    try {
      const liveProfile = await service.createProfile({
        name: 'Live-Storage-Profile',
        group: 'Storage',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: null,
        initialMounts: [],
      });
      service.vault.putSecret('must-survive-prune-secret');

      const orphanId = crypto.randomUUID();
      // Populate Chromium top-level caches, live partition (Cookies + Local Storage + IndexedDB + Cache), and orphaned partition
      fs.mkdirSync(path.join(userDataDir, 'Cache'), { recursive: true });
      fs.writeFileSync(path.join(userDataDir, 'Cache', 'entry_0'), Buffer.alloc(2048, 1));
      fs.mkdirSync(path.join(userDataDir, 'GPUCache'), { recursive: true });
      fs.writeFileSync(path.join(userDataDir, 'GPUCache', 'shader_0'), Buffer.alloc(1024, 2));

      const livePartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${liveProfile.id}`);
      fs.mkdirSync(path.join(livePartDir, 'Cache'), { recursive: true });
      fs.mkdirSync(path.join(livePartDir, 'Code Cache'), { recursive: true });
      fs.mkdirSync(path.join(livePartDir, 'Local Storage'), { recursive: true });
      fs.mkdirSync(path.join(livePartDir, 'IndexedDB'), { recursive: true });
      fs.writeFileSync(path.join(livePartDir, 'Cookies'), 'AUTH_SESSION_COOKIE=1', 'utf8');
      fs.writeFileSync(path.join(livePartDir, 'Local Storage', 'leveldb.ldb'), 'LS_DATA', 'utf8');
      fs.writeFileSync(path.join(livePartDir, 'IndexedDB', 'idb.blob'), 'IDB_DATA', 'utf8');
      fs.writeFileSync(path.join(livePartDir, 'Cache', 'http_cache'), Buffer.alloc(4096, 3));
      fs.writeFileSync(path.join(livePartDir, 'Code Cache', 'wasm_cache'), Buffer.alloc(2048, 4));

      const orphanPartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${orphanId}`);
      fs.mkdirSync(path.join(orphanPartDir, 'Cache'), { recursive: true });
      fs.writeFileSync(path.join(orphanPartDir, 'Cache', 'stale'), Buffer.alloc(8192, 5));

      // Populate Mihomo binary (must survive) + stale temp/instance files (must be pruned)
      const mihomoBinPath = path.join(dataDir, 'mihomo', 'bin', 'mihomo');
      const mihomoTmpFile = path.join(dataDir, 'mihomo', 'mihomo.yaml.tmp');
      const mihomoOrphanInstDir = path.join(dataDir, 'mihomo', 'instances', orphanId);
      fs.mkdirSync(path.dirname(mihomoBinPath), { recursive: true });
      fs.mkdirSync(mihomoOrphanInstDir, { recursive: true });
      fs.writeFileSync(mihomoBinPath, Buffer.alloc(2048, 9));
      fs.writeFileSync(mihomoTmpFile, 'stale-temp-config', 'utf8');
      fs.writeFileSync(path.join(mihomoOrphanInstDir, 'config.yaml'), 'orphan-inst', 'utf8');

      // 1. Inspect storage diagnostics -> validates against Zod schema with all 6 categories & zero raw host path leaks
      const diag = await service.getStorageDiagnostics();
      expect(() => StorageDiagnosticsReportSchema.parse(diag)).not.toThrow();
      expect(diag.categories.map((c) => c.id)).toEqual([
        'app-bundle',
        'user-data',
        'electron-cache',
        'mihomo-cache',
        'lima-cache',
        'vm-disk',
      ]);
      const serializedDiag = JSON.stringify(diag);
      expect(serializedDiag).not.toContain(fakeHome);

      const electronCat = diag.categories.find((c) => c.id === 'electron-cache')!;
      expect(electronCat.prunable).toBe(true);
      expect(electronCat.reclaimableBytes).toBeGreaterThanOrEqual(2048 + 1024 + 4096 + 2048 + 8192);

      // 2. Run one-click pruneCaches() -> reclaims caches + orphans while preserving auth cookies, storage, vault, state, and Mihomo binary
      const pruned = await service.pruneCaches();
      expect(() => PruneCachesResultSchema.parse(pruned)).not.toThrow();
      expect(JSON.stringify(pruned)).not.toContain(fakeHome);
      expect(pruned.reclaimedAllocatedBytes).toBeGreaterThan(0);
      expect(vmPruneOptions).toEqual({
        limaDownloadCache: true,
        guestVmCaches: true,
        knownProfileIds: [liveProfile.id],
        stoppedProfileIds: [liveProfile.id],
      });

      // Pruned targets removed
      expect(fs.existsSync(path.join(userDataDir, 'Cache'))).toBe(false);
      expect(fs.existsSync(path.join(userDataDir, 'GPUCache'))).toBe(false);
      expect(fs.existsSync(path.join(livePartDir, 'Cache'))).toBe(false);
      expect(fs.existsSync(path.join(livePartDir, 'Code Cache'))).toBe(false);
      expect(fs.existsSync(orphanPartDir)).toBe(false);
      expect(fs.existsSync(mihomoTmpFile)).toBe(false);
      expect(fs.existsSync(mihomoOrphanInstDir)).toBe(false);

      // Sacred user state 100% preserved!
      expect(fs.readFileSync(path.join(livePartDir, 'Cookies'), 'utf8')).toBe(
        'AUTH_SESSION_COOKIE=1',
      );
      expect(fs.readFileSync(path.join(livePartDir, 'Local Storage', 'leveldb.ldb'), 'utf8')).toBe(
        'LS_DATA',
      );
      expect(fs.readFileSync(path.join(livePartDir, 'IndexedDB', 'idb.blob'), 'utf8')).toBe(
        'IDB_DATA',
      );
      expect(fs.existsSync(path.join(dataDir, 'secrets.enc.json'))).toBe(true);
      expect(fs.existsSync(path.join(dataDir, '.vault.key'))).toBe(true);
      expect(fs.existsSync(path.join(dataDir, 'state.json'))).toBe(true);
      expect(fs.existsSync(mihomoBinPath)).toBe(true);
    } finally {
      await service.shutdown();
    }
  });

  it('preserves live Mihomo volatile instance-<12char>-<port> dirs & open window partition caches during pruneCaches(), ignores EBUSY/EPERM/EACCES locks, and allows 30s shutdown stopAll margin', async () => {
    const fakeHome = makeWorkspaceTemp('storage-live-hygiene-');
    const userDataDir = path.join(fakeHome, 'AppSupport', 'Claude-VM');
    const dataDir = path.join(userDataDir, 'claude-vm-data');
    const mihomoWorkDir = path.join(dataDir, 'mihomo');

    const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
    const workDirShortHash = crypto
      .createHash('sha256')
      .update(path.resolve(mihomoWorkDir))
      .digest('hex')
      .slice(0, 12);
    const volatileMihomoDir = path.join(
      os.tmpdir(),
      `claudedeck-mihomo-runtime${uidSuffix}`,
      `${path.basename(mihomoWorkDir)}-${workDirShortHash}`,
    );

    let mihomoRunning = true;
    let mihomoStopped = false;
    const liveMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => mihomoRunning,
      async applyConfig() {
        return {
          running: mihomoRunning,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: path.join(volatileMihomoDir, 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        mihomoRunning = false;
        mihomoStopped = true;
      },
    };

    let stopAllPromiseControl: { resolve: () => void } | null = null;
    let hangStopAll = false;
    const runtimeWithHangingStopAll: RuntimeDriverLike & {
      stopAll(opts?: { stopBaseVm?: boolean }): Promise<void>;
    } = {
      async start() {
        throw new Error('not started');
      },
      async stop(profileId) {
        return {
          profileId,
          status: 'stopped',
          runtimeMode: 'preview-sandbox',
          activeSurfaces: [],
          vncEndpoint: null,
          vncWsEndpoint: null,
          vncWsToken: null,
          codeSessionId: null,
          tunnelConnected: false,
          appliedEnv: {},
          mountedPaths: [],
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface() {
        throw new Error('not used');
      },
      getStatus() {
        return null;
      },
      async stopAll() {
        if (!hangStopAll) {
          return;
        }
        await new Promise<void>((resolve) => {
          stopAllPromiseControl = { resolve };
        });
      },
    };

    let nextWinId = 4100;
    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class HygieneWindow implements IsolatedBrowserWindowLike {
        public readonly id = nextWinId++;
        private destroyed = false;
        private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>();
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy() {},
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
          for (const fn of this.listeners.get('closed') ?? []) {
            fn();
          }
        }
        destroy() {
          this.close();
        }
        on(event: string, listener: (...args: unknown[]) => void) {
          const list = this.listeners.get(event) ?? [];
          list.push(listener);
          this.listeners.set(event, list);
        }
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
            webRequest: { onBeforeRequest() {} },
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };

    const isolatedWindowManager = new IsolatedWindowManager({
      electronModule: mockElectron,
      userDataDir,
    });

    const service = new DeckService({
      dataDir,
      userDataDir,
      homeDir: fakeHome,
      mihomoManager: liveMihomo,
      runtimeManager: runtimeWithHangingStopAll,
      isolatedWindowManager,
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.44',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 18,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const imported = await service.importProxyContent({
        sourceName: 'Live Hygiene Pool',
        kind: 'uri-list',
        contentOrUrl: 'socks5://u:p@hygiene.example.net:1080#US-Hygiene',
      });
      const nodeId = imported.nodes[0]!.id;

      const openProfile = await service.createProfile({
        name: 'Open-Window-Profile',
        group: 'Hygiene',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: nodeId,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      const stoppedProfile = await service.createProfile({
        name: 'Stopped-Window-Profile',
        group: 'Hygiene',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: nodeId,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      await service.verifyProfileEgress(openProfile.id);
      await service.openIsolatedWindow({ profileId: openProfile.id, target: 'self-test' });
      expect((await service.listIsolatedWindows()).map((w) => w.profileId)).toEqual([
        openProfile.id,
      ]);

      // 1. Populate volatile Mihomo runtime dir with realistic live instance-<12char>-<port>, fallback p1-<port>, and stale instance-deadbeef1234-29999
      const live12Slug = `${openProfile.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12)}-${openProfile.proxy.dedicatedMixedPort}`;
      const fallbackIdxSlug = `p1-${openProfile.proxy.dedicatedMixedPort}`;
      const liveMihomoInstDir = path.join(volatileMihomoDir, `instance-${live12Slug}`);
      const fallbackMihomoInstDir = path.join(volatileMihomoDir, `instance-${fallbackIdxSlug}`);
      const staleMihomoInstDir = path.join(volatileMihomoDir, 'instance-deadbeef1234-29999');

      fs.mkdirSync(liveMihomoInstDir, { recursive: true });
      fs.mkdirSync(fallbackMihomoInstDir, { recursive: true });
      fs.mkdirSync(staleMihomoInstDir, { recursive: true });
      fs.writeFileSync(path.join(liveMihomoInstDir, 'cache.db'), Buffer.alloc(4096, 0xaa));
      fs.writeFileSync(path.join(fallbackMihomoInstDir, 'cache.db'), Buffer.alloc(2048, 0xbb));
      fs.writeFileSync(path.join(staleMihomoInstDir, 'cache.db'), Buffer.alloc(8192, 0xcc));

      // 2. Populate userData locked caches + open window partition caches + stopped window partition caches + orphan partition
      const lockedTopCache = path.join(userDataDir, 'Cache');
      const lockedGpuCache = path.join(userDataDir, 'GPUCache');
      fs.mkdirSync(lockedTopCache, { recursive: true });
      fs.mkdirSync(lockedGpuCache, { recursive: true });
      fs.writeFileSync(path.join(lockedTopCache, 'data_0'), Buffer.alloc(4096, 1));
      fs.writeFileSync(path.join(lockedGpuCache, 'shader_0'), Buffer.alloc(2048, 2));

      const openPartDir = path.join(userDataDir, 'Partitions', `claudedeck-p-${openProfile.id}`);
      fs.mkdirSync(path.join(openPartDir, 'Cache'), { recursive: true });
      fs.mkdirSync(path.join(openPartDir, 'Code Cache'), { recursive: true });
      fs.writeFileSync(path.join(openPartDir, 'Cache', 'active_http'), Buffer.alloc(4096, 3));
      fs.writeFileSync(path.join(openPartDir, 'Code Cache', 'active_js'), Buffer.alloc(2048, 4));
      fs.writeFileSync(path.join(openPartDir, 'Cookies'), 'OPEN_AUTH=1', 'utf8');

      const stoppedPartDir = path.join(
        userDataDir,
        'Partitions',
        `claudedeck-p-${stoppedProfile.id}`,
      );
      fs.mkdirSync(path.join(stoppedPartDir, 'Cache'), { recursive: true });
      fs.mkdirSync(path.join(stoppedPartDir, 'Code Cache'), { recursive: true });
      fs.writeFileSync(path.join(stoppedPartDir, 'Cache', 'stopped_http'), Buffer.alloc(4096, 5));
      fs.writeFileSync(path.join(stoppedPartDir, 'Code Cache', 'stopped_js'), Buffer.alloc(2048, 6));
      fs.writeFileSync(path.join(stoppedPartDir, 'Cookies'), 'STOPPED_AUTH=1', 'utf8');

      const orphanPartDir = path.join(
        userDataDir,
        'Partitions',
        `claudedeck-p-${crypto.randomUUID()}`,
      );
      fs.mkdirSync(path.join(orphanPartDir, 'Cache'), { recursive: true });
      fs.writeFileSync(path.join(orphanPartDir, 'Cache', 'orphan_http'), Buffer.alloc(4096, 7));

      // Simulate Windows EBUSY / EPERM locks on live top-level userData/{Cache,GPUCache}
      const realRm = fs.promises.rm.bind(fs.promises);
      const rmSpy = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        const resolved = path.resolve(String(target));
        if (resolved === path.resolve(lockedTopCache)) {
          throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });
        }
        if (resolved === path.resolve(lockedGpuCache)) {
          throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
        }
        return realRm(target, opts);
      });

      try {
        mihomoRunning = true;
        const diagBefore = await service.getStorageDiagnostics();
        const mihomoBefore = diagBefore.categories.find((c) => c.id === 'mihomo-cache')!;
        expect(mihomoBefore.reclaimableBytes).toBeGreaterThanOrEqual(8192);

        const pruned = await service.pruneCaches();
        const electronStep = pruned.steps.find((s) => s.id === 'electron-cache')!;
        const mihomoStep = pruned.steps.find((s) => s.id === 'mihomo-cache')!;
        expect(electronStep.status).toBe('pruned');
        expect(mihomoStep.status).toBe('pruned');
        expect(electronStep.reclaimedBytes).toBeGreaterThan(0);
        expect(mihomoStep.reclaimedBytes).toBeGreaterThan(0);

        // Live Mihomo instance-<12char>-<port> & fallback p1-<port> preserved; stale instance-deadbeef1234-29999 deleted!
        expect(fs.existsSync(path.join(liveMihomoInstDir, 'cache.db'))).toBe(true);
        expect(fs.existsSync(path.join(fallbackMihomoInstDir, 'cache.db'))).toBe(true);
        expect(fs.existsSync(staleMihomoInstDir)).toBe(false);

        // Open Isolated Window partition caches untouched mid-session!
        expect(fs.existsSync(path.join(openPartDir, 'Cache', 'active_http'))).toBe(true);
        expect(fs.existsSync(path.join(openPartDir, 'Code Cache', 'active_js'))).toBe(true);
        expect(fs.readFileSync(path.join(openPartDir, 'Cookies'), 'utf8')).toBe('OPEN_AUTH=1');

        // Stopped profile partition caches & orphan partition deleted despite EBUSY/EPERM on top-level Cache/GPUCache!
        expect(fs.existsSync(lockedTopCache)).toBe(true);
        expect(fs.existsSync(lockedGpuCache)).toBe(true);
        expect(fs.existsSync(path.join(stoppedPartDir, 'Cache'))).toBe(false);
        expect(fs.existsSync(path.join(stoppedPartDir, 'Code Cache'))).toBe(false);
        expect(fs.readFileSync(path.join(stoppedPartDir, 'Cookies'), 'utf8')).toBe(
          'STOPPED_AUTH=1',
        );
        expect(fs.existsSync(orphanPartDir)).toBe(false);
      } finally {
        rmSpy.mockRestore();
      }

      // 3. Verify shutdown() stops mihomo immediately after closing windows and still allows 30_000 ms for stopAll({ stopBaseVm: true })
      vi.useFakeTimers();
      try {
        hangStopAll = true;
        mihomoStopped = false;
        let shutdownSettled = false;
        const shutdownPromise = service.shutdown().then(() => {
          shutdownSettled = true;
        });

        await vi.advanceTimersByTimeAsync(20_000);
        // Mihomo was stopped immediately before stopAll, while stopAll is still given full 30s margin
        expect(mihomoStopped).toBe(true);
        expect(shutdownSettled).toBe(false);

        await vi.advanceTimersByTimeAsync(10_000);
        await shutdownPromise;
        expect(shutdownSettled).toBe(true);
        stopAllPromiseControl?.resolve();
      } finally {
        hangStopAll = false;
        vi.useRealTimers();
      }
    } finally {
      fs.rmSync(volatileMihomoDir, { recursive: true, force: true });
      await service.shutdown();
    }
  });

  it('integrates openHostTerminal, onRuntimeUnexpectedExit, pruneLimaGuestCaches stoppedProfileIds, upstream proxy fleet audit, and TranslationService in DeckService', async () => {
    const fakeHome = makeWorkspaceTemp('wave2b-deck-integration-');
    const dataDir = path.join(fakeHome, 'claude-vm-data');

    let unexpectedExitCallback: ((profileId: string, reason: string) => void) | undefined;
    let capturedGuestPruneOpts:
      | { knownProfileIds?: readonly string[]; stoppedProfileIds?: readonly string[] }
      | undefined;
    const liveRuntimes = new Map<string, RuntimeInstanceInfo>();
    const broadcastedReasons: string[] = [];
    const closedPopouts: string[] = [];

    const runtimeStub: RuntimeDriverLike & {
      pruneLimaGuestCaches(opts?: {
        knownProfileIds?: readonly string[];
        stoppedProfileIds?: readonly string[];
      }): Promise<{
        limaReclaimedBytes: number;
        guestReclaimedBytes: number;
        limaStatus: 'skipped';
        limaDetail: string;
        guestStatus: 'pruned';
        guestDetail: string;
      }>;
    } = {
      setOnRuntimeUnexpectedExit(handler) {
        unexpectedExitCallback = handler;
      },
      async start(profile) {
        const info: RuntimeInstanceInfo = {
          profileId: profile.id,
          status: 'running',
          runtimeMode: profile.runtimeMode,
          activeSurfaces: ['claude-code'],
          vncEndpoint: 'vnc://127.0.0.1:5902',
          vncWsEndpoint: null,
          vncWsToken: null,
          claudeCodeLaunchCmd: `env LIMA_HOME='${fakeHome}/lima' '/opt/homebrew/bin/limactl' shell claudedeck-base`,
          codeSessionId: 'sess-wave2b',
          tunnelConnected: false,
          appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
          mountedPaths: [],
          bundleDir: `${fakeHome}/runtimes/${profile.id}`,
          startedAt: new Date().toISOString(),
        };
        liveRuntimes.set(profile.id, info);
        return info;
      },
      async stop(profileId) {
        liveRuntimes.delete(profileId);
        return {
          profileId,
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
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface(profileId) {
        return liveRuntimes.get(profileId)!;
      },
      getStatus(profileId) {
        return liveRuntimes.get(profileId) ?? null;
      },
      async launchHostTerminal(profileId) {
        return {
          launched: true,
          launcherPath: `${fakeHome}/runtimes/${profileId}/launch-claude-code.command`,
          commandPreview: `env LIMA_HOME='${fakeHome}/lima' '/opt/homebrew/bin/limactl' shell claudedeck-base`,
        };
      },
      async pruneLimaGuestCaches(opts) {
        capturedGuestPruneOpts = opts;
        return {
          limaReclaimedBytes: 0,
          guestReclaimedBytes: 4096,
          limaStatus: 'skipped',
          limaDetail: 'Skipped',
          guestStatus: 'pruned',
          guestDetail: `Compacted guest caches under ${fakeHome}/lima`,
        };
      },
    };

    const service = new DeckService({
      dataDir,
      homeDir: fakeHome,
      mihomoManager: createStubMihomo(),
      runtimeManager: runtimeStub,
      vncPopoutCloser: (id) => closedPopouts.push(id),
      onStateBroadcast: (reason) => broadcastedReasons.push(reason),
      translationOptions: {
        allowHostAutoDiscovery: false,
      },
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.201',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Seattle',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 12,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      // Import two distinct proxy nodes pointing to the SAME upstream exit server:port
      const proxies = await service.importProxyContent({
        sourceName: 'Shared-Upstream-Check',
        kind: 'uri-list',
        contentOrUrl: [
          'socks5://user1:pass1@shared-exit.example.net:1080#Node-One',
          'socks5://user2:pass2@shared-exit.example.net:1080#Node-Two',
        ].join('\n'),
        deduplicate: false,
      });
      expect(proxies.nodes).toHaveLength(2);

      const profileRunning = await service.createProfile({
        name: 'Profile-Running-Terminal',
        group: 'Wave2B',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: proxies.nodes[0]!.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      const profileStopped = await service.createProfile({
        name: 'Profile-Stopped-Cache',
        group: 'Wave2B',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'local-vm',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: proxies.nodes[1]!.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      // 1. runFleetIsolationAudit passes proxyNodes & proxyChains to detect shared upstream endpoint
      const audit = await service.runFleetIsolationAudit();
      expect(
        audit.findings.some((f) => f.id.startsWith('collision-proxy-upstream-')),
      ).toBe(true);

      // 2. openHostTerminal rejects when runtime is stopped, succeeds & redacts homeDir when running
      await expect(service.openHostTerminal(profileRunning.id)).rejects.toThrow(
        /runtime is not running/i,
      );

      await service.startProfileRuntime(profileRunning.id);
      const termRes = await service.openHostTerminal(profileRunning.id);
      expect(termRes.launched).toBe(true);
      expect(termRes.profileId).toBe(profileRunning.id);
      expect(termRes.launcherPath).toContain('~/runtimes/');
      expect(termRes.launcherPath).not.toContain(fakeHome);
      expect(termRes.commandPreview).toContain('~/lima');
      expect(termRes.commandPreview).not.toContain(fakeHome);

      // 3. pruneCaches passes ONLY stoppedProfileIds (status === 'stopped') to pruneLimaGuestCaches
      await service.pruneCaches({ limaDownloadCache: false, guestVmCaches: true });
      expect(capturedGuestPruneOpts).toEqual({
        knownProfileIds: [profileRunning.id, profileStopped.id],
        stoppedProfileIds: [profileStopped.id],
      });

      // 4. onRuntimeUnexpectedExit marks running profile as 'error' with redacted lastError & broadcasts state change
      liveRuntimes.set(profileRunning.id, {
        ...liveRuntimes.get(profileRunning.id)!,
        status: 'error',
      });
      unexpectedExitCallback?.(
        profileRunning.id,
        `Guest VNC crashed under ${fakeHome}/lima/claudedeck-base`,
      );
      await vi.waitFor(() => {
        expect(
          broadcastedReasons.includes(`runtime-unexpected-exit:${profileRunning.id}`),
        ).toBe(true);
      });
      expect(closedPopouts).toContain(profileRunning.id);
      const profilesAfterCrash = await service.listProfiles();
      const crashed = profilesAfterCrash.find((p) => p.id === profileRunning.id)!;
      expect(crashed.status).toBe('error');
      expect(crashed.lastError).toContain('Guest VNC crashed');
      expect(crashed.lastError).not.toContain(fakeHome);

      // 5. TranslationService methods exposed on DeckService
      const txState = await service.updateTranslationSettings({
        deepseekApiKey: 'sk-deck-vault-key',
        isolatedSidePanelOpen: false,
      });
      expect(txState.secretPresence.hasDeepseekApiKey).toBe(true);
      expect(txState.settings.isolatedSidePanelOpen).toBe(false);
      expect((await service.getTranslationState()).settings.isolatedSidePanelOpen).toBe(false);

      // Unbound profile fails closed when attempting cloud translation via DeckService
      const unbound = await service.createProfile({
        name: 'Profile-Unbound-Tx',
        group: 'Wave2B',
        tags: [],
        notes: '',
        accentColor: '#f59e0b',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: null,
        initialMounts: [],
      });
      await expect(
        service.translateText({
          profileId: unbound.id,
          text: '你好',
          direction: 'input',
          surface: 'manual',
        }),
      ).rejects.toThrow(/专属代理端口未就绪/);
      expect((await service.getProfileTranslationStream(unbound.id)).blocks).toHaveLength(1);
      await service.clearProfileTranslationStream(unbound.id, true);
      expect((await service.getProfileTranslationStream(unbound.id)).blocks).toEqual([]);
    } finally {
      await service.shutdown();
    }
  });

  it('supports installMihomoBinary({ usePinnedOfficialRelease: true }) while preserving fail-closed expectedSha256 and custom downloadUrl guards', async () => {
    const dataDir = makeWorkspaceTemp('svc-pinned-mihomo-');
    let mihomoRunning = true;
    let mihomoStopCalls = 0;
    let mihomoApplyCalls = 0;
    const installCalls: Array<Record<string, unknown>> = [];

    const spyMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => mihomoRunning,
      async applyConfig() {
        mihomoApplyCalls += 1;
        mihomoRunning = true;
        return {
          running: true,
          binaryPath: path.join(dataDir, 'mihomo', 'bin', 'mihomo'),
          configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        mihomoStopCalls += 1;
        mihomoRunning = false;
      },
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: spyMihomo,
      installMihomoFn: async (opts) => {
        installCalls.push({ ...opts });
        return {
          installed: true,
          binaryPath: path.join(
            opts.workDir,
            'bin',
            process.platform === 'win32' ? 'mihomo.exe' : 'mihomo',
          ),
          sha256: opts.expectedSha256 ?? '0'.repeat(64),
          bytesWritten: 2048,
          installedAt: new Date().toISOString(),
        };
      },
    });

    try {
      // 1. Empty {} without usePinnedOfficialRelease MUST still fail closed BEFORE stopping live sidecar
      await expect(service.installMihomoBinary({})).rejects.toThrow(/expectedSha256/i);
      expect(mihomoStopCalls).toBe(0);
      expect(installCalls).toHaveLength(0);

      // 2. Custom downloadUrl combined with usePinnedOfficialRelease without expectedSha256 MUST fail closed BEFORE stopping sidecar
      await expect(
        service.installMihomoBinary({
          downloadUrl:
            'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-darwin-arm64-v1.19.10.gz',
          usePinnedOfficialRelease: true,
        }),
      ).rejects.toThrow(
        /Cannot combine custom downloadUrl with usePinnedOfficialRelease without an explicit expectedSha256/i,
      );
      expect(mihomoStopCalls).toBe(0);
      expect(installCalls).toHaveLength(0);

      // 3. Pinned official release resolves pinned URL & SHA-256 and installs cleanly
      const pinned = resolvePinnedMihomoReleaseSpec(process.platform, process.arch);
      expect(pinned).not.toBeNull();

      const res = await service.installMihomoBinary({ usePinnedOfficialRelease: true });
      expect(res.installed).toBe(true);
      expect(res.sha256).toBe(pinned!.sha256);
      expect(mihomoStopCalls).toBe(1);
      expect(mihomoApplyCalls).toBe(1);
      expect(installCalls).toEqual([
        {
          workDir: path.join(dataDir, 'mihomo'),
          usePinnedOfficialRelease: true,
          downloadUrl: pinned!.downloadUrl,
          expectedSha256: pinned!.sha256,
        },
      ]);
    } finally {
      await service.shutdown();
    }
  });

  it('orchestrates getLimaInstallInfo, installLimaRuntime, prepareLimaBaseVm, managed limactl discovery, and protected Lima storage accounting', async () => {
    const fakeHome = makeWorkspaceTemp('svc-lima-lifecycle-');
    const userDataDir = path.join(fakeHome, 'AppSupport', 'Claude-VM');
    const dataDir = path.join(userDataDir, 'claude-vm-data');
    const managedLimactlPath = path.join(
      dataDir,
      'lima',
      'bin',
      process.platform === 'win32' ? 'limactl.exe' : 'limactl',
    );
    const managedGuestAgentPath = path.join(
      dataDir,
      'lima',
      'share',
      'lima',
      'lima-guestagent.Linux-aarch64.gz',
    );

    const broadcastedReasons: string[] = [];
    const limaInstallCalls: Array<Record<string, unknown>> = [];
    let holdInstallGate = false;
    let notifyInstallEntered: (() => void) | null = null;
    let releaseInstallGate: (() => void) | null = null;

    const service = new DeckService({
      dataDir,
      userDataDir,
      homeDir: fakeHome,
      autoExecLima: false,
      mihomoManager: createStubMihomo(),
      onStateBroadcast: (reason) => broadcastedReasons.push(reason),
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.88',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS15169',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 14,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
      installLimaFn: async (opts) => {
        limaInstallCalls.push({ ...opts });
        if (holdInstallGate) {
          notifyInstallEntered?.();
          await new Promise<void>((resolve) => {
            releaseInstallGate = resolve;
          });
        }
        fs.mkdirSync(path.dirname(managedLimactlPath), { recursive: true });
        fs.writeFileSync(managedLimactlPath, Buffer.alloc(4096, 0x7f), { mode: 0o755 });
        if (process.platform !== 'win32') {
          fs.chmodSync(managedLimactlPath, 0o755);
        }
        fs.mkdirSync(path.dirname(managedGuestAgentPath), { recursive: true });
        fs.writeFileSync(managedGuestAgentPath, Buffer.alloc(8192, 0x1f), { mode: 0o644 });
        return {
          installed: true,
          binaryPath: managedLimactlPath,
          installRootDir: path.resolve(opts.workDir),
          version: PINNED_LIMA_VERSION,
          sha256: opts.expectedSha256 ?? 'b'.repeat(64),
          bytesWritten: 12288,
          installedAt: new Date().toISOString(),
        };
      },
    });

    try {
      // 1. Fail-closed validation checks on installLimaRuntime
      await expect(service.installLimaRuntime({})).rejects.toThrow(/expectedSha256/i);
      await expect(
        service.installLimaRuntime({
          downloadUrl:
            'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
          usePinnedOfficialRelease: true,
        }),
      ).rejects.toThrow(
        /Cannot combine custom downloadUrl with usePinnedOfficialRelease without an explicit expectedSha256/i,
      );
      await expect(
        service.installLimaRuntime({
          downloadUrl: 'https://evil.example.net/lima.tar.gz',
          expectedSha256: 'a'.repeat(64),
        }),
      ).rejects.toThrow(/Blocked Lima download host/i);
      expect(limaInstallCalls).toHaveLength(0);

      // 2. Active-runtime guard blocks replacing Lima while any profile runtime is busy
      const proxies = await service.addManualProxy({
        name: 'Lima-Guard-Proxy',
        protocol: 'http',
        server: '127.0.0.1',
        port: 18080,
        tls: false,
      });
      const profile = await service.createProfile({
        name: 'Lima-Guard-Profile',
        group: 'Lima',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: proxies.nodes[0]!.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      await service.startProfileRuntime(profile.id);
      await expect(
        service.installLimaRuntime({ usePinnedOfficialRelease: true }),
      ).rejects.toThrow(/while a profile runtime is running/i);
      await service.stopProfileRuntime(profile.id);

      // 3. Concurrency guards: block concurrent installLimaRuntime, startProfileRuntime, and prepareLimaBaseVm (including win32 CI via explicit downloadUrl + expectedSha256)
      const pinnedLima = resolvePinnedLimaReleaseSpec(process.platform, process.arch);
      const explicitCrossPlatformUrl =
        'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-x86_64.tar.gz';
      const explicitCrossPlatformSha =
        'cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9';
      if (!pinnedLima) {
        await expect(
          service.installLimaRuntime({ usePinnedOfficialRelease: true }),
        ).rejects.toThrow(/No pinned official Lima release/i);
      }
      const effectiveInstallInput = pinnedLima
        ? { usePinnedOfficialRelease: true }
        : {
            downloadUrl: explicitCrossPlatformUrl,
            expectedSha256: explicitCrossPlatformSha,
          };

      holdInstallGate = true;
      const installEntered = new Promise<void>((resolve) => {
        notifyInstallEntered = resolve;
      });
      const inFlightInstall = service.installLimaRuntime(effectiveInstallInput);
      await installEntered;

      await expect(service.installLimaRuntime(effectiveInstallInput)).rejects.toThrow(
        /already in progress/i,
      );
      await expect(service.startProfileRuntime(profile.id)).rejects.toThrow(
        /Cannot start profile runtime while Lima installation is in progress/i,
      );
      await expect(service.prepareLimaBaseVm()).rejects.toThrow(
        /while Lima installation is in progress/i,
      );

      holdInstallGate = false;
      releaseInstallGate?.();
      const installRes = await inFlightInstall;
      expect(() => LimaInstallResultSchema.parse(installRes)).not.toThrow();
      expect(installRes.installed).toBe(true);
      expect(installRes.binaryPath).toBe(managedLimactlPath);
      expect(broadcastedReasons).toContain('lima-installed');
      expect(limaInstallCalls).toEqual([
        {
          workDir: path.join(dataDir, 'lima'),
          downloadUrl: pinnedLima ? undefined : explicitCrossPlatformUrl,
          expectedSha256: pinnedLima ? undefined : explicitCrossPlatformSha,
          usePinnedOfficialRelease: pinnedLima ? true : false,
        },
      ]);

      // 4. Managed <dataDir>/lima/bin/limactl reflected in getHostRuntimeCapabilities(), getLimaInstallInfo(), and prepareLimaBaseVm()
      const caps = await service.getHostRuntimeCapabilities();
      expect(caps.hasLimactl).toBe(true);
      expect(caps.limactlPath).toBe(managedLimactlPath);

      const limaInfo = await service.getLimaInstallInfo();
      expect(() => LimaInstallInfoSchema.parse(limaInfo)).not.toThrow();
      expect(limaInfo.installed).toBe(true);
      expect(limaInfo.binaryPath).toBe(managedLimactlPath);
      expect(limaInfo.pinnedVersion).toBe(PINNED_LIMA_VERSION);
      expect(limaInfo.baseVmName).toBe('claudedeck-base');

      const prepRes = await service.prepareLimaBaseVm({ installGuestPackages: true });
      expect(() => PrepareBaseVmResultSchema.parse(prepRes)).not.toThrow();
      expect(prepRes.ready).toBe(true);
      expect(prepRes.vmName).toBe('claudedeck-base');
      expect(broadcastedReasons).toContain('base-vm-prepared');

      // 5. Verify <dataDir>/lima/bin and <dataDir>/lima/share are accounted under 'user-data' and NEVER deleted by pruneCaches()
      const diagBefore = await service.getStorageDiagnostics();
      const userDataCat = diagBefore.categories.find((c) => c.id === 'user-data')!;
      expect(userDataCat.prunable).toBe(false);
      expect(userDataCat.logicalBytes).toBeGreaterThanOrEqual(4096 + 8192);

      await service.pruneCaches();
      expect(fs.existsSync(managedLimactlPath)).toBe(true);
      expect(fs.existsSync(managedGuestAgentPath)).toBe(true);
    } finally {
      await service.shutdown();
    }

    // 6. Verify getLimaInstallInfo catches inspectBaseVmStatus errors, preparingLimaBaseVm concurrency guard, stopBaseVmIfIdle before installLimaRuntime, and isShuttingDown guards
    const faultDataDir = makeWorkspaceTemp('svc-lima-fault-');
    let capturedPrepareInput: Partial<PrepareBaseVmInput> | undefined;
    let holdPrepareGate = false;
    let notifyPrepareEntered: (() => void) | null = null;
    let releasePrepareGate: (() => void) | null = null;
    let stopIdleShouldRejectOnce = false;
    const daemonCallOrder: string[] = [];
    const faultBroadcasts: string[] = [];
    let faultMihomoRunning = true;
    let faultMihomoApplyCalls = 0;
    let holdMihomoInstallGate = false;
    let notifyMihomoInstallEntered: (() => void) | null = null;
    let releaseMihomoInstallGate: (() => void) | null = null;

    const faultMihomo: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => faultMihomoRunning,
      async applyConfig() {
        faultMihomoApplyCalls += 1;
        faultMihomoRunning = true;
        return {
          running: true,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: '/tmp/mihomo.yaml',
          fallbackBridgePorts: [],
        };
      },
      async stop() {
        faultMihomoRunning = false;
      },
    };

    const faultRuntime: RuntimeDriverLike = {
      async start() {
        throw new Error('not used');
      },
      async stop(id) {
        return {
          profileId: id,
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
          bundleDir: null,
          startedAt: null,
        };
      },
      async openSurface() {
        throw new Error('not used');
      },
      getStatus() {
        return null;
      },
      async inspectBaseVmStatus() {
        throw new Error('Simulated limactl list failure');
      },
      async stopBaseVmIfIdle() {
        daemonCallOrder.push('stopBaseVmIfIdle');
        if (stopIdleShouldRejectOnce) {
          stopIdleShouldRejectOnce = false;
          throw new Error('Simulated hostagent stop error');
        }
        return true;
      },
      async prepareBaseVm(input) {
        capturedPrepareInput = input;
        if (holdPrepareGate) {
          notifyPrepareEntered?.();
          await new Promise<void>((resolve) => {
            releasePrepareGate = resolve;
          });
        }
        return {
          ready: true,
          vmName: 'claudedeck-base',
          vmStatus: 'running',
          guestPackagesReady: Boolean(input?.installGuestPackages),
          preparedAt: new Date().toISOString(),
          detail: 'Prepared via custom driver',
        };
      },
    };

    const explicitUrl =
      'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Linux-x86_64.tar.gz';
    const explicitSha =
      'cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9';

    const faultService = new DeckService({
      dataDir: faultDataDir,
      mihomoManager: faultMihomo,
      runtimeManager: faultRuntime,
      onStateBroadcast: (reason) => faultBroadcasts.push(reason),
      installMihomoFn: async (opts) => {
        if (holdMihomoInstallGate) {
          notifyMihomoInstallEntered?.();
          await new Promise<void>((resolve) => {
            releaseMihomoInstallGate = resolve;
          });
        }
        return {
          installed: true,
          binaryPath: path.join(opts.workDir, 'bin', 'mihomo'),
          sha256: opts.expectedSha256 ?? 'a'.repeat(64),
          bytesWritten: 1024,
          installedAt: new Date().toISOString(),
        };
      },
      installLimaFn: async (opts) => {
        daemonCallOrder.push('installLimaFn');
        return {
          installed: true,
          binaryPath: path.join(opts.workDir, 'bin', 'limactl'),
          installRootDir: path.resolve(opts.workDir),
          version: PINNED_LIMA_VERSION,
          sha256: opts.expectedSha256 ?? explicitSha,
          bytesWritten: 2048,
          installedAt: new Date().toISOString(),
        };
      },
    });
    try {
      const fallbackInfo = await faultService.getLimaInstallInfo();
      expect(fallbackInfo.baseVmName).toBe('claudedeck-base');
      expect(fallbackInfo.baseVmStatus).toBe('unavailable');

      // 6a. preparingLimaBaseVm concurrency guard: blocks duplicate prepareLimaBaseVm AND concurrent installLimaRuntime
      holdPrepareGate = true;
      const prepareEntered = new Promise<void>((resolve) => {
        notifyPrepareEntered = resolve;
      });
      const inFlightPrep = faultService.prepareLimaBaseVm();
      await prepareEntered;

      await expect(faultService.prepareLimaBaseVm()).rejects.toThrow(/already in progress/i);
      await expect(
        faultService.installLimaRuntime({
          downloadUrl: explicitUrl,
          expectedSha256: explicitSha,
        }),
      ).rejects.toThrow(/while Debian 13 base VM preparation is in progress/i);

      holdPrepareGate = false;
      releasePrepareGate?.();
      const delegatedPrep = await inFlightPrep;
      expect(capturedPrepareInput).toEqual({ installGuestPackages: true });
      expect(delegatedPrep.ready).toBe(true);
      expect(delegatedPrep.guestPackagesReady).toBe(true);
      expect(faultBroadcasts).toContain('base-vm-prepared');

      // 6b. stopBaseVmIfIdle runs BEFORE installLimaFn (and handles errors cleanly)
      daemonCallOrder.length = 0;
      await faultService.installLimaRuntime({
        downloadUrl: explicitUrl,
        expectedSha256: explicitSha,
      });
      expect(daemonCallOrder).toEqual(['stopBaseVmIfIdle', 'installLimaFn']);

      daemonCallOrder.length = 0;
      stopIdleShouldRejectOnce = true;
      await faultService.installLimaRuntime({
        downloadUrl: explicitUrl,
        expectedSha256: explicitSha,
      });
      expect(daemonCallOrder).toEqual(['stopBaseVmIfIdle', 'installLimaFn']);

      // 6c. Mid-flight shutdown suppresses post-await sidecar restart & state broadcasts, and blocks subsequent calls
      faultBroadcasts.length = 0;
      faultMihomoRunning = true;
      faultMihomoApplyCalls = 0;
      holdMihomoInstallGate = true;
      holdPrepareGate = true;

      const mihomoInstallEntered = new Promise<void>((resolve) => {
        notifyMihomoInstallEntered = resolve;
      });
      const shutdownPrepEntered = new Promise<void>((resolve) => {
        notifyPrepareEntered = resolve;
      });

      const inFlightMihomo = faultService.installMihomoBinary({
        downloadUrl:
          'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-linux-amd64-v1.19.10.gz',
        expectedSha256: 'c'.repeat(64),
      });
      const inFlightShutdownPrep = faultService.prepareLimaBaseVm();
      await Promise.all([mihomoInstallEntered, shutdownPrepEntered]);

      await faultService.shutdown();

      holdMihomoInstallGate = false;
      holdPrepareGate = false;
      releaseMihomoInstallGate?.();
      releasePrepareGate?.();
      await Promise.all([inFlightMihomo, inFlightShutdownPrep]);

      // Neither sidecar restart nor post-shutdown broadcasts should occur!
      expect(faultMihomoApplyCalls).toBe(0);
      expect(faultBroadcasts).toEqual([]);

      // Subsequent calls after shutdown reject immediately with shutting-down error
      await expect(
        faultService.installMihomoBinary({
          downloadUrl:
            'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-linux-amd64-v1.19.10.gz',
          expectedSha256: 'c'.repeat(64),
        }),
      ).rejects.toThrow(/shutting down/i);
      await expect(
        faultService.installLimaRuntime({
          downloadUrl: explicitUrl,
          expectedSha256: explicitSha,
        }),
      ).rejects.toThrow(/shutting down/i);
      await expect(faultService.prepareLimaBaseVm()).rejects.toThrow(/shutting down/i);
    } finally {
      await faultService.shutdown();
    }
  });

  it('orchestrates v0.2.0 deferred subscription auto-refresh, EgressDriftWatchdog circuit-breaker, clean-room handoffAccountSession, snapshots, and translation history export/cleanup', async () => {
    const dataDir = makeWorkspaceTemp('svc-v020-e2e-');
    const projDir = path.join(dataDir, 'projects', 'clean-repo');
    fs.mkdirSync(projDir, { recursive: true });
    fs.writeFileSync(path.join(projDir, 'README.md'), '# Clean Repo\n');

    let subFetchIdx = 0;
    const currentExitByPort = new Map<number, string>();
    const severedOrder: string[] = [];

    const mihomoStub: MihomoManagerLike = {
      findBinaryPath: () => '/usr/local/bin/mihomo-stub',
      isRunning: () => true,
      async applyConfig() {
        return {
          running: true,
          binaryPath: '/usr/local/bin/mihomo-stub',
          configPath: path.join(dataDir, 'mihomo.yaml'),
          fallbackBridgePorts: [],
        };
      },
      async closeActiveConnections(profileId?: string) {
        severedOrder.push(`mihomo-sever:${profileId ?? 'all'}`);
        return { closedCount: 2 };
      },
      async stop() {},
    };

    const service = new DeckService({
      dataDir,
      mihomoManager: mihomoStub,
      enableSubscriptionAutoRefresh: false,
      watchdogOptions: { autoStart: false },
      translationOptions: {
        allowHostAutoDiscovery: false,
        loadCoreModuleFn: async () => ({
          createTranslatorCore: () => ({
            clearCache: () => {},
            translateRichText: async (text: string) => ({
              text: `[ZH] ${text}`,
              translated: true,
              skipped: false,
              protectedCount: 0,
              detectedSourceLang: 'en',
              targetLang: 'zh-CN',
              provider: 'google-free',
              model: 'stub',
              latencyMs: 1,
              fromCache: false,
            }),
          }),
        }),
      },
      fetchSubscriptionFn: async () => {
        subFetchIdx += 1;
        if (subFetchIdx === 1) {
          return {
            body: [
              'socks5://u1:pass1@203.0.113.10:1080#US-West-Slot1',
              'socks5://u2:pass2@203.0.113.20:1080#US-West-Slot2',
            ].join('\n'),
            subscriptionUserinfoHeader: 'upload=1024; download=2048; total=104857600; expire=1893456000',
          };
        }
        // Airport rotates port 1080 -> 2080 on US-West-Slot1 while keeping slot name!
        return {
          body: [
            'socks5://u1:pass1-rot@203.0.113.10:2080#US-West-Slot1',
            'socks5://u2:pass2@203.0.113.20:1080#US-West-Slot2',
          ].join('\n'),
          subscriptionUserinfoHeader: 'upload=4096; download=8192; total=104857600; expire=1893456000',
        };
      },
      verifyExitFn: async ({ mixedPort }) => ({
        ok: true,
        exitIp: currentExitByPort.get(mixedPort) ?? `198.51.100.${mixedPort % 200}`,
        countryCode: 'US',
        countryName: 'United States',
        city: 'Los Angeles',
        asn: 'AS13335 Cloudflare',
        timezone: 'America/Los_Angeles',
        alignedLocale: null,
        alignedBrowserLang: null,
        latencyMs: 18,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const imported = await service.importProxyContent({
        sourceName: 'Airport Sub v020',
        kind: 'subscription-url',
        contentOrUrl: 'https://sub.example.net/v020',
        autoRefreshMinutes: 60,
      });
      const subSource = imported.sources[0]!;
      expect(subSource.autoRefreshMinutes).toBe(60);
      expect(subSource.subscriptionQuota?.totalBytes).toBe(104857600);

      const updatedPool = await service.updateProxySource({
        sourceId: subSource.id,
        autoRefreshMinutes: 360,
      });
      expect(updatedPool.sources[0]!.autoRefreshMinutes).toBe(360);

      const slot1Node = imported.nodes.find((n) => n.name === 'US-West-Slot1')!;
      const slot2Node = imported.nodes.find((n) => n.name === 'US-West-Slot2')!;

      const pPrimary = await service.createProfile({
        name: 'Primary-Work',
        group: 'Prod',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: slot1Node.id,
        expectedCountryCode: 'US',
        egressLockMode: 'strict-ip',
        fingerprintOverrides: { osPersona: 'linux' },
        initialMounts: [{ hostPath: projDir, guestAlias: 'clean-repo', readOnly: false }],
      });
      expect(pPrimary.proxy.egressLockMode).toBe('strict-ip');
      expect(pPrimary.fingerprint.osPersona).toBe('linux');

      const pStandby = await service.createProfile({
        name: 'Standby-Account',
        group: 'Prod',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: slot2Node.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });
      await service.updateClaudeAccountMeta({
        profileId: pStandby.id,
        email: 'standby@example.com',
        plan: 'Max 5x',
        desktopAuthorized: true,
        codeAuthorized: true,
        autoDispatch: true,
        priority: 10,
      });

      currentExitByPort.set(pPrimary.proxy.dedicatedMixedPort, '198.51.100.11');
      currentExitByPort.set(pStandby.proxy.dedicatedMixedPort, '198.51.100.22');
      await service.verifyProfileEgress(pPrimary.id);
      await service.verifyProfileEgress(pStandby.id);

      // Stopped-state snapshot create -> list -> restore -> delete
      const snapCreated = await service.manageProfileSnapshots({
        action: 'create',
        profileId: pPrimary.id,
        label: 'Before Run',
      });
      expect(snapCreated.snapshots).toHaveLength(1);
      const snapId = snapCreated.snapshots[0]!.snapshotId;
      const snapRestored = await service.manageProfileSnapshots({
        action: 'restore',
        profileId: pPrimary.id,
        snapshotId: snapId,
      });
      expect(snapRestored.activeAction).toBe('restore');
      const snapDeleted = await service.manageProfileSnapshots({
        action: 'delete',
        profileId: pPrimary.id,
        snapshotId: snapId,
      });
      expect(snapDeleted.snapshots).toHaveLength(0);

      // Start pPrimary and trigger deferred background refresh: slot1Node.id preserved & runtime NOT killed!
      await service.startProfileRuntime(pPrimary.id);
      const deferredRes = await service.refreshProxySource(subSource.id, {
        deferActiveSessions: true,
      });
      expect(deferredRes.preservedBindingsCount).toBeGreaterThanOrEqual(1);
      expect(deferredRes.deferredActiveProfileIds).toContain(pPrimary.id);
      expect((await service.getRuntimeStatus(pPrimary.id))?.status).toBe('running');

      // Rotate exit IP on pPrimary under strict-ip lock -> watchdog severs sockets BEFORE tearing down session!
      currentExitByPort.set(pPrimary.proxy.dedicatedMixedPort, '198.51.100.99');
      const wdAfterProbe = await service.manageEgressWatchdog({ action: 'probe-now' });
      expect(severedOrder[0]).toBe(`mihomo-sever:${pPrimary.id}`);
      expect(wdAfterProbe.totalSeveredCount).toBe(1);
      expect(wdAfterProbe.alerts[0]?.reason).toBe('ip-changed');
      expect((await service.getRuntimeStatus(pPrimary.id))?.status).toBe('stopped');

      // Telemetry signal + Clean-Room Session Handoff from pPrimary -> pStandby
      service.ingestAccountTelemetrySignal({
        profileId: pPrimary.id,
        email: 'primary@example.com',
        plan: 'Pro',
        fiveHourUsagePercent: 98,
        rateLimitedUntil: new Date(Date.now() + 3600_000).toISOString(),
        source: 'cdp-headers',
      });
      const handoff = await service.handoffAccountSession({
        sourceProfileId: pPrimary.id,
        strategy: 'balanced',
        contextSummary: 'Implement feature X with sk-ant-api03-secret1234567890 and primary@example.com',
        copyAuthorizedMounts: true,
        markSourceRateLimited: true,
        launchTargetSurface: 'claude-code',
      });
      expect(handoff.targetProfileId).toBe(pStandby.id);
      expect(handoff.copiedMountCount).toBe(1);
      expect(handoff.stagedPromptText).not.toContain('sk-ant-api03-secret1234567890');
      expect(handoff.stagedPromptText).not.toContain('primary@example.com');
      const standbyAfter = (await service.listProfiles()).find((p) => p.id === pStandby.id)!;
      expect(standbyAfter.claudeAccount.email).toBe('standby@example.com');
      expect(standbyAfter.fingerprint.machineId).not.toBe(pPrimary.fingerprint.machineId);

      // Export translation history & verify deleteProfile purges persisted translation file
      const stubProxyListener = net.createServer((sock) => {
        sock.destroy();
      });
      const ephemeralMixedPort = await new Promise<number>((resolve, reject) => {
        stubProxyListener.once('error', reject);
        stubProxyListener.listen(0, '127.0.0.1', () => {
          const addr = stubProxyListener.address();
          if (!addr || typeof addr === 'string') {
            reject(new Error('Expected TCP AddressInfo for stubProxyListener'));
            return;
          }
          resolve(addr.port);
        });
      });
      service.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === pPrimary.id);
        if (target) {
          target.proxy.dedicatedMixedPort = ephemeralMixedPort;
        }
      });
      try {
        await service.translateText({
          profileId: pPrimary.id,
          text: 'Hello world',
          direction: 'output',
          surface: 'manual',
          recordInStream: true,
        });
      } finally {
        await new Promise<void>((resolve) => stubProxyListener.close(() => resolve()));
      }
      const exported = await service.exportTranslationHistory({
        profileId: pPrimary.id,
        format: 'markdown',
      });
      expect(exported.content).toContain('Claude-VM');

      await service.stopProfileRuntime(pStandby.id);
      await service.deleteProfile(pPrimary.id);
      expect(
        fs.existsSync(path.join(dataDir, 'translations', `${pPrimary.id}.json`)),
      ).toBe(false);
    } finally {
      await service.shutdown();
    }
  });

  it('hardens deleteProxySource standby/frozen cleanup, updateProfile osPersona: null reset, clean-room handoff pre-mutation validation & scrubbing, and atomic 0o600 translation export jailing', async () => {
    const fakeHome = makeWorkspaceTemp('svc-hardening-home-');
    const dataDir = makeWorkspaceTemp('svc-hardening-data-');
    const exportSafeDir = makeWorkspaceTemp('svc-hardening-export-');
    const projDir = path.join(exportSafeDir, 'sample-repo');
    fs.mkdirSync(projDir, { recursive: true });

    let chosenExportPath: string | null = null;
    let subRound = 0;

    const service = new DeckService({
      dataDir,
      homeDir: fakeHome,
      mihomoManager: createStubMihomo(),
      enableSubscriptionAutoRefresh: false,
      watchdogOptions: { autoStart: false },
      translationOptions: {
        allowHostAutoDiscovery: false,
        loadCoreModuleFn: async () => ({
          createTranslatorCore: () => ({
            clearCache: () => {},
            translateRichText: async (text: string) => ({
              text: `[ZH] ${text}`,
              translated: true,
              skipped: false,
              protectedCount: 0,
              detectedSourceLang: 'en',
              targetLang: 'zh-CN',
              provider: 'google-free',
              model: 'stub',
              latencyMs: 1,
              fromCache: false,
            }),
          }),
        }),
      },
      saveFilePicker: async () => chosenExportPath,
      fetchSubscriptionFn: async () => {
        subRound += 1;
        return {
          body:
            subRound === 1
              ? 'socks5://u:p1@203.0.113.41:1080#Standby-Sub-Node\n'
              : 'socks5://u:p2@203.0.113.41:2080#Standby-Sub-Node\n',
          subscriptionUserinfoHeader: null,
        };
      },
      verifyExitFn: async () => ({
        ok: true,
        exitIp: '198.51.100.55',
        countryCode: 'US',
        countryName: 'United States',
        city: 'Seattle',
        asn: 'AS16509',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 12,
        checkedAt: new Date().toISOString(),
        error: null,
      }),
    });

    try {
      const primaryPool = await service.addManualProxy({
        name: 'Primary-US',
        protocol: 'socks5',
        server: '198.51.100.10',
        port: 1080,
        tls: false,
      });
      const primaryNode = primaryPool.nodes.find((n) => n.name === 'Primary-US')!;

      const subPool = await service.importProxyContent({
        sourceName: 'Standby Sub',
        kind: 'subscription-url',
        contentOrUrl: 'https://sub.example.net/standby',
      });
      const standbySource = subPool.sources.find((s) => s.name === 'Standby Sub')!;
      const standbyNode = subPool.nodes.find((n) => n.name === 'Standby-Sub-Node')!;

      // 1. Create profile with osPersona='windows' and standbyNodeIds=[standbyNode.id], then reset osPersona: null
      const pSource = await service.createProfile({
        name: 'Source-Hardened',
        group: 'Sec',
        tags: [],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: primaryNode.id,
        expectedCountryCode: 'US',
        enableSameTzFailover: true,
        standbyNodeIds: [standbyNode.id],
        fingerprintOverrides: { osPersona: 'windows' },
        initialMounts: [{ hostPath: projDir, guestAlias: 'sample-repo', readOnly: true }],
      });
      expect(pSource.fingerprint.osPersona).toBe('windows');
      expect(pSource.proxy.standbyNodeIds).toEqual([standbyNode.id]);

      const resetPersona = await service.updateProfile({
        id: pSource.id,
        osPersona: null,
      });
      expect(resetPersona.fingerprint.osPersona).toBeUndefined();

      // Start pSource, trigger deferred refresh on standbySource (populates deferredMihomoSyncProfiles & frozenActiveProfileNodes),
      // then delete standbySource -> must prune standbyNodeIds AND clear frozen/deferred maps!
      await service.startProfileRuntime(pSource.id);
      const refreshed = await service.refreshProxySource(standbySource.id, {
        deferActiveSessions: true,
      });
      expect(refreshed.deferredActiveProfileIds).toContain(pSource.id);

      await service.deleteProxySource(standbySource.id);
      const afterSourceDel = (await service.listProfiles()).find((p) => p.id === pSource.id)!;
      expect(afterSourceDel.proxy.standbyNodeIds).toEqual([]);
      await service.stopProfileRuntime(pSource.id);

      // 2. Clean-Room handoffAccountSession: pre-mutation validation when target has targetId=null or status='error'
      const pUnboundTarget = await service.createProfile({
        name: 'Unbound-Target',
        group: 'Sec',
        tags: [],
        notes: '',
        accentColor: '#ef4444',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: null,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      await expect(
        service.handoffAccountSession({
          sourceProfileId: pSource.id,
          targetProfileId: pUnboundTarget.id,
          contextSummary: 'Task context',
          copyAuthorizedMounts: true,
          markSourceRateLimited: true,
          launchTargetSurface: 'none',
        }),
      ).rejects.toThrow(/no proxy node or chain is bound/i);

      // Verify pSource was NOT mutated (fiveHourUsagePercent still 0, rateLimitedUntil still null)!
      const pSourceAfterRejected1 = (await service.listProfiles()).find((p) => p.id === pSource.id)!;
      expect(pSourceAfterRejected1.claudeAccount.fiveHourUsagePercent).toBe(0);
      expect(pSourceAfterRejected1.claudeAccount.rateLimitedUntil).toBeNull();
      expect(
        (await service.listProfiles()).find((p) => p.id === pUnboundTarget.id)!.authorizedMounts,
      ).toHaveLength(0);

      // Bind pUnboundTarget, mark its persisted status='error', and verify handoff rejects before mutating pSource!
      await service.updateProfile({
        id: pUnboundTarget.id,
        proxyMode: 'node',
        proxyTargetId: primaryNode.id,
      });
      service.store.mutate((draft) => {
        const tgt = draft.profiles.find((p) => p.id === pUnboundTarget.id)!;
        tgt.status = 'error';
        tgt.lastError = 'Simulated watchdog sever';
      });

      await expect(
        service.handoffAccountSession({
          sourceProfileId: pSource.id,
          targetProfileId: pUnboundTarget.id,
          contextSummary: 'Task context',
          copyAuthorizedMounts: true,
          markSourceRateLimited: true,
          launchTargetSurface: 'none',
        }),
      ).rejects.toThrow(/error state/i);

      const pSourceAfterRejected2 = (await service.listProfiles()).find((p) => p.id === pSource.id)!;
      expect(pSourceAfterRejected2.claudeAccount.fiveHourUsagePercent).toBe(0);

      // Healthy target: verify hardened scrubCleanRoomHandoffText strips backtick/bracket paths, fingerprint IDs, guest users, Bearer, JWT, and sessionKey
      const pHealthyTarget = await service.createProfile({
        name: 'Healthy-Target',
        group: 'Sec',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'preview-sandbox',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: primaryNode.id,
        expectedCountryCode: 'US',
        initialMounts: [],
      });

      const sampleJwt =
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      const dirtyPrompt = [
        'Inspect `/Users/alice/secret-project/src/index.ts` and [/home/devbox/.ssh/id_ed25519] and `C:/Users/charlie/AppData/Local/secret.json`.',
        `Host identifiers: machine=${pSource.fingerprint.machineId} uuid=${pSource.fingerprint.hardwareUuid} host=${pSource.fingerprint.hostname}`,
        `Guest users: ws=${pSource.fingerprint.guestUsers.workspaceUser} br=${pSource.fingerprint.guestUsers.browserUser}`,
        `Auth: Authorization: Bearer superSecretBearerToken987654 jwt=${sampleJwt} \`sessionKey=sk-session-cookie-999\` "sessionKey": "quoted-cookie-888"`,
      ].join('\n');

      const handoffOk = await service.handoffAccountSession({
        sourceProfileId: pSource.id,
        targetProfileId: pHealthyTarget.id,
        contextSummary: dirtyPrompt,
        copyAuthorizedMounts: true,
        markSourceRateLimited: true,
        launchTargetSurface: 'none',
      });

      expect(handoffOk.stagedPromptText).not.toContain('/Users/alice');
      expect(handoffOk.stagedPromptText).not.toContain('/home/devbox');
      expect(handoffOk.stagedPromptText).not.toContain('C:/Users/charlie');
      expect(handoffOk.stagedPromptText).not.toContain(pSource.fingerprint.machineId);
      expect(handoffOk.stagedPromptText).not.toContain(pSource.fingerprint.hardwareUuid);
      expect(handoffOk.stagedPromptText).not.toContain(pSource.fingerprint.hostname);
      expect(handoffOk.stagedPromptText).not.toContain(
        pSource.fingerprint.guestUsers.workspaceUser,
      );
      expect(handoffOk.stagedPromptText).not.toContain(pSource.fingerprint.guestUsers.browserUser);
      expect(handoffOk.stagedPromptText).not.toContain('superSecretBearerToken987654');
      expect(handoffOk.stagedPromptText).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
      expect(handoffOk.stagedPromptText).not.toContain('sk-session-cookie-999');
      expect(handoffOk.stagedPromptText).not.toContain('quoted-cookie-888');

      // 3. exportTranslationHistory: block ~/.ssh, ~/.gnupg, ~/.claude, and dataDir; atomic 0o600 write to safe destination
      const forbiddenDestinations = [
        path.join(fakeHome, '.ssh', 'authorized_keys'),
        path.join(fakeHome, '.gnupg', 'export.md'),
        path.join(fakeHome, '.claude', 'history.json'),
        path.join(dataDir, 'stolen-state.json'),
      ];
      for (const badDest of forbiddenDestinations) {
        chosenExportPath = badDest;
        await expect(
          service.exportTranslationHistory({
            profileId: pSource.id,
            format: 'markdown',
            saveToDisk: true,
          }),
        ).rejects.toThrow(/sensitive|Refusing to export/i);
        expect(fs.existsSync(badDest)).toBe(false);
      }

      const validExportFile = path.join(exportSafeDir, 'bilingual-export.md');
      chosenExportPath = validExportFile;
      const exportRes = await service.exportTranslationHistory({
        profileId: pSource.id,
        format: 'markdown',
        saveToDisk: true,
      });
      expect(exportRes.saved).toBe(true);
      expect(fs.existsSync(validExportFile)).toBe(true);
      if (process.platform !== 'win32') {
        expect(fs.statSync(validExportFile).mode & 0o777).toBe(0o600);
      }
      expect(
        fs.readdirSync(exportSafeDir).filter((name) => name.endsWith('.tmp')),
      ).toEqual([]);
    } finally {
      await service.shutdown();
    }
  });

  describe('Wave 2: Embedded Browser, Guest xdg-open Polling, OAuth Relay & Guest Terminal PTY', () => {
    class MockDeckEmbeddedView implements EmbeddedWebContentsViewLike {
      public readonly options: EmbeddedWebContentsViewConstructorOptions;
      public bounds: EmbeddedBrowserBounds = { x: 0, y: 0, width: 0, height: 0 };
      public visible = true;
      public cdpAttached = false;
      public destroyed = false;
      public loading = false;
      public title = '';
      public loadedUrls: string[] = [];
      public historyEntries: string[] = [];
      public historyIndex = -1;
      public readonly mainFrameToken = { frameId: crypto.randomUUID() };
      private readonly wcListeners = new Map<string, Array<(...args: unknown[]) => void>>();
      private readonly dbgListeners = new Map<string, Array<(...args: unknown[]) => void>>();
      public readonly webContents: EmbeddedWebContentsViewLike['webContents'];

      constructor(options: EmbeddedWebContentsViewConstructorOptions = {}) {
        this.options = options;

        const navigationHistory = {
          canGoBack: (): boolean => this.historyIndex > 0,
          canGoForward: (): boolean =>
            this.historyIndex >= 0 && this.historyIndex < this.historyEntries.length - 1,
          goBack: (): void => {
            if (this.historyIndex > 0) {
              this.historyIndex -= 1;
              this.emitWebContents('did-navigate', {}, this.historyEntries[this.historyIndex]!);
            }
          },
          goForward: (): void => {
            if (this.historyIndex < this.historyEntries.length - 1) {
              this.historyIndex += 1;
              this.emitWebContents('did-navigate', {}, this.historyEntries[this.historyIndex]!);
            }
          },
        };

        const debuggerMock = {
          isAttached: (): boolean => this.cdpAttached,
          attach: (): void => {
            this.cdpAttached = true;
          },
          detach: (): void => {
            if (!this.cdpAttached) {
              return;
            }
            this.cdpAttached = false;
            for (const fn of [...(this.dbgListeners.get('detach') ?? [])]) {
              fn({}, 'target_closed');
            }
          },
          sendCommand: async (method: string): Promise<unknown> => {
            if (method === 'Target.getTargetInfo') {
              return {
                targetInfo: {
                  targetId: `target-${this.mainFrameToken.frameId}`,
                  type: 'page',
                  browserContextId: 'ctx-embedded',
                },
              };
            }
            return {};
          },
          on: (event: string, listener: (...args: unknown[]) => void): unknown => {
            const list = this.dbgListeners.get(event) ?? [];
            list.push(listener);
            this.dbgListeners.set(event, list);
            return debuggerMock;
          },
          removeListener: (event: string, listener: (...args: unknown[]) => void): unknown => {
            const list = this.dbgListeners.get(event) ?? [];
            this.dbgListeners.set(
              event,
              list.filter((fn) => fn !== listener),
            );
            return debuggerMock;
          },
        };

        const wcMock: EmbeddedWebContentsViewLike['webContents'] = {
          mainFrame: this.mainFrameToken,
          navigationHistory,
          debugger: debuggerMock,
          setWebRTCIPHandlingPolicy: (): void => undefined,
          setWindowOpenHandler: (): void => undefined,
          on: (event: string, listener: (...args: unknown[]) => void): unknown => {
            const list = this.wcListeners.get(event) ?? [];
            list.push(listener);
            this.wcListeners.set(event, list);
            return wcMock;
          },
          once: (event: string, listener: (...args: unknown[]) => void): unknown => {
            const wrapper = (...args: unknown[]): void => {
              wcMock.removeListener?.(event, wrapper);
              listener(...args);
            };
            return wcMock.on(event, wrapper);
          },
          removeListener: (event: string, listener: (...args: unknown[]) => void): unknown => {
            const list = this.wcListeners.get(event) ?? [];
            this.wcListeners.set(
              event,
              list.filter((fn) => fn !== listener),
            );
            return wcMock;
          },
          isDestroyed: (): boolean => this.destroyed,
          isLoading: (): boolean => this.loading,
          isLoadingMainFrame: (): boolean => this.loading,
          getURL: (): string =>
            this.historyIndex >= 0 && this.historyEntries[this.historyIndex]
              ? this.historyEntries[this.historyIndex]!
              : (this.loadedUrls.at(-1) ?? ''),
          getTitle: (): string => this.title,
          loadURL: async (url: string): Promise<void> => {
            this.loadedUrls.push(url);
            if (url !== 'about:blank') {
              this.historyEntries = this.historyEntries.slice(0, this.historyIndex + 1);
              this.historyEntries.push(url);
              this.historyIndex = this.historyEntries.length - 1;
              this.emitWebContents('did-navigate', {}, url);
            }
          },
          reload: (): void => undefined,
          stop: (): void => {
            this.loading = false;
          },
          close: (): void => {
            this.destroyed = true;
            this.emitWebContents('destroyed');
          },
          destroy: (): void => {
            this.destroyed = true;
            this.emitWebContents('destroyed');
          },
        };

        this.webContents = wcMock;
      }

      public setBounds(bounds: EmbeddedBrowserBounds): void {
        this.bounds = { ...bounds };
      }

      public setVisible(visible: boolean): void {
        this.visible = visible;
      }

      public emitWebContents(event: string, ...args: unknown[]): void {
        for (const fn of [...(this.wcListeners.get(event) ?? [])]) {
          fn(...args);
        }
      }
    }

    function createEmbeddedBrowserHarness(params: {
      resolveDeckService: () => DeckService;
      onEmbeddedBrowserState?: (snap: EmbeddedBrowserStateSnapshot) => void;
      onWorkbenchNavigate?: (ev: WorkbenchNavigationEvent) => void;
    }) {
      const sessionInstances = new Map<string, IsolatedWindowSessionLike>();
      const closeAllConnectionsCalls: string[] = [];
      const createdViews: MockDeckEmbeddedView[] = [];
      const childViews: unknown[] = [];

      const hostWindow: HostBaseWindowLike = {
        isDestroyed: () => false,
        contentView: {
          get children() {
            return childViews;
          },
          addChildView(view: unknown) {
            if (!childViews.includes(view)) {
              childViews.push(view);
            }
          },
          removeChildView(view: unknown) {
            const idx = childViews.indexOf(view);
            if (idx >= 0) {
              childViews.splice(idx, 1);
            }
          },
        },
      };

      const electronRuntime: ElectronRuntimeLike = {
        app: {
          isPackaged: false,
          getName: () => 'Claude-VM',
        },
        BrowserWindow: class {
          public readonly id = 1;
          public readonly webContents = new MockDeckEmbeddedView().webContents;
          isDestroyed(): boolean {
            return false;
          }
          async loadURL(): Promise<void> {}
          setBounds(_b: Bounds): void {}
          show(): void {}
          close(): void {}
          destroy(): void {}
          on(): unknown {
            return this;
          }
        } as unknown as ElectronRuntimeLike['BrowserWindow'],
        session: {
          fromPartition(partition: string): IsolatedWindowSessionLike {
            const existing = sessionInstances.get(partition);
            if (existing) {
              return existing;
            }
            const ses: IsolatedWindowSessionLike = {
              async setProxy() {},
              setPermissionRequestHandler() {},
              setPermissionCheckHandler() {},
              getUserAgent() {
                return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.6998.44 Safari/537.36';
              },
              setUserAgent() {},
              webRequest: {
                onBeforeRequest() {},
              },
              async clearStorageData() {},
              async clearCache() {},
              async clearAuthCache() {},
              async clearHostResolverCache() {},
              async closeAllConnections() {
                closeAllConnectionsCalls.push(partition);
              },
              async clearCodeCaches() {},
            };
            sessionInstances.set(partition, ses);
            return ses;
          },
        },
        screen: {
          getPrimaryDisplay: () => ({ workArea: { x: 0, y: 0, width: 1920, height: 1080 } }),
        },
      };

      const isolatedWindowManager = new IsolatedWindowManager({
        preloadPath: '/app/dist-electron/preload/isolated-window.cjs',
        electronModule: electronRuntime,
      });

      const embeddedBrowserManager = new EmbeddedBrowserManager({
        isolatedWindowManager,
        hostWindowResolver: () => hostWindow,
        electronModule: electronRuntime,
        webContentsViewFactory: (opts) => {
          const view = new MockDeckEmbeddedView(opts);
          createdViews.push(view);
          return view;
        },
        ensureProfileEgressVerified: async (prof) =>
          params.resolveDeckService().ensureProfileReadyForEmbeddedBrowser(prof.id),
        onStateChanged: params.onEmbeddedBrowserState,
        onWorkbenchNavigate: params.onWorkbenchNavigate,
        onLoopbackOAuthCallback: (p) => params.resolveDeckService().relayLoopbackOAuthToGuest(p),
        onClaudeProtocolCallback: (p) => params.resolveDeckService().deliverClaudeProtocolToGuest(p),
      });

      return {
        isolatedWindowManager,
        embeddedBrowserManager,
        createdViews,
        childViews,
        closeAllConnectionsCalls,
      };
    }

    it('enforces fail-closed egress verification on manageEmbeddedBrowser, supports multi-tab delegation without blocking metadata actions, tracks activeSessionCount & watchdog, and closes embedded tabs on stopProfileRuntime', async () => {
      const dataDir = makeWorkspaceTemp('wave2-eb-');
      const stateSnapshots: EmbeddedBrowserStateSnapshot[] = [];
      let shouldFailEgress = false;
      let currentExitIp = '198.51.100.41';
      let geoIpProbes = 0;

      const svcRef: { current: DeckService | null } = { current: null };
      const harness = createEmbeddedBrowserHarness({
        resolveDeckService: () => svcRef.current!,
        onEmbeddedBrowserState: (snap) => stateSnapshots.push(snap),
      });

      const service = new DeckService({
        dataDir,
        mihomoManager: createStubMihomo(),
        isolatedWindowManager: harness.isolatedWindowManager,
        embeddedBrowserManager: harness.embeddedBrowserManager,
        onEmbeddedBrowserState: (snap) => stateSnapshots.push(snap),
        watchdogOptions: { autoStart: false },
        verifyExitFn: async () => {
          geoIpProbes += 1;
          if (shouldFailEgress) {
            return {
              ok: false,
              exitIp: null,
              countryCode: null,
              countryName: null,
              city: null,
              asn: null,
              timezone: null,
              alignedLocale: null,
              alignedBrowserLang: null,
              latencyMs: null,
              checkedAt: new Date().toISOString(),
              error: 'Simulated proxy upstream timeout',
            };
          }
          return {
            ok: true,
            exitIp: currentExitIp,
            countryCode: 'US',
            countryName: 'United States',
            city: 'Los Angeles',
            asn: 'AS15169',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 21,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        },
      });

      svcRef.current = service;

      try {
        const unbound = await service.createProfile({
          name: 'Unbound-Browser-Profile',
          group: 'Wave2',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: 'US',
          egressLockMode: 'strict-ip',
          initialMounts: [],
        });

        // 1. Metadata get-state and set-viewport do NOT block on GeoIP probes even on an unbound profile
        const initialSnap = await service.manageEmbeddedBrowser({
          action: 'get-state',
          profileId: unbound.id,
        });
        expect(initialSnap.tabs).toHaveLength(0);
        expect(geoIpProbes).toBe(0);

        // 2. Fail-closed: unbound profile cannot open an embedded browser tab
        await expect(
          service.manageEmbeddedBrowser({
            action: 'open-tab',
            profileId: unbound.id,
            url: 'https://claude.ai/',
            activate: true,
            fromGuestRedirect: false,
            redirectSource: 'manual',
          }),
        ).rejects.toThrow(/no bound proxy/i);

        const proxies = await service.addManualProxy({
          name: 'US-West-Node',
          protocol: 'socks5',
          server: '198.51.100.10',
          port: 1080,
          tls: false,
        });
        const nodeId = proxies.nodes[0]!.id;
        await service.updateProfile({
          id: unbound.id,
          proxyMode: 'node',
          proxyTargetId: nodeId,
        });

        // 3. Fail-closed: failed proxy egress check blocks tab creation
        shouldFailEgress = true;
        await expect(
          service.manageEmbeddedBrowser({
            action: 'open-tab',
            profileId: unbound.id,
            url: 'https://claude.ai/',
            activate: true,
            fromGuestRedirect: false,
            redirectSource: 'manual',
          }),
        ).rejects.toThrow(/Simulated proxy upstream timeout/i);
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(false);

        // 4. Healthy proxy egress -> open-tab & second tab + non-blocking set-viewport/activate-tab/mark-read
        shouldFailEgress = false;
        const probesBeforeHealthyOpen = geoIpProbes;
        const tab1Snap = await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: unbound.id,
          url: 'https://claude.ai/chats',
          activate: true,
          fromGuestRedirect: false,
          redirectSource: 'manual',
        });
        expect(tab1Snap.tabs).toHaveLength(1);
        expect(tab1Snap.appliedTz).toBe('America/Los_Angeles');
        expect(tab1Snap.cdpOverridesApplied).toBe(true);
        expect(geoIpProbes).toBe(probesBeforeHealthyOpen + 1);

        const verifiedUnbound = (await service.listProfiles()).find((p) => p.id === unbound.id)!;
        const tab2Snap = await harness.embeddedBrowserManager.openGuestRedirectUrl(
          verifiedUnbound,
          {
            url: 'https://docs.anthropic.com/',
            source: 'xdg-open',
          },
        );
        expect(tab2Snap.tabs).toHaveLength(2);
        expect(tab2Snap.unreadRedirectCount).toBe(1);
        // Fresh verified egress was reused without another network GeoIP probe!
        expect(geoIpProbes).toBe(probesBeforeHealthyOpen + 1);

        const [tab1Id, tab2Id] = tab2Snap.tabs.map((t) => t.tabId);
        await service.manageEmbeddedBrowser({
          action: 'set-viewport',
          profileId: unbound.id,
          visible: true,
          bounds: { x: 260, y: 80, width: 1024, height: 720 },
        });
        const activatedSnap = await service.manageEmbeddedBrowser({
          action: 'activate-tab',
          profileId: unbound.id,
          tabId: tab1Id!,
        });
        expect(activatedSnap.activeTabId).toBe(tab1Id);
        const markedReadSnap = await service.manageEmbeddedBrowser({
          action: 'mark-read',
          profileId: unbound.id,
        });
        expect(markedReadSnap.unreadRedirectCount).toBe(0);
        expect(geoIpProbes).toBe(probesBeforeHealthyOpen + 1);

        // 5. listProfiles() counts embedded browser session; start & stop VM runtime unifies lifecycle and closes embedded browser tabs!
        const listedWithTabsOnly = (await service.listProfiles()).find((p) => p.id === unbound.id)!;
        expect(listedWithTabsOnly.claudeAccount.activeSessionCount).toBe(1);

        await service.startProfileRuntime(unbound.id);
        const listedWithRuntimeAndTabs = (await service.listProfiles()).find(
          (p) => p.id === unbound.id,
        )!;
        expect(listedWithRuntimeAndTabs.claudeAccount.activeSessionCount).toBe(2);

        await service.stopProfileRuntime(unbound.id);
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(false);
        const afterStopSnap = await service.manageEmbeddedBrowser({
          action: 'get-state',
          profileId: unbound.id,
        });
        expect(afterStopSnap.tabs).toHaveLength(0);
        expect(tab1Id).toBeTruthy();
        expect(tab2Id).toBeTruthy();

        // 6. Re-open tab -> Watchdog monitors profile with open embedded tabs and drift sever closes tabs!
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: unbound.id,
          url: 'https://claude.ai/chats',
        });
        const watchdogBefore = await service.manageEgressWatchdog({ action: 'status' });
        expect(watchdogBefore.monitoredProfileIds).toContain(unbound.id);

        currentExitIp = '203.0.113.99';
        const watchdogAfterDrift = await service.manageEgressWatchdog({ action: 'probe-now' });
        expect(watchdogAfterDrift.totalSeveredCount).toBe(1);
        expect(harness.closeAllConnectionsCalls).toContain(`persist:claudedeck-p-${unbound.id}`);
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(false);
        expect(stateSnapshots.at(-1)?.tabs).toHaveLength(0);

        // 7. Re-open via navigate(goto) with 0 tabs -> quick reset ALSO closes embedded tabs & emits empty snapshot, and stale egress on navigate(goto/reload) enforces fail-closed re-verification
        const reopenedViaNavigate = await service.manageEmbeddedBrowser({
          action: 'navigate',
          profileId: unbound.id,
          navAction: 'goto',
          url: 'https://claude.ai/new',
        });
        expect(reopenedViaNavigate.tabs).toHaveLength(1);
        const existingTabId = reopenedViaNavigate.tabs[0]!.tabId;

        // Expire cached egress freshness (> 5 minutes old) while tab is ALREADY open and verify both goto and reload enforce ensureProfileReadyForEmbeddedBrowser
        const expireCachedEgress = (): void => {
          service.store.mutate((draft) => {
            const p = draft.profiles.find((item) => item.id === unbound.id);
            if (p) {
              p.geo.lastVerifiedAt = new Date(Date.now() - 10 * 60 * 1000).toISOString();
            }
          });
        };

        expireCachedEgress();
        shouldFailEgress = true;
        await expect(
          service.manageEmbeddedBrowser({
            action: 'navigate',
            profileId: unbound.id,
            tabId: existingTabId,
            navAction: 'goto',
            url: 'https://docs.anthropic.com/',
          }),
        ).rejects.toThrow(/Simulated proxy upstream timeout/i);

        // Re-open healthy tab, expire egress again, and verify navigate(reload) also enforces fail-closed egress verification
        shouldFailEgress = false;
        const reopenedForReload = await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: unbound.id,
          url: 'https://claude.ai/chats',
          activate: true,
          fromGuestRedirect: false,
          redirectSource: 'manual',
        });
        const reloadTabId = reopenedForReload.tabs[0]!.tabId;

        expireCachedEgress();
        const probesBeforeHealthyReload = geoIpProbes;
        const afterReloadVerify = await service.manageEmbeddedBrowser({
          action: 'navigate',
          profileId: unbound.id,
          tabId: reloadTabId,
          navAction: 'reload',
        });
        expect(geoIpProbes).toBe(probesBeforeHealthyReload + 1);
        expect(afterReloadVerify.tabs).toHaveLength(1);

        expireCachedEgress();
        shouldFailEgress = true;
        await expect(
          service.manageEmbeddedBrowser({
            action: 'navigate',
            profileId: unbound.id,
            tabId: reloadTabId,
            navAction: 'reload',
          }),
        ).rejects.toThrow(/Simulated proxy upstream timeout/i);
        shouldFailEgress = false;

        // Open tab again and verify Quick identity reset closes embedded browser tabs and emits an empty state snapshot
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: unbound.id,
          url: 'https://claude.ai/chats',
          activate: true,
          fromGuestRedirect: false,
          redirectSource: 'manual',
        });
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(true);
        stateSnapshots.length = 0;
        await service.resetProfileIdentity(unbound.id, 'quick');
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(false);
        expect(stateSnapshots.length).toBeGreaterThanOrEqual(1);
        expect(stateSnapshots.at(-1)?.tabs).toEqual([]);

        // Full identity reset also closes embedded browser tabs
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: unbound.id,
          url: 'https://claude.ai/',
          activate: true,
          fromGuestRedirect: false,
          redirectSource: 'manual',
        });
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(true);
        await service.resetProfileIdentity(unbound.id, 'full');
        expect(harness.embeddedBrowserManager.hasOpenTabs(unbound.id)).toBe(false);
      } finally {
        await service.shutdown();
      }
    });

    it('polls guest xdg-open events into EmbeddedBrowserManager, emits onWorkbenchNavigate(browser), filters stale pre-boot URLs & duplicates, and throttles stream polling', async () => {
      const dataDir = makeWorkspaceTemp('wave2-xdg-');
      const workbenchEvents: WorkbenchNavigationEvent[] = [];
      let queuedOpenUrlEvents: GuestOpenUrlEvent[] = [];
      let nextOffset = 0;
      let streamPollCount = 0;
      const runningProfiles = new Set<string>();

      const stubRuntime: RuntimeDriverLike = {
        async start(profile) {
          runningProfiles.add(profile.id);
          return {
            profileId: profile.id,
            status: 'running',
            runtimeMode: profile.runtimeMode,
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: 'claudedeck-base',
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {
              TZ: 'America/Los_Angeles',
              LANG: 'en_US.UTF-8',
            },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profile.id),
            startedAt: new Date().toISOString(),
          };
        },
        async stop(profileId) {
          runningProfiles.delete(profileId);
          return {
            profileId,
            status: 'stopped',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: null,
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: '',
            startedAt: null,
          };
        },
        async openSurface(profileId) {
          return this.getStatus(profileId)!;
        },
        getStatus(profileId) {
          if (!runningProfiles.has(profileId)) {
            return null;
          }
          return {
            profileId,
            status: 'running',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: 'claudedeck-base',
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {
              TZ: 'America/Los_Angeles',
              LANG: 'en_US.UTF-8',
            },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profileId),
            startedAt: new Date().toISOString(),
          };
        },
        async pollGuestOpenUrlEvents(_profile, fromByteOffset = 0) {
          const batch = queuedOpenUrlEvents;
          queuedOpenUrlEvents = [];
          nextOffset = fromByteOffset + batch.length * 120;
          return {
            events: batch,
            nextByteOffset: nextOffset,
          };
        },
        async pollGuestClaudeStreamEvents() {
          streamPollCount += 1;
          return { events: [], nextByteOffset: 0 };
        },
      };

      const svcRef: { current: DeckService | null } = { current: null };
      const harness = createEmbeddedBrowserHarness({
        resolveDeckService: () => svcRef.current!,
        onWorkbenchNavigate: (ev) => workbenchEvents.push(ev),
      });

      const service = new DeckService({
        dataDir,
        mihomoManager: createStubMihomo(),
        runtimeManager: stubRuntime,
        isolatedWindowManager: harness.isolatedWindowManager,
        embeddedBrowserManager: harness.embeddedBrowserManager,
        onWorkbenchNavigate: (ev) => workbenchEvents.push(ev),
        enableLegacyStreamPoll: true,
        watchdogOptions: { autoStart: false },
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.52',
          countryCode: 'US',
          countryName: 'United States',
          city: 'Seattle',
          asn: 'AS16509',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 18,
          checkedAt: new Date().toISOString(),
          error: null,
        }),
      });

      svcRef.current = service;

      try {
        const proxies = await service.addManualProxy({
          name: 'Seattle-Socks',
          protocol: 'socks5',
          server: '198.51.100.52',
          port: 1080,
          tls: false,
        });
        const profile = await service.createProfile({
          name: 'Guest-XdgOpen-Profile',
          group: 'Wave2',
          tags: [],
          notes: '',
          accentColor: '#10b981',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: proxies.nodes[0]!.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        await service.verifyProfileEgress(profile.id);
        await service.startProfileRuntime(profile.id);

        const baseNow = Date.now();
        queuedOpenUrlEvents = [
          {
            id: 'stale-preboot-1',
            url: 'https://claude.ai/oauth/stale-from-yesterday',
            source: 'claude-desktop',
            createdAt: new Date(baseNow - 60_000).toISOString(),
          },
          {
            id: 'fresh-code-login-1',
            url: 'https://claude.ai/oauth/authorize?client_id=claude-code&state=s1',
            source: 'claude-code',
            createdAt: new Date(baseNow + 100).toISOString(),
          },
          {
            id: 'fresh-code-login-1',
            url: 'https://claude.ai/oauth/authorize?client_id=claude-code&state=s1',
            source: 'claude-code',
            createdAt: new Date(baseNow + 100).toISOString(),
          },
        ];

        await service.pollActiveGuestRuntimesOnce(baseNow);

        // Stale pre-boot event and duplicate ID must be skipped; only fresh-code-login-1 opens a tab!
        const browserSnap = await service.manageEmbeddedBrowser({
          action: 'get-state',
          profileId: profile.id,
        });
        expect(browserSnap.tabs).toHaveLength(1);
        expect(browserSnap.tabs[0]!.url).toBe(
          'https://claude.ai/oauth/authorize?client_id=claude-code&state=s1',
        );
        expect(browserSnap.tabs[0]!.redirectSource).toBe('claude-code');
        expect(browserSnap.tabs[0]!.unreadRedirect).toBe(true);

        expect(workbenchEvents).toHaveLength(1);
        expect(workbenchEvents[0]).toMatchObject({
          profileId: profile.id,
          targetView: 'browser',
          reason: 'guest-open-url',
          url: 'https://claude.ai/oauth/authorize',
          source: 'claude-code',
          tabId: browserSnap.tabs[0]!.tabId,
        });
        expect(JSON.stringify(workbenchEvents)).not.toContain('state=s1');
        expect(streamPollCount).toBe(1);

        // Second tick 750ms later polls xdg-open immediately while throttling pollGuestClaudeStreamEvents (< 1500ms)
        queuedOpenUrlEvents = [
          {
            id: 'fresh-desktop-2',
            url: 'https://claude.ai/login?returnTo=desktop',
            source: 'claude-desktop',
            createdAt: new Date(baseNow + 750).toISOString(),
          },
        ];
        await service.pollActiveGuestRuntimesOnce(baseNow + 750);
        expect(streamPollCount).toBe(1);
        expect(workbenchEvents).toHaveLength(2);
        expect(workbenchEvents[1]!.source).toBe('claude-desktop');

        // Tick at +1600ms runs stream poll again
        await service.pollActiveGuestRuntimesOnce(baseNow + 1_600);
        expect(streamPollCount).toBe(2);
      } finally {
        await service.shutdown();
      }
    });

    it('relays loopback HTTP and claude:// OAuth callbacks to Guest VM, emits targetView claude-code vs claude-desktop, and refreshes guest auth telemetry', async () => {
      const dataDir = makeWorkspaceTemp('wave2-oauth-');
      const workbenchEvents: WorkbenchNavigationEvent[] = [];
      const loopbackCalls: string[] = [];
      const protocolCalls: string[] = [];
      let nextDeliverProtocolOnLoopback = false;
      let authTelemetryState = {
        desktopAuthorized: false,
        codeAuthorized: false,
        email: 'authed-operator@example.com',
        plan: 'Max 20x',
      };

      const stubRuntime: RuntimeDriverLike = {
        async start(profile) {
          return {
            profileId: profile.id,
            status: 'running',
            runtimeMode: profile.runtimeMode,
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: 'claudedeck-base',
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/New_York', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profile.id),
            startedAt: new Date().toISOString(),
          };
        },
        async stop(profileId) {
          return {
            profileId,
            status: 'stopped',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: null,
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: '',
            startedAt: null,
          };
        },
        async openSurface(profileId) {
          return this.getStatus(profileId)!;
        },
        getStatus(profileId) {
          return {
            profileId,
            status: 'running',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            vncAuthPassword: null,
            limaVmName: 'claudedeck-base',
            claudeCodeLaunchCmd: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/New_York', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profileId),
            startedAt: new Date().toISOString(),
          };
        },
        async relayGuestLoopbackOAuthCallback(_profile, input) {
          loopbackCalls.push(input.url);
          return {
            ok: true,
            statusCode: 200,
            contentType: 'text/html',
            bodyPreview: 'Login succeeded',
            redirectLocation: nextDeliverProtocolOnLoopback
              ? 'claude://anthropic.claude/oauth?code=desktop123'
              : null,
            rewrittenUrl: input.url.replace('localhost', '127.0.0.1'),
            deliveredClaudeProtocol: nextDeliverProtocolOnLoopback,
            detail: 'Relayed loopback OAuth callback to guest.',
          };
        },
        async deliverGuestClaudeProtocolUrl(_profile, claudeUrl) {
          protocolCalls.push(claudeUrl);
          return {
            ok: true,
            detail: 'Delivered claude:// callback to guest Claude Desktop.',
          };
        },
        async probeGuestClaudeAuthTelemetry() {
          return authTelemetryState;
        },
      };

      const svcRef: { current: DeckService | null } = { current: null };
      const harness = createEmbeddedBrowserHarness({
        resolveDeckService: () => svcRef.current!,
        onWorkbenchNavigate: (ev) => workbenchEvents.push(ev),
      });

      const service = new DeckService({
        dataDir,
        mihomoManager: createStubMihomo(),
        runtimeManager: stubRuntime,
        isolatedWindowManager: harness.isolatedWindowManager,
        embeddedBrowserManager: harness.embeddedBrowserManager,
        onWorkbenchNavigate: (ev) => workbenchEvents.push(ev),
        watchdogOptions: { autoStart: false },
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.88',
          countryCode: 'US',
          countryName: 'United States',
          city: 'New York',
          asn: 'AS15169',
          timezone: 'America/New_York',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 14,
          checkedAt: new Date().toISOString(),
          error: null,
        }),
      });

      svcRef.current = service;

      try {
        const proxies = await service.addManualProxy({
          name: 'NY-Socks',
          protocol: 'socks5',
          server: '198.51.100.88',
          port: 1080,
          tls: false,
        });
        const profile = await service.createProfile({
          name: 'OAuth-Relay-Profile',
          group: 'Wave2',
          tags: [],
          notes: '',
          accentColor: '#f59e0b',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: proxies.nodes[0]!.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        // 1. Open tab from claude-code redirect, then intercept http://localhost:54545/callback -> navigates back to 'claude-code'
        const verifiedForCode = (await service.listProfiles()).find((p) => p.id === profile.id)!;
        const codeTabSnap = await harness.embeddedBrowserManager.openGuestRedirectUrl(
          verifiedForCode,
          {
            url: 'https://claude.ai/oauth/authorize?client=code',
            source: 'claude-code',
          },
        );
        workbenchEvents.length = 0;
        const codeView = harness.createdViews[0]!;
        let preventedCode = false;
        codeView.emitWebContents(
          'will-redirect',
          {
            preventDefault: () => {
              preventedCode = true;
            },
          },
          'http://localhost:54545/callback?code=code_abc&state=st_1',
          false,
          true,
        );
        await harness.embeddedBrowserManager.flushPendingOperations();

        expect(preventedCode).toBe(true);
        expect(loopbackCalls).toEqual([
          'http://localhost:54545/callback?code=code_abc&state=st_1',
        ]);
        expect(workbenchEvents).toHaveLength(1);
        expect(workbenchEvents[0]).toMatchObject({
          profileId: profile.id,
          targetView: 'claude-code',
          reason: 'oauth-callback-complete',
          tabId: codeTabSnap.tabs[0]!.tabId,
          source: 'claude-code',
        });

        // 2. Loopback callback that chains claude:// redirect (deliveredClaudeProtocol: true) -> navigates to 'claude-desktop'
        nextDeliverProtocolOnLoopback = true;
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: profile.id,
          url: 'http://127.0.0.1:43123/oauth/callback?code=desk_loop_1',
          activate: true,
          fromGuestRedirect: true,
          redirectSource: 'claude-desktop',
        });
        expect(workbenchEvents).toHaveLength(2);
        expect(workbenchEvents[1]).toMatchObject({
          profileId: profile.id,
          targetView: 'claude-desktop',
          reason: 'oauth-callback-complete',
        });

        // 3. Direct claude:// protocol deep-link callback from trusted IdP tab -> delivers to guest Claude Desktop & navigates to 'claude-desktop'
        authTelemetryState = {
          desktopAuthorized: true,
          codeAuthorized: true,
          email: 'authed-operator@example.com',
          plan: 'Max 20x',
        };
        let preventedProto = false;
        codeView.emitWebContents(
          'will-navigate',
          {
            preventDefault: () => {
              preventedProto = true;
            },
          },
          'claude://anthropic.claude/auth-callback?code=direct_proto_99',
        );
        await harness.embeddedBrowserManager.flushPendingOperations();

        expect(preventedProto).toBe(true);
        expect(protocolCalls).toEqual([
          'claude://anthropic.claude/auth-callback?code=direct_proto_99',
        ]);
        expect(workbenchEvents).toHaveLength(3);
        expect(workbenchEvents[2]).toMatchObject({
          profileId: profile.id,
          targetView: 'claude-desktop',
          reason: 'oauth-callback-complete',
          source: 'claude-protocol',
        });

        // Verify post-OAuth guest auth telemetry probe updates desktopAuthorized & codeAuthorized
        await service.probeSingleGuestAuthTelemetry(profile.id);
        const refreshedProfile = (await service.listProfiles()).find((p) => p.id === profile.id)!;
        expect(refreshedProfile.claudeAccount.desktopAuthorized).toBe(true);
        expect(refreshedProfile.claudeAccount.codeAuthorized).toBe(true);
        expect(refreshedProfile.claudeAccount.email).toBe('authed-operator@example.com');

        // 4. Verify redactErrorForState scrubs query & fragment OAuth secrets (?code=, &state=, &session_id=, &ticket=, #access_token=)
        const originalRelayFn = stubRuntime.relayGuestLoopbackOAuthCallback!;
        stubRuntime.relayGuestLoopbackOAuthCallback = async () => {
          throw new Error(
            'Relay failed for http://localhost:54545/cb?code=secret_code_111&oauth_state=st_222&session_id=sess_333&sso_ticket=tkt_444#access_token=frag_555&api_key=key_666',
          );
        };
        const redactedErrRes = await service.relayLoopbackOAuthToGuest({
          profileId: profile.id,
          url: 'http://localhost:54545/cb?code=secret_code_111',
          source: 'claude-code',
        });
        stubRuntime.relayGuestLoopbackOAuthCallback = originalRelayFn;
        expect(redactedErrRes.ok).toBe(false);
        expect(redactedErrRes.error).not.toContain('secret_code_111');
        expect(redactedErrRes.error).not.toContain('st_222');
        expect(redactedErrRes.error).not.toContain('sess_333');
        expect(redactedErrRes.error).not.toContain('tkt_444');
        expect(redactedErrRes.error).not.toContain('frag_555');
        expect(redactedErrRes.error).not.toContain('key_666');
        expect(redactedErrRes.error).toContain('?code=[REDACTED]');
        expect(redactedErrRes.error).toContain('&oauth_state=[REDACTED]');
        expect(redactedErrRes.error).toContain('&session_id=[REDACTED]');
        expect(redactedErrRes.error).toContain('&sso_ticket=[REDACTED]');
        expect(redactedErrRes.error).toContain('#access_token=[REDACTED]');
        expect(redactedErrRes.error).toContain('&api_key=[REDACTED]');
      } finally {
        await service.shutdown();
      }
    });

    it('manages Guest Terminal PTY sessions end-to-end (status -> open -> write -> resize -> onGuestTerminalEvent -> close)', async () => {
      const dataDir = makeWorkspaceTemp('wave2-pty-');
      const terminalEvents: GuestTerminalOutputEvent[] = [];
      const writtenBuffers: string[] = [];
      const resizeCalls: Array<{ cols: number; rows: number }> = [];
      let triggerPtyExit: ((code: number | null) => void) | null = null;

      const svcRef: { current: DeckService | null } = { current: null };
      const runtimeManager = new ProfileRuntimeManager({
        workRootDir: dataDir,
        verifyEgress: (p) => svcRef.current!.verifyProfileEgress(p.id),
        autoExecLima: false,
        ptySpawner: async (ctx) => {
          triggerPtyExit = ctx.onExit;
          ctx.onStdout(`${ctx.workspaceUser ?? 'guest'}@debian:~$ `);
          return {
            writeInput(buf) {
              const text = buf.toString('utf8');
              writtenBuffers.push(text);
              ctx.onStdout(`echo:${text}`);
            },
            resize(cols, rows) {
              resizeCalls.push({ cols, rows });
            },
            close() {
              ctx.onExit(0);
            },
          };
        },
      });

      const service = new DeckService({
        dataDir,
        mihomoManager: createStubMihomo(),
        runtimeManager,
        onGuestTerminalEvent: (ev) => terminalEvents.push(ev),
        watchdogOptions: { autoStart: false },
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.77',
          countryCode: 'US',
          countryName: 'United States',
          city: 'San Jose',
          asn: 'AS7922',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 16,
          checkedAt: new Date().toISOString(),
          error: null,
        }),
      });

      svcRef.current = service;

      try {
        const proxies = await service.addManualProxy({
          name: 'SJ-Socks',
          protocol: 'socks5',
          server: '198.51.100.77',
          port: 1080,
          tls: false,
        });
        const profile = await service.createProfile({
          name: 'Guest-PTY-Profile',
          group: 'Wave2',
          tags: [],
          notes: '',
          accentColor: '#3b82f6',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: proxies.nodes[0]!.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        // 1. While runtime is stopped: status returns idle snapshot (100x28), and open rejects fail-closed
        const idleStatus = await service.manageGuestTerminal({
          action: 'status',
          profileId: profile.id,
        });
        expect(idleStatus).toEqual({
          profileId: profile.id,
          sessionId: null,
          running: false,
          cols: 100,
          rows: 28,
          workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
          bufferedOutput: '',
        });

        await expect(
          service.manageGuestTerminal({
            action: 'open',
            profileId: profile.id,
            cols: 120,
            rows: 36,
          }),
        ).rejects.toThrow(/runtime is not running/i);

        // 2. Start runtime -> open PTY -> receives prompt data event with matching sessionId
        await service.startProfileRuntime(profile.id);
        const opened = await service.manageGuestTerminal({
          action: 'open',
          profileId: profile.id,
          cols: 132,
          rows: 40,
        });
        expect(opened.running).toBe(true);
        expect(opened.sessionId).toMatch(/^pty-/);
        expect(opened.cols).toBe(132);
        expect(opened.rows).toBe(40);
        expect(opened.bufferedOutput).toContain('@debian:~$ ');

        expect(terminalEvents.length).toBeGreaterThanOrEqual(1);
        expect(terminalEvents[0]).toEqual({
          profileId: profile.id,
          sessionId: opened.sessionId!,
          kind: 'data',
          data: `${profile.fingerprint.guestUsers.workspaceUser}@debian:~$ `,
        });

        // 3. Write input & resize PTY
        const afterWrite = await service.manageGuestTerminal({
          action: 'write',
          profileId: profile.id,
          sessionId: opened.sessionId!,
          data: 'claude --version\n',
        });
        expect(afterWrite.running).toBe(true);
        expect(writtenBuffers).toEqual(['claude --version\n']);
        expect(terminalEvents.at(-1)).toEqual({
          profileId: profile.id,
          sessionId: opened.sessionId!,
          kind: 'data',
          data: 'echo:claude --version\n',
        });

        const afterResize = await service.manageGuestTerminal({
          action: 'resize',
          profileId: profile.id,
          sessionId: opened.sessionId!,
          cols: 160,
          rows: 48,
        });
        expect(afterResize.cols).toBe(160);
        expect(afterResize.rows).toBe(48);
        expect(resizeCalls).toEqual([{ cols: 160, rows: 48 }]);

        // 4. Close PTY -> emits exit event & returns running: false
        const closed = await service.manageGuestTerminal({
          action: 'close',
          profileId: profile.id,
          sessionId: opened.sessionId!,
        });
        expect(closed.running).toBe(false);
        expect(closed.sessionId).toBeNull();
        expect(
          terminalEvents.some(
            (ev) =>
              ev.profileId === profile.id &&
              ev.sessionId === opened.sessionId &&
              ev.kind === 'exit' &&
              ev.exitCode === 0,
          ),
        ).toBe(true);
        expect(triggerPtyExit).not.toBeNull();
      } finally {
        await service.shutdown();
      }
    });

    it('hardens C-1 shutdown ordering + bounded timeouts + syncMihomo guard, H-3 watcher dedup/2MiB rotation/fail-closed teardown, and MEDIUM-4 OAuth bodyPreview + /home redaction', async () => {
      // 1. awaitBoundedShutdownPromise awaits in-flight shutdown and enforces 10s safety bound
      let fastResolved = false;
      await awaitBoundedShutdownPromise(
        new Promise<void>((resolve) => {
          setTimeout(() => {
            fastResolved = true;
            resolve();
          }, 10);
        }),
        10_000,
      );
      expect(fastResolved).toBe(true);

      vi.useFakeTimers();
      try {
        let safetyCompleted = false;
        const neverPromise = new Promise<void>(() => {});
        const bounded = awaitBoundedShutdownPromise(neverPromise, 10_000).then(() => {
          safetyCompleted = true;
        });
        await vi.advanceTimersByTimeAsync(5_000);
        expect(safetyCompleted).toBe(false);
        await vi.advanceTimersByTimeAsync(5_000);
        await bounded;
        expect(safetyCompleted).toBe(true);
      } finally {
        vi.useRealTimers();
      }

      // 2. DeckService H-3 (watcher dedup, 2 MiB rotation cursor reset, fail-closed teardowns), MEDIUM-4 (OAuth bodyPreview scrub + /home redaction), and C-1 (shutdown guard & bounded closeAll + immediate mihomo.shutdown)
      const dataDir = makeWorkspaceTemp('v020-hardening-');
      const runningIds = new Set<string>();
      let pollOpenUrlCalls = 0;
      let watcherDisposeCount = 0;
      let activeWatcherOnEvent:
        | ((ev: GuestOpenUrlEvent, nextByteOffset: number) => void)
        | null = null;
      let unexpectedRuntimeExitCb: ((profileId: string, reason: string) => void) | undefined;
      let tunnelExhaustedCb: ((profileId: string, err: Error) => void) | undefined;
      let mihomoExitCb:
        | ((
            code: number | null,
            signal: NodeJS.Signals | null,
            ctx?: MihomoUnexpectedExitContext,
          ) => void)
        | null = null;
      const mihomoEvents: string[] = [];

      const customMihomo: MihomoManagerLike & { shutdown(): Promise<void> } = {
        findBinaryPath: () => '/usr/local/bin/mihomo',
        isRunning: () => true,
        async applyConfig() {
          mihomoEvents.push('applyConfig');
          return {
            running: true,
            binaryPath: '/usr/local/bin/mihomo',
            usingBinary: true,
            configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
            fallbackBridgePorts: [],
          };
        },
        async shutdown() {
          mihomoEvents.push('mihomo.shutdown');
        },
        async stop() {
          mihomoEvents.push('mihomo.stop');
        },
        setOnUnexpectedExit(handler) {
          mihomoExitCb = handler;
        },
      };

      const stubRuntime: RuntimeDriverLike & {
        watchGuestOpenUrlEvents: NonNullable<RuntimeDriverLike['watchGuestOpenUrlEvents']>;
        pollGuestOpenUrlEvents: NonNullable<RuntimeDriverLike['pollGuestOpenUrlEvents']>;
        relayGuestLoopbackOAuthCallback: NonNullable<
          RuntimeDriverLike['relayGuestLoopbackOAuthCallback']
        >;
        setOnRuntimeUnexpectedExit: NonNullable<RuntimeDriverLike['setOnRuntimeUnexpectedExit']>;
        setOnReconnectExhausted: NonNullable<RuntimeDriverLike['setOnReconnectExhausted']>;
        stopAll(opts?: { stopBaseVm?: boolean }): Promise<void>;
      } = {
        async start(profile) {
          runningIds.add(profile.id);
          return {
            profileId: profile.id,
            status: 'running',
            runtimeMode: profile.runtimeMode,
            activeSurfaces: ['claude-code'],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: `code-${profile.id.slice(0, 8)}`,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profile.id),
            startedAt: new Date().toISOString(),
          };
        },
        async stop(profileId) {
          runningIds.delete(profileId);
          return {
            profileId,
            status: 'stopped',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profileId),
            startedAt: null,
          };
        },
        async stopAll() {
          mihomoEvents.push('runtime.stopAll');
          runningIds.clear();
        },
        async openSurface(profileId) {
          return this.getStatus(profileId)!;
        },
        getStatus(profileId) {
          if (!runningIds.has(profileId)) return null;
          return {
            profileId,
            status: 'running',
            runtimeMode: 'local-container',
            activeSurfaces: ['claude-code'],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: `code-${profileId.slice(0, 8)}`,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profileId),
            startedAt: new Date().toISOString(),
          };
        },
        setOnRuntimeUnexpectedExit(cb) {
          unexpectedRuntimeExitCb = cb;
        },
        setOnReconnectExhausted(cb) {
          tunnelExhaustedCb = cb;
        },
        watchGuestOpenUrlEvents(_profile, opts) {
          activeWatcherOnEvent = opts.onEvent;
          return () => {
            watcherDisposeCount += 1;
            activeWatcherOnEvent = null;
          };
        },
        async pollGuestOpenUrlEvents() {
          pollOpenUrlCalls += 1;
          return { events: [], nextByteOffset: 0 };
        },
        async relayGuestLoopbackOAuthCallback(profile) {
          return {
            ok: true,
            statusCode: 200,
            bodyPreview: `Logged in user@example.com on ${profile.fingerprint.hostname} /home/linuxdev/.claude/auth.json Bearer sk-ant-api03-supersecret123456`,
            detail: 'ok',
          };
        },
      };

      const svcRef: { current: DeckService | null } = { current: null };
      const harness = createEmbeddedBrowserHarness({
        resolveDeckService: () => svcRef.current!,
      });

      let failNextVerify = false;
      const service = new DeckService({
        dataDir,
        mihomoManager: customMihomo,
        runtimeManager: stubRuntime,
        isolatedWindowManager: harness.isolatedWindowManager,
        embeddedBrowserManager: harness.embeddedBrowserManager,
        watchdogOptions: { autoStart: false },
        verifyExitFn: async () =>
          failNextVerify
            ? {
                ok: false,
                exitIp: null,
                countryCode: null,
                countryName: null,
                city: null,
                asn: null,
                timezone: null,
                alignedLocale: null,
                alignedBrowserLang: null,
                latencyMs: null,
                checkedAt: new Date().toISOString(),
                error: 'Simulated proxy failure',
              }
            : {
                ok: true,
                exitIp: '198.51.100.88',
                countryCode: 'US',
                countryName: 'United States',
                city: 'Seattle',
                asn: 'AS16509',
                timezone: 'America/Los_Angeles',
                alignedLocale: 'en_US.UTF-8',
                alignedBrowserLang: 'en-US',
                latencyMs: 14,
                checkedAt: new Date().toISOString(),
                error: null,
              },
      });
      svcRef.current = service;

      try {
        const proxies = await service.addManualProxy({
          name: 'Hardened-Socks',
          protocol: 'socks5',
          server: '198.51.100.88',
          port: 1080,
          tls: false,
        });
        const profile = await service.createProfile({
          name: 'Hardened-Profile',
          group: 'Hardening',
          tags: [],
          notes: '',
          accentColor: '#3b82f6',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: proxies.nodes[0]!.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        await service.startProfileRuntime(profile.id);
        expect(activeWatcherOnEvent).not.toBeNull();

        // H-3a: pollActiveGuestRuntimesOnce skips pollGuestOpenUrlEvents while persistent watcher is active
        await service.pollActiveGuestRuntimesOnce();
        expect(pollOpenUrlCalls).toBe(0);

        // H-3b: 2 MiB queue log rotation (nextByteOffset < cur) updates guestOpenUrlCursors unconditionally
        const cursorsMap = (
          service as unknown as { guestOpenUrlCursors: Map<string, number> }
        ).guestOpenUrlCursors;
        activeWatcherOnEvent!(
          {
            id: 'ev-before-rotate',
            url: 'https://claude.ai/login',
            source: 'claude-code',
            createdAt: new Date().toISOString(),
          },
          2_050_000,
        );
        expect(cursorsMap.get(profile.id)).toBe(2_050_000);
        activeWatcherOnEvent!(
          {
            id: 'ev-after-rotate',
            url: 'https://claude.ai/oauth/authorize',
            source: 'claude-code',
            createdAt: new Date().toISOString(),
          },
          140,
        );
        expect(cursorsMap.get(profile.id)).toBe(140);

        await vi.waitFor(() => {
          expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(true);
        });

        // MEDIUM-4a: relayLoopbackOAuthToGuest scrubs bodyPreview (tokens, emails, hostname, /home/<user>)
        const oauthRelayRes = await service.relayLoopbackOAuthToGuest({
          profileId: profile.id,
          url: 'http://127.0.0.1:54321/callback?code=abc',
          source: 'claude-code',
        });
        expect(oauthRelayRes.ok).toBe(true);
        expect(oauthRelayRes.bodyPreview).not.toContain('user@example.com');
        expect(oauthRelayRes.bodyPreview).not.toContain('sk-ant-api03-supersecret123456');
        expect(oauthRelayRes.bodyPreview).not.toContain('/home/linuxdev');
        expect(oauthRelayRes.bodyPreview).not.toContain(profile.fingerprint.hostname);

        // MEDIUM-4b: redactHomeDirAnywhere scrubs Linux /home/<username> alongside /Users/<username> and C:\Users\<username>
        const redactHomeFn = (
          service as unknown as {
            redactHomeDirAnywhere: (raw: string, home: string) => string;
          }
        ).redactHomeDirAnywhere.bind(service);
        const redactedCmd = redactHomeFn(
          'cd /home/ubuntu/work && open /Users/alice/app && dir C:\\Users\\bob\\repo',
          '/Users/custom',
        );
        expect(redactedCmd).not.toContain('/home/ubuntu');
        expect(redactedCmd).not.toContain('/Users/alice');
        expect(redactedCmd).not.toContain('C:\\Users\\bob');
        expect(redactedCmd).toContain('~/work');

        // H-3c: Fail-closed handleRuntimeUnexpectedExit stops watcher AND closes embedded browser tabs
        const prevDisposes1 = watcherDisposeCount;
        unexpectedRuntimeExitCb!(profile.id, 'Guest VM exited unexpectedly');
        await vi.waitFor(() => {
          expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(false);
        });
        expect(watcherDisposeCount).toBe(prevDisposes1 + 1);

        // Restart & verify handleRemoteTunnelReconnectExhausted stops watcher AND closes embedded browser tabs
        await service.startProfileRuntime(profile.id);
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: profile.id,
          url: 'https://claude.ai/',
        });
        expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(true);
        const prevDisposes2 = watcherDisposeCount;
        tunnelExhaustedCb!(profile.id, new Error('SSH tunnel dropped'));
        await vi.waitFor(() => {
          expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(false);
        });
        expect(watcherDisposeCount).toBe(prevDisposes2 + 1);

        // Restart & verify verifyProfileEgress fail-closed stops watcher AND closes embedded browser tabs
        await service.startProfileRuntime(profile.id);
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: profile.id,
          url: 'https://claude.ai/',
        });
        const prevDisposes3 = watcherDisposeCount;
        failNextVerify = true;
        const failedVerify = await service.verifyProfileEgress(profile.id);
        expect(failedVerify.ok).toBe(false);
        expect(watcherDisposeCount).toBe(prevDisposes3 + 1);
        expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(false);
        failNextVerify = false;

        // Restart & verify scoped handleMihomoUnexpectedExit stops watcher AND closes embedded browser tabs
        await service.startProfileRuntime(profile.id);
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: profile.id,
          url: 'https://claude.ai/',
        });
        const prevDisposes4 = watcherDisposeCount;
        mihomoExitCb?.(1, null, { profileId: profile.id, recentStderr: 'crash' });
        await vi.waitFor(() => {
          expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(false);
        });
        expect(watcherDisposeCount).toBe(prevDisposes4 + 1);

        // Restart & verify resetProfileIdentity stops watcher AND closes embedded browser tabs
        await service.startProfileRuntime(profile.id);
        await service.manageEmbeddedBrowser({
          action: 'open-tab',
          profileId: profile.id,
          url: 'https://claude.ai/',
        });
        const prevDisposes5 = watcherDisposeCount;
        await service.resetProfileIdentity(profile.id, 'quick');
        expect(watcherDisposeCount).toBe(prevDisposes5 + 1);
        expect(harness.embeddedBrowserManager.hasOpenTabs(profile.id)).toBe(false);

        // C-1: shutdown() orders mihomo.shutdown BEFORE runtime.stopAll, runs belt-and-braces mihomo.stop AFTER, and blocks syncMihomoSidecar from respawning mihomo!
        mihomoEvents.length = 0;
        await service.shutdown();
        expect(mihomoEvents).toEqual(['mihomo.shutdown', 'runtime.stopAll', 'mihomo.stop']);

        // Calling syncMihomoSidecar after isShuttingDown=true must NOT call applyConfig
        await (
          service as unknown as { syncMihomoSidecar: () => Promise<void> }
        ).syncMihomoSidecar();
        expect(mihomoEvents).not.toContain('applyConfig');
      } finally {
        await service.shutdown();
      }
    });
  });

  describe('Wave 2C-2 Phase 1 Integrations (partitionEpoch, serviceMatrix, domainExitOverrides, watchdog, VNC PNG paste, keep-warm shutdown, legacy stream poll gate)', () => {
    it('increments partitionEpoch on full identity reset, passes previous epoch to clearProfilePartition, initializes 0 on create/clone, and protects live epoch during pruneCaches', async () => {
      const userDataDir = makeWorkspaceTemp('phase1-epoch-ud-');
      const dataDir = path.join(userDataDir, 'claude-vm-data');
      const clearCalls: Array<{
        profileId: string;
        options?: number | { partitionEpoch?: number; previousPartitionEpoch?: number };
      }> = [];

      const fakeIsolatedManager = {
        listOpen: () => [],
        closeWindow: async () => undefined,
        closeAll: async () => undefined,
        closeAllConnectionsForProfile: async () => undefined,
        clearProfilePartition: async (
          profileId: string,
          options?: number | { partitionEpoch?: number; previousPartitionEpoch?: number },
        ) => {
          clearCalls.push({ profileId, options });
        },
        setOnAccountTelemetrySignal: () => undefined,
      } as unknown as IsolatedWindowManager;

      const service = new DeckService({
        dataDir,
        userDataDir,
        mihomoManager: createStubMihomo(),
        isolatedWindowManager: fakeIsolatedManager,
        watchdogOptions: { autoStart: false },
      });

      try {
        const created = await service.createProfile({
          name: 'Epoch-Alpha',
          group: 'Phase1',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: null,
          expectedCountryCode: null,
          initialMounts: [],
        });
        expect(created.partitionEpoch).toBe(0);

        const quickReset = await service.resetProfileIdentity(created.id, 'quick');
        expect(quickReset.partitionEpoch).toBe(0);
        expect(clearCalls).toHaveLength(0);

        const fullReset1 = await service.resetProfileIdentity(created.id, 'full');
        expect(fullReset1.partitionEpoch).toBe(1);
        expect(clearCalls).toEqual([
          { profileId: created.id, options: { partitionEpoch: 0 } },
        ]);

        // Verify pruneCaches preserves Cookies under epoch-1 live partition while reclaiming superseded epoch-0 dir
        const partRoot = path.join(userDataDir, 'Partitions');
        const oldEpochDir = path.join(partRoot, `claudedeck-p-${created.id}`);
        const liveEpochDir = path.join(partRoot, `claudedeck-p-${created.id}-e1`);
        fs.mkdirSync(path.join(oldEpochDir, 'Cache'), { recursive: true });
        fs.writeFileSync(path.join(oldEpochDir, 'Cookies'), 'STALE_COOKIE', 'utf8');
        fs.mkdirSync(path.join(liveEpochDir, 'Cache'), { recursive: true });
        fs.writeFileSync(path.join(liveEpochDir, 'Cache', 'blob'), 'CACHE_DATA', 'utf8');
        fs.writeFileSync(path.join(liveEpochDir, 'Cookies'), 'LIVE_EPOCH1_COOKIE', 'utf8');

        await service.pruneCaches({ electronHttpCache: true });
        expect(fs.existsSync(oldEpochDir)).toBe(false);
        expect(fs.existsSync(path.join(liveEpochDir, 'Cache'))).toBe(false);
        expect(fs.readFileSync(path.join(liveEpochDir, 'Cookies'), 'utf8')).toBe(
          'LIVE_EPOCH1_COOKIE',
        );

        const fullReset2 = await service.resetProfileIdentity(created.id, 'full');
        expect(fullReset2.partitionEpoch).toBe(2);
        expect(clearCalls[1]).toEqual({
          profileId: created.id,
          options: { partitionEpoch: 1 },
        });

        const cloned = await service.cloneProfile(created.id, 'Epoch-Beta');
        expect(cloned.partitionEpoch).toBe(0);

        await service.deleteProfile(created.id);
        expect(clearCalls[2]).toEqual({
          profileId: created.id,
          options: { partitionEpoch: 2 },
        });
      } finally {
        await service.shutdown();
      }
    });

    it('persists ispOrg, ipClass, reputationRisk, and serviceMatrix on verifyProfileEgress and clears stale fields on proxy change or failure', async () => {
      const dataDir = makeWorkspaceTemp('phase1-egress-matrix-');
      const verifyCalls: Array<Parameters<NonNullable<ConstructorParameters<typeof DeckService>[0]['verifyExitFn']>>[0]> = [];
      let shouldFailVerify = false;

      const sampleMatrix = {
        checkedAt: '2026-12-08T07:00:00.000Z',
        claudeWeb: { status: 'ok' as const, httpStatus: 200, latencyMs: 42, detail: null },
        anthropicApi: { status: 'ok' as const, httpStatus: 200, latencyMs: 38, detail: null },
        googleOauth: { status: 'ok' as const, httpStatus: 200, latencyMs: 51, detail: null },
        stripeCheckout: {
          status: 'challenged' as const,
          httpStatus: 403,
          latencyMs: 65,
          detail: 'CF challenge',
        },
        cloudflareTurnstile: { status: 'ok' as const, httpStatus: 200, latencyMs: 29, detail: null },
      };

      const service = new DeckService({
        dataDir,
        mihomoManager: createStubMihomo(),
        watchdogOptions: { autoStart: false },
        verifyExitFn: async (opts) => {
          verifyCalls.push(opts);
          if (shouldFailVerify) {
            return {
              ok: false,
              exitIp: null,
              countryCode: null,
              countryName: null,
              city: null,
              asn: null,
              timezone: null,
              alignedLocale: null,
              alignedBrowserLang: null,
              latencyMs: null,
              checkedAt: new Date().toISOString(),
              error: 'Proxy unreachable',
            };
          }
          return {
            ok: true,
            exitIp: '198.51.100.21',
            countryCode: 'US',
            countryName: 'United States',
            city: 'San Jose',
            asn: 'AS7922',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 24,
            checkedAt: new Date().toISOString(),
            error: null,
            ispOrg: 'Comcast Cable Communications',
            ipClass: 'residential-isp',
            reputationRisk: 'low',
            serviceMatrix: sampleMatrix,
          };
        },
      });

      try {
        const proxies1 = await service.addManualProxy({
          name: 'Resi-SJ',
          protocol: 'socks5',
          server: '198.51.100.21',
          port: 1080,
          tls: false,
        });
        const proxies2 = await service.addManualProxy({
          name: 'Backup-NY',
          protocol: 'socks5',
          server: '198.51.100.22',
          port: 1080,
          tls: false,
        });
        const node1 = proxies1.nodes[0]!;
        const node2 = proxies2.nodes.find((n) => n.id !== node1.id)!;

        const profile = await service.createProfile({
          name: 'Matrix-Profile',
          group: 'Phase1',
          tags: [],
          notes: '',
          accentColor: '#10b981',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: node1.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        const egress = await service.verifyProfileEgress(profile.id);
        expect(egress.ok).toBe(true);
        expect(verifyCalls[0]?.probeServiceMatrix).toBe(true);
        expect(verifyCalls[0]?.forceServiceMatrixRefresh).toBe(true);

        const refreshedProfile = (await service.listProfiles()).find((p) => p.id === profile.id)!;
        expect(refreshedProfile.geo.ispOrg).toBe('Comcast Cable Communications');
        expect(refreshedProfile.geo.ipClass).toBe('residential-isp');
        expect(refreshedProfile.geo.reputationRisk).toBe('low');
        expect(refreshedProfile.geo.serviceMatrix).toEqual(sampleMatrix);

        const refreshedNode = (await service.getProxiesState()).nodes.find((n) => n.id === node1.id)!;
        expect(refreshedNode.ispOrg).toBe('Comcast Cable Communications');
        expect(refreshedNode.ipClass).toBe('residential-isp');
        expect(refreshedNode.reputationRisk).toBe('low');
        expect(refreshedNode.serviceMatrix).toEqual(sampleMatrix);

        // Switching proxy binding clears stale reputation & serviceMatrix on profile.geo
        const switched = await service.updateProfile({
          id: profile.id,
          proxyTargetId: node2.id,
        });
        expect(switched.geo.ispOrg).toBeUndefined();
        expect(switched.geo.ipClass).toBeUndefined();
        expect(switched.geo.reputationRisk).toBeUndefined();
        expect(switched.geo.serviceMatrix).toBeUndefined();

        // Re-verify, then fail verification -> stale reputation & serviceMatrix cleared
        await service.verifyProfileEgress(profile.id);
        shouldFailVerify = true;
        const failed = await service.verifyProfileEgress(profile.id);
        expect(failed.ok).toBe(false);
        const afterFail = (await service.listProfiles()).find((p) => p.id === profile.id)!;
        expect(afterFail.geo.ispOrg).toBeUndefined();
        expect(afterFail.geo.ipClass).toBeUndefined();
        expect(afterFail.geo.reputationRisk).toBeUndefined();
        expect(afterFail.geo.serviceMatrix).toBeUndefined();
      } finally {
        await service.shutdown();
      }
    });

    it('validates & persists domainExitOverrides on create/update, enforces running-profile guard & serviceMatrix isolation, and fails closed when override nodes/chains are deleted or mutated', async () => {
      const dataDir = makeWorkspaceTemp('phase1-domain-overrides-');
      const appliedConfigs: Array<Parameters<MihomoManagerLike['applyConfig']>[0]> = [];
      const removedArtifactCalls: Array<{ profileId: string; runtimeMode?: string }> = [];
      const sampleServiceMatrix = {
        checkedAt: '2026-12-08T07:00:00.000Z',
        claudeWeb: { status: 'ok' as const, httpStatus: 200, latencyMs: 42, detail: null },
        anthropicApi: { status: 'ok' as const, httpStatus: 200, latencyMs: 38, detail: null },
        googleOauth: { status: 'ok' as const, httpStatus: 200, latencyMs: 31, detail: null },
        stripeCheckout: { status: 'ok' as const, httpStatus: 200, latencyMs: 55, detail: null },
        cloudflareTurnstile: { status: 'ok' as const, httpStatus: 200, latencyMs: 29, detail: null },
      };
      const spyMihomo: MihomoManagerLike = {
        findBinaryPath: () => '/usr/local/bin/mihomo',
        isRunning: () => true,
        async applyConfig(params) {
          appliedConfigs.push(structuredClone(params));
          return {
            running: true,
            binaryPath: '/usr/local/bin/mihomo',
            usingBinary: true,
            configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
            fallbackBridgePorts: [],
          };
        },
        async stop() {},
      };

      const runningSet = new Set<string>();
      const stubRuntime: RuntimeDriverLike = {
        async start(profile) {
          runningSet.add(profile.id);
          return {
            profileId: profile.id,
            status: 'running',
            runtimeMode: profile.runtimeMode,
            activeSurfaces: ['claude-desktop'],
            vncEndpoint: 'vnc://127.0.0.1:5901',
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/Chicago', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profile.id),
            startedAt: new Date().toISOString(),
          };
        },
        async stop(profileId) {
          runningSet.delete(profileId);
          return {
            profileId,
            status: 'stopped',
            runtimeMode: 'preview-sandbox',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: null,
            startedAt: null,
          };
        },
        async stopAll() {
          runningSet.clear();
        },
        getStatus(profileId) {
          return runningSet.has(profileId)
            ? {
                profileId,
                status: 'running',
                runtimeMode: 'preview-sandbox',
                activeSurfaces: ['claude-desktop'],
                vncEndpoint: 'vnc://127.0.0.1:5901',
                vncWsEndpoint: null,
                vncWsToken: null,
                codeSessionId: null,
                tunnelConnected: false,
                appliedEnv: { TZ: 'America/Chicago', LANG: 'en_US.UTF-8' },
                mountedPaths: [],
                bundleDir: path.join(dataDir, 'runtimes', profileId),
                startedAt: new Date().toISOString(),
              }
            : null;
        },
        removeProfileArtifacts(profileId, options) {
          removedArtifactCalls.push({ profileId, runtimeMode: options?.runtimeMode });
        },
      };

      let subBody = 'proxies:\n  - name: Sub-Stripe-US\n    type: socks5\n    server: 198.51.100.88\n    port: 1080\n';

      const service = new DeckService({
        dataDir,
        mihomoManager: spyMihomo,
        runtimeManager: stubRuntime,
        watchdogOptions: { autoStart: false },
        fetchSubscriptionFn: async () => ({ body: subBody, subscriptionUserinfoHeader: null }),
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.40',
          countryCode: 'US',
          countryName: 'United States',
          city: 'Dallas',
          asn: 'AS7922',
          timezone: 'America/Chicago',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 18,
          checkedAt: new Date().toISOString(),
          serviceMatrix: sampleServiceMatrix,
          error: null,
        }),
      });

      try {
        const s1 = await service.addManualProxy({
          name: 'Primary-US',
          protocol: 'socks5',
          server: '198.51.100.40',
          port: 1080,
          tls: false,
        });
        const s2 = await service.importProxyContent({
          sourceName: 'Stripe-Dedicated-Source',
          kind: 'yaml-import',
          contentOrUrl:
            'proxies:\n  - name: Stripe-Resi-US\n    type: socks5\n    server: 198.51.100.41\n    port: 1080\n',
        });
        const s3 = await service.addManualProxy({
          name: 'Chain-Exit-UK',
          protocol: 'socks5',
          server: '198.51.100.42',
          port: 1080,
          tls: false,
        });
        const s4 = await service.addManualProxy({
          name: 'Extra-Hop-CA',
          protocol: 'socks5',
          server: '198.51.100.43',
          port: 1080,
          tls: false,
        });
        const primaryNode = s1.nodes[0]!;
        const stripeNode = s2.nodes.find((n) => n.name === 'Stripe-Resi-US')!;
        expect(stripeNode.sourceId).not.toBe(primaryNode.sourceId);
        const ukNode = s3.nodes.find((n) => n.name === 'Chain-Exit-UK')!;
        const caNode = s4.nodes.find((n) => n.name === 'Extra-Hop-CA')!;
        const chainSnap = await service.saveProxyChain({
          name: 'Resi-Chain',
          hopNodeIds: [stripeNode.id, ukNode.id],
        });
        const chain = chainSnap.chains[0]!;

        // Reject enabled override pointing to nonexistent node
        await expect(
          service.createProfile({
            name: 'Invalid-Override',
            group: 'Phase1',
            tags: [],
            notes: '',
            accentColor: '#6366f1',
            runtimeMode: 'preview-sandbox',
            localeMode: 'en_US',
            proxyMode: 'node',
            proxyTargetId: primaryNode.id,
            expectedCountryCode: 'US',
            domainExitOverrides: [
              {
                id: 'ov-bad',
                label: 'Missing Node',
                domainSuffixes: ['stripe.com'],
                targetMode: 'node',
                targetId: 'nonexistent-node',
                enabled: true,
              },
            ],
            initialMounts: [],
          }),
        ).rejects.toThrow(/does not exist/i);

        // Reject invalid local/wildcard domain suffix
        await expect(
          service.createProfile({
            name: 'Bad-Domain',
            group: 'Phase1',
            tags: [],
            notes: '',
            accentColor: '#6366f1',
            runtimeMode: 'preview-sandbox',
            localeMode: 'en_US',
            proxyMode: 'node',
            proxyTargetId: primaryNode.id,
            expectedCountryCode: 'US',
            domainExitOverrides: [
              {
                id: 'ov-wild',
                label: 'Wildcard',
                domainSuffixes: ['*.stripe.com'],
                targetMode: 'node',
                targetId: stripeNode.id,
                enabled: true,
              },
            ],
            initialMounts: [],
          }),
        ).rejects.toThrow();

        const created = await service.createProfile({
          name: 'Override-Profile',
          group: 'Phase1',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'preview-sandbox',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: primaryNode.id,
          expectedCountryCode: 'US',
          domainExitOverrides: [
            {
              id: 'ov-stripe',
              label: 'Stripe Checkout',
              domainSuffixes: ['stripe.com', 'stripecdn.com'],
              targetMode: 'node',
              targetId: stripeNode.id,
              enabled: true,
            },
          ],
          initialMounts: [],
        });

        expect(created.proxy.domainExitOverrides).toHaveLength(1);
        const lastSyncAfterCreate = appliedConfigs[appliedConfigs.length - 1]!;
        expect(lastSyncAfterCreate.nodes.map((n) => n.id)).toEqual(
          expect.arrayContaining([primaryNode.id, stripeNode.id]),
        );
        const createdBinding = lastSyncAfterCreate.profileBindings.find(
          (b) => b.profileId === created.id,
        )!;
        expect(createdBinding.binding.domainExitOverrides).toHaveLength(1);
        expect(createdBinding.binding.domainExitOverrides![0]!.targetId).toBe(stripeNode.id);

        // Code Review Low #13: verifyProfileEgress populates profile.geo.serviceMatrix but MUST NOT copy onto boundNode while an override is enabled!
        await service.verifyProfileEgress(created.id);
        const afterVerifyProfile = (await service.listProfiles()).find((p) => p.id === created.id)!;
        expect(afterVerifyProfile.geo.serviceMatrix).toEqual(sampleServiceMatrix);
        const primaryAfterVerify = (await service.getProxiesState()).nodes.find(
          (n) => n.id === primaryNode.id,
        )!;
        expect(primaryAfterVerify.serviceMatrix).toBeUndefined();

        // Start profile runtime: modifying domainExitOverrides while running MUST fail closed!
        await service.startProfileRuntime(created.id);
        await expect(
          service.updateProfile({
            id: created.id,
            domainExitOverrides: [
              {
                id: 'ov-chain',
                label: 'Billing Chain',
                domainSuffixes: ['stripe.com'],
                targetMode: 'chain',
                targetId: chain.id,
                enabled: true,
              },
            ],
          }),
        ).rejects.toThrow(/including domain exit overrides/i);

        // Stop profile -> update domainExitOverrides to target chain -> clears stale serviceMatrix & triggers Mihomo re-sync!
        await service.stopProfileRuntime(created.id);
        const syncCountBeforeUpdate = appliedConfigs.length;

        const updated = await service.updateProfile({
          id: created.id,
          domainExitOverrides: [
            {
              id: 'ov-chain',
              label: 'Billing Chain',
              domainSuffixes: ['stripe.com'],
              targetMode: 'chain',
              targetId: chain.id,
              enabled: true,
            },
          ],
        });
        expect(updated.proxy.domainExitOverrides[0]!.targetMode).toBe('chain');
        expect(updated.geo.serviceMatrix).toBeUndefined();
        expect(appliedConfigs.length).toBeGreaterThan(syncCountBeforeUpdate);
        const lastSyncAfterUpdate = appliedConfigs[appliedConfigs.length - 1]!;
        expect(lastSyncAfterUpdate.chains.map((c) => c.id)).toContain(chain.id);
        expect(lastSyncAfterUpdate.nodes.map((n) => n.id)).toEqual(
          expect.arrayContaining([primaryNode.id, stripeNode.id, ukNode.id]),
        );

        // saveProxyChain mutating hops of override chain stops running profile and clears geo
        await service.verifyProfileEgress(created.id);
        await service.startProfileRuntime(created.id);
        expect(runningSet.has(created.id)).toBe(true);
        await service.saveProxyChain({
          id: chain.id,
          name: 'Resi-Chain',
          hopNodeIds: [stripeNode.id, caNode.id],
        });
        expect(runningSet.has(created.id)).toBe(false);
        const afterChainMut = (await service.listProfiles()).find((p) => p.id === created.id)!;
        expect(afterChainMut.geo.resolvedExitIp).toBeNull();

        // deleteProxyChain stops running profile using that chain in enabled override, retains broken override, and fails closed until rebound!
        await service.verifyProfileEgress(created.id);
        await service.startProfileRuntime(created.id);
        expect(runningSet.has(created.id)).toBe(true);
        await service.deleteProxyChain(chain.id);
        expect(runningSet.has(created.id)).toBe(false);
        const afterChainDel = (await service.listProfiles()).find((p) => p.id === created.id)!;
        expect(afterChainDel.geo.resolvedExitIp).toBeNull();
        expect(afterChainDel.proxy.domainExitOverrides).toHaveLength(1);
        expect(afterChainDel.proxy.domainExitOverrides[0]!.enabled).toBe(true);
        expect(afterChainDel.proxy.domainExitOverrides[0]!.targetId).toBe(chain.id);
        // Sidecar sync locked this profile's listener to targetId=null (REJECT) instead of routing to primary!
        const bindingAfterChainDel = appliedConfigs[appliedConfigs.length - 1]!.profileBindings.find(
          (b) => b.profileId === created.id,
        )!;
        expect(bindingAfterChainDel.binding.targetId).toBeNull();
        await expect(service.startProfileRuntime(created.id)).rejects.toThrow(
          /Domain exit override "Billing Chain" target was removed/i,
        );
        await expect(service.verifyProfileEgress(created.id)).rejects.toThrow(
          /Domain exit override "Billing Chain" target was removed/i,
        );

        // Rebind override to stripeNode, verify & start, then deleteProxySource(stripeNode.sourceId) -> stops running profile & fails closed!
        await service.updateProfile({
          id: created.id,
          domainExitOverrides: [
            {
              id: 'ov-stripe-node',
              label: 'Stripe Resi Node',
              domainSuffixes: ['stripe.com'],
              targetMode: 'node',
              targetId: stripeNode.id,
              enabled: true,
            },
          ],
        });
        await service.verifyProfileEgress(created.id);
        await service.startProfileRuntime(created.id);
        expect(runningSet.has(created.id)).toBe(true);

        await service.deleteProxySource(stripeNode.sourceId);
        expect(runningSet.has(created.id)).toBe(false);
        const afterSrcDel = (await service.listProfiles()).find((p) => p.id === created.id)!;
        expect(afterSrcDel.geo.resolvedExitIp).toBeNull();
        expect(afterSrcDel.proxy.targetId).toBe(primaryNode.id);
        expect(afterSrcDel.proxy.domainExitOverrides).toHaveLength(1);
        expect(afterSrcDel.proxy.domainExitOverrides[0]!.enabled).toBe(true);
        const bindingAfterSrcDel = appliedConfigs[appliedConfigs.length - 1]!.profileBindings.find(
          (b) => b.profileId === created.id,
        )!;
        expect(bindingAfterSrcDel.binding.targetId).toBeNull();
        await expect(service.startProfileRuntime(created.id)).rejects.toThrow(
          /Domain exit override "Stripe Resi Node" target was removed/i,
        );
        await expect(service.verifyProfileEgress(created.id)).rejects.toThrow(
          /Domain exit override "Stripe Resi Node" target was removed/i,
        );

        // refreshProxySource dropping a node used in an enabled domainExitOverride stops running profile & fails closed!
        const subSnap = await service.importProxyContent({
          sourceName: 'Sub-Override-Pool',
          kind: 'subscription-url',
          contentOrUrl: 'https://sub.example.com/override.yaml',
        });
        const subSource = subSnap.sources.find((s) => s.name === 'Sub-Override-Pool')!;
        const subNode = subSnap.nodes.find((n) => n.sourceId === subSource.id)!;

        await service.updateProfile({
          id: created.id,
          domainExitOverrides: [
            {
              id: 'ov-sub-stripe',
              label: 'Sub Stripe Exit',
              domainSuffixes: ['stripe.com'],
              targetMode: 'node',
              targetId: subNode.id,
              enabled: true,
            },
          ],
        });
        await service.verifyProfileEgress(created.id);
        await service.startProfileRuntime(created.id);
        expect(runningSet.has(created.id)).toBe(true);

        // Subscription refresh drops Sub-Stripe-US and replaces it with a different node
        subBody = 'proxies:\n  - name: Sub-Other-JP\n    type: socks5\n    server: 198.51.100.99\n    port: 1080\n';
        await service.refreshProxySource(subSource.id);
        expect(runningSet.has(created.id)).toBe(false);
        const afterRefresh = (await service.listProfiles()).find((p) => p.id === created.id)!;
        expect(afterRefresh.geo.resolvedExitIp).toBeNull();
        expect(afterRefresh.proxy.domainExitOverrides).toHaveLength(1);
        expect(afterRefresh.proxy.domainExitOverrides[0]!.enabled).toBe(true);
        await expect(service.startProfileRuntime(created.id)).rejects.toThrow(
          /Domain exit override "Sub Stripe Exit" target was removed/i,
        );

        // Rebind/clear overrides -> profile can verify & start again, and boundNode receives serviceMatrix once no enabled overrides remain
        await service.updateProfile({
          id: created.id,
          domainExitOverrides: [],
        });
        await service.verifyProfileEgress(created.id);
        const primaryAfterClear = (await service.getProxiesState()).nodes.find(
          (n) => n.id === primaryNode.id,
        )!;
        expect(primaryAfterClear.serviceMatrix).toEqual(sampleServiceMatrix);

        // High #2 caller verification: full reset and deleteProfile forward runtimeMode to removeProfileArtifacts
        await service.resetProfileIdentity(created.id, 'full');
        await service.deleteProfile(created.id);
        expect(removedArtifactCalls).toEqual([
          { profileId: created.id, runtimeMode: 'preview-sandbox' },
          { profileId: created.id, runtimeMode: 'preview-sandbox' },
        ]);
      } finally {
        await service.shutdown();
      }
    });

    it('wires watchdog mixedPort/proxyHost, forwards providerOffset with probeServiceMatrix=false, validates pasteImageToVnc & pushHostFileToVm, honors baseVmKeepWarmMinutes shutdown policy, and disables dead-9229 stream poller by default', async () => {
      const dataDir = makeWorkspaceTemp('phase1-watchdog-vnc-shutdown-');
      const watchdogVerifyCalls: Array<{
        mixedPort: number;
        providerOffset?: number;
        probeServiceMatrix?: boolean;
      }> = [];
      let pasteCalledWith: { profileId: string; pngBase64: string; width?: number; height?: number } | null = null;
      let pushCalledWith: { profileId: string; hostFilePath: string; root?: string; guestFileName?: string } | null = null;
      let streamPollCalls = 0;
      const stopAllHistory: Array<{ stopBaseVm?: boolean; armIdleVmShutdownMinutes?: number }> = [];
      const runningIds = new Set<string>();
      const mihomoEvents: string[] = [];

      const customMihomo: MihomoManagerLike = {
        findBinaryPath: () => '/usr/local/bin/mihomo',
        isRunning: () => true,
        async applyConfig() {
          return {
            running: true,
            binaryPath: '/usr/local/bin/mihomo',
            usingBinary: true,
            configPath: path.join(dataDir, 'mihomo', 'mihomo.yaml'),
            fallbackBridgePorts: [],
          };
        },
        async shutdown() {
          mihomoEvents.push('mihomo.shutdown');
        },
        async stop() {
          mihomoEvents.push('mihomo.stop');
        },
      };

      const stubRuntime: RuntimeDriverLike = {
        async start(profile) {
          runningIds.add(profile.id);
          return {
            profileId: profile.id,
            status: 'running',
            runtimeMode: profile.runtimeMode,
            activeSurfaces: ['claude-desktop'],
            vncEndpoint: 'vnc://127.0.0.1:5901',
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profile.id),
            startedAt: new Date().toISOString(),
          };
        },
        async stop(profileId) {
          runningIds.delete(profileId);
          return {
            profileId,
            status: 'stopped',
            runtimeMode: 'local-container',
            activeSurfaces: [],
            vncEndpoint: null,
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: {},
            mountedPaths: [],
            bundleDir: null,
            startedAt: null,
          };
        },
        async stopAll(options) {
          mihomoEvents.push('runtime.stopAll');
          stopAllHistory.push({
            stopBaseVm: options?.stopBaseVm,
            armIdleVmShutdownMinutes: options?.armIdleVmShutdownMinutes,
          });
          runningIds.clear();
        },
        async openSurface(profileId) {
          return this.getStatus(profileId)!;
        },
        getStatus(profileId) {
          if (!runningIds.has(profileId)) return null;
          return {
            profileId,
            status: 'running',
            runtimeMode: 'local-container',
            activeSurfaces: ['claude-desktop'],
            vncEndpoint: 'vnc://127.0.0.1:5901',
            vncWsEndpoint: null,
            vncWsToken: null,
            codeSessionId: null,
            tunnelConnected: false,
            appliedEnv: { TZ: 'America/Los_Angeles', LANG: 'en_US.UTF-8' },
            mountedPaths: [],
            bundleDir: path.join(dataDir, 'runtimes', profileId),
            startedAt: new Date().toISOString(),
          };
        },
        async pasteImageToGuestVnc(profile, input) {
          pasteCalledWith = {
            profileId: profile.id,
            pngBase64: input.pngBase64,
            width: input.width,
            height: input.height,
          };
          return {
            ok: true,
            method: 'xclip-image',
            width: input.width ?? 100,
            height: input.height ?? 80,
            detail: 'Injected into guest clipboard',
          };
        },
        async pushHostFileToGuest(profile, input) {
          pushCalledWith = {
            profileId: profile.id,
            hostFilePath: input.hostFilePath,
            root: input.root,
            guestFileName: input.guestFileName,
          };
          return {
            guestPath: `${profile.fingerprint.guestUsers.workspaceHome}/Downloads/${input.guestFileName ?? 'file.bin'}`,
            bytesWritten: 128,
          };
        },
        async pollGuestClaudeStreamEvents() {
          streamPollCalls += 1;
          return { events: [], nextByteOffset: 0 };
        },
      };

      let watchdogProbeCount = 0;
      const service = new DeckService({
        dataDir,
        mihomoManager: customMihomo,
        runtimeManager: stubRuntime,
        watchdogOptions: {
          autoStart: false,
          retryDelayMs: 0,
          sleep: async () => undefined,
          checkLocalTunnelAlive: async (target) => {
            expect(target.proxyHost).toBe('127.0.0.1');
            expect(typeof target.mixedPort).toBe('number');
            return true;
          },
        },
        verifyExitFn: async (opts) => {
          if (opts.probeServiceMatrix === false) {
            watchdogVerifyCalls.push({
              mixedPort: opts.mixedPort,
              providerOffset: opts.providerOffset,
              probeServiceMatrix: opts.probeServiceMatrix,
            });
            watchdogProbeCount += 1;
            // Strike-1 transient failure triggers strike-2 retry with providerOffset=1
            if (watchdogProbeCount === 1) {
              return {
                ok: false,
                exitIp: null,
                countryCode: null,
                countryName: null,
                city: null,
                asn: null,
                timezone: null,
                alignedLocale: null,
                alignedBrowserLang: null,
                latencyMs: null,
                checkedAt: new Date().toISOString(),
                error: 'ETIMEDOUT',
              };
            }
          }
          return {
            ok: true,
            exitIp: '198.51.100.90',
            countryCode: 'US',
            countryName: 'United States',
            city: 'Seattle',
            asn: 'AS7922',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 12,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        },
      });

      try {
        const proxies = await service.addManualProxy({
          name: 'Seattle-Node',
          protocol: 'socks5',
          server: '198.51.100.90',
          port: 1080,
          tls: false,
        });
        const profile = await service.createProfile({
          name: 'Watchdog-Vnc-Profile',
          group: 'Phase1',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: proxies.nodes[0]!.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });

        await service.verifyProfileEgress(profile.id);
        await service.startProfileRuntime(profile.id);

        // 1. P0-4: Idle dead-9229 stream poller must NOT start or fire by default
        const internalTimer = (
          service as unknown as { guestTelemetryTimer: ReturnType<typeof setInterval> | null }
        ).guestTelemetryTimer;
        expect(internalTimer).toBeNull();
        await service.pollActiveGuestRuntimesOnce(Date.now() + 10_000);
        expect(streamPollCalls).toBe(0);

        // 2. P0-6: Watchdog probe passes mixedPort, keeps probeServiceMatrix=false, and forwards rotated providerOffset on retry
        const wdState = await service.manageEgressWatchdog({ action: 'probe-now' });
        expect(wdState.totalSeveredCount).toBe(0);
        expect(watchdogVerifyCalls).toHaveLength(2);
        expect(watchdogVerifyCalls[0]).toEqual({
          mixedPort: profile.proxy.dedicatedMixedPort,
          providerOffset: 0,
          probeServiceMatrix: false,
        });
        expect(watchdogVerifyCalls[1]).toEqual({
          mixedPort: profile.proxy.dedicatedMixedPort,
          providerOffset: 1,
          probeServiceMatrix: false,
        });

        // 3. Direction B1: pasteImageToVnc validates payload and delegates to runtimeManager.pasteImageToGuestVnc
        await expect(
          service.pasteImageToVnc({
            profileId: profile.id,
            pngBase64: '',
          }),
        ).rejects.toThrow();
        const pasteRes = await service.pasteImageToVnc({
          profileId: profile.id,
          pngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
          width: 1,
          height: 1,
        });
        expect(pasteRes.ok).toBe(true);
        expect(pasteRes.method).toBe('xclip-image');
        expect(pasteCalledWith).toMatchObject({
          profileId: profile.id,
          width: 1,
          height: 1,
        });

        // 4. Direction B2: pushHostFileToVm bridges embedded browser downloads into VM Downloads root
        await service.pushHostFileToVm(profile.id, '/tmp/example-download.pdf', 'example-download.pdf');
        expect(pushCalledWith).toEqual({
          profileId: profile.id,
          hostFilePath: '/tmp/example-download.pdf',
          root: 'downloads',
          guestFileName: 'example-download.pdf',
        });

        // 5. Warm base VM shutdown policy: default (20m) shuts down Mihomo immediately & keeps base VM warm with 20m idle shutdown
        mihomoEvents.length = 0;
        stopAllHistory.length = 0;
        await service.shutdown();
        expect(mihomoEvents).toEqual(['mihomo.shutdown', 'runtime.stopAll', 'mihomo.stop']);
        expect(stopAllHistory).toEqual([
          { stopBaseVm: false, armIdleVmShutdownMinutes: 20 },
        ]);
      } finally {
        await service.shutdown();
      }

      // 6. Verify baseVmKeepWarmMinutes = 0 stops base VM immediately on shutdown()
      const zeroKeepWarmDir = makeWorkspaceTemp('phase1-keepwarm-zero-');
      const zeroStopCalls: Array<{ stopBaseVm?: boolean; armIdleVmShutdownMinutes?: number }> = [];
      const zeroService = new DeckService({
        dataDir: zeroKeepWarmDir,
        mihomoManager: createStubMihomo(),
        runtimeSettings: { baseVmKeepWarmMinutes: 0 },
        watchdogOptions: { autoStart: false },
        runtimeManager: {
          ...stubRuntime,
          async stopAll(options) {
            zeroStopCalls.push({
              stopBaseVm: options?.stopBaseVm,
              armIdleVmShutdownMinutes: options?.armIdleVmShutdownMinutes,
            });
          },
        },
      });
      await zeroService.shutdown();
      expect(zeroStopCalls).toEqual([
        { stopBaseVm: true, armIdleVmShutdownMinutes: undefined },
      ]);

      // 7. Verify explicit forceStopBaseVm overrides keep-warm=20
      const forceStopDir = makeWorkspaceTemp('phase1-force-stop-');
      const forceStopCalls: Array<{ stopBaseVm?: boolean; armIdleVmShutdownMinutes?: number }> = [];
      const forceService = new DeckService({
        dataDir: forceStopDir,
        mihomoManager: createStubMihomo(),
        runtimeSettings: { baseVmKeepWarmMinutes: 20 },
        watchdogOptions: { autoStart: false },
        runtimeManager: {
          ...stubRuntime,
          async stopAll(options) {
            forceStopCalls.push({
              stopBaseVm: options?.stopBaseVm,
              armIdleVmShutdownMinutes: options?.armIdleVmShutdownMinutes,
            });
          },
        },
      });
      await forceService.shutdown({ forceStopBaseVm: true });
      expect(forceStopCalls).toEqual([
        { stopBaseVm: true, armIdleVmShutdownMinutes: undefined },
      ]);
    });
  });
});
