import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  DeckService,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
  type MihomoManagerLike,
} from './deck-service.js';
import { DeckStateStore } from './state-store.js';

const tempRoots: string[] = [];

function makeWorkspaceTemp(prefix: string): string {
  // Place test project dirs outside os.tmpdir() root or inside dedicated sub-tree
  const base = path.join(os.tmpdir(), 'claudedeck-service-tests');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, prefix));
  tempRoots.push(dir);
  return dir;
}

afterEach(() => {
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

  it('orchestrates proxies, chains, mount jailing, identity reset, runtime preflight, and 5-point security diagnostics', async () => {
    const dataDir = makeWorkspaceTemp('svc-data-');
    // Create an allowed non-dot project directory outside $HOME root
    const projectParent = fs.mkdtempSync('/var/tmp/claudedeck_proj_');
    tempRoots.push(projectParent);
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

    // 7. Verify all 5 security diagnostics pass
    const diag = await service.getProfileDiagnostics(created.id);
    expect(diag.securityChecks.map((c) => c.id)).toEqual([
      'proxy-bound',
      'egress-verified',
      'tz-locale-aligned',
      'mounts-jailed',
      'env-sanitized',
    ]);
    expect(diag.securityChecks.every((c) => c.passed)).toBe(true);

    await service.shutdown();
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

    // 3. Verify Mihomo received fully rehydrated credentials in-memory
    const vlessApplied = lastMihomoNodes.find((n) => n.name === 'VLESS-Secret-Node');
    const trojanApplied = lastMihomoNodes.find((n) => n.name === 'Trojan-Secret-Node');
    const sshApplied = lastMihomoNodes.find((n) => n.name === 'SSH-Bastion-Node');
    expect(vlessApplied?.outboundConfig.uuid).toBe(superSecretUuid);
    expect(trojanApplied?.outboundConfig.password).toBe(superSecretPass);
    expect(sshApplied?.outboundConfig.password).toBe(superSecretPass);
    expect(sshApplied?.outboundConfig['private-key']).toBe(superSecretPem);

    // 4. Verify startProfileRuntime only syncs Mihomo once (via preflight verifyProfileEgress)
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
    ).rejects.toThrow(/Cannot modify proxy, locale, or runtime target while profile is running/i);

    // Changing localeMode or runtimeMode while running MUST be rejected
    await expect(
      service.updateProfile({
        id: profile.id,
        localeMode: 'auto-english-by-country',
      }),
    ).rejects.toThrow(/Cannot modify proxy, locale, or runtime target while profile is running/i);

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
});
