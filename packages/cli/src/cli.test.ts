import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  AccountDispatchDecisionSchema,
  FleetAuditReportSchema,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
} from '@claudedeck/shared';
import {
  readDeckState,
  resolveDataDir,
  runCliCommand,
  type ProfileInspectionReport,
} from './index.js';

function listenOnRandomLocalPort(server: http.Server | net.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        resolve(addr.port);
      } else {
        reject(new Error('Failed to obtain bound port'));
      }
    });
  });
}

function getUnusedLocalPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function closeServer(server: http.Server | net.Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

interface StateFixtureInput {
  profiles: Profile[];
  proxySources?: ProxySource[];
  proxyNodes?: ProxyNode[];
  proxyChains?: ProxyChain[];
}

function generateUniqueTestFingerprint(
  existingProfiles: readonly Profile[],
): Profile['fingerprint'] {
  const usedHostnames = new Set(existingProfiles.map((p) => p.fingerprint.hostname.toLowerCase()));
  const usedMacs = new Set(
    existingProfiles.flatMap((p) => [
      p.fingerprint.macAddress.toLowerCase(),
      p.fingerprint.gatewayMacAddress.toLowerCase(),
    ]),
  );
  const usedUsers = new Set(
    existingProfiles.flatMap((p) => [
      p.fingerprint.guestUsers.workspaceUser.toLowerCase(),
      p.fingerprint.guestUsers.browserUser.toLowerCase(),
    ]),
  );
  const usedSinks = new Set(
    existingProfiles.map((p) => p.fingerprint.audioDevice.sinkName.toLowerCase()),
  );
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const candidate = generateFingerprint();
    if (
      !usedHostnames.has(candidate.hostname.toLowerCase()) &&
      !usedMacs.has(candidate.macAddress.toLowerCase()) &&
      !usedMacs.has(candidate.gatewayMacAddress.toLowerCase()) &&
      !usedUsers.has(candidate.guestUsers.workspaceUser.toLowerCase()) &&
      !usedUsers.has(candidate.guestUsers.browserUser.toLowerCase()) &&
      !usedSinks.has(candidate.audioDevice.sinkName.toLowerCase())
    ) {
      return candidate;
    }
  }
  return generateFingerprint();
}

function makeProfile(overrides: {
  id?: string;
  name: string;
  group?: string;
  runtimeMode?: Profile['runtimeMode'];
  mixedPort: number;
  dnsPort: number;
  proxyTargetId?: string | null;
  proxyMode?: 'node' | 'chain';
  expectedCountryCode?: string | null;
  exitIp?: string | null;
  countryCode?: string | null;
  timezone?: string | null;
  locale?: string;
  lastVerifiedAt?: string | null;
  email?: string | null;
  autoDispatch?: boolean;
  priority?: number;
  fiveHourUsagePercent?: number;
  sevenDayUsagePercent?: number;
  activeSessionCount?: number;
  status?: Profile['status'];
  authorizedMounts?: Profile['authorizedMounts'];
  remoteVps?: Profile['remoteVps'];
  existingProfiles?: readonly Profile[];
}): Profile {
  const now = new Date().toISOString();
  const fp = generateUniqueTestFingerprint(overrides.existingProfiles ?? []);

  return {
    id: overrides.id ?? crypto.randomUUID(),
    name: overrides.name,
    group: overrides.group ?? 'Work',
    tags: ['prod'],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: overrides.runtimeMode ?? 'local-container',
    fingerprint: fp,
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: overrides.exitIp !== undefined ? overrides.exitIp : '198.51.100.10',
      resolvedCountryCode: overrides.countryCode !== undefined ? overrides.countryCode : 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS13335',
      resolvedTimezone:
        overrides.timezone !== undefined ? overrides.timezone : 'America/Los_Angeles',
      resolvedLocale: overrides.locale ?? 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt:
        overrides.lastVerifiedAt !== undefined
          ? overrides.lastVerifiedAt
          : overrides.exitIp === null
            ? null
            : now,
    },
    proxy: {
      mode: overrides.proxyMode ?? 'node',
      targetId: overrides.proxyTargetId !== undefined ? overrides.proxyTargetId : 'node-us-1',
      expectedCountryCode:
        overrides.expectedCountryCode !== undefined ? overrides.expectedCountryCode : 'US',
      dedicatedMixedPort: overrides.mixedPort,
      dedicatedDnsPort: overrides.dnsPort,
    },
    authorizedMounts: overrides.authorizedMounts ?? [],
    remoteVps: overrides.remoteVps ?? null,
    claudeAccount: {
      email: overrides.email !== undefined ? overrides.email : 'dev@example.com',
      plan: 'Max',
      desktopAuthorized: true,
      codeAuthorized: true,
      autoDispatch: overrides.autoDispatch ?? true,
      priority: overrides.priority ?? 100,
      fiveHourUsagePercent: overrides.fiveHourUsagePercent ?? 20,
      sevenDayUsagePercent: overrides.sevenDayUsagePercent ?? 25,
      quotaResetAt: null,
      activeSessionCount: overrides.activeSessionCount ?? 0,
    },
    status: overrides.status ?? 'stopped',
    lastError: null,
    createdAt: now,
    updatedAt: now,
  };
}

function makeSecretBearingProxyNode(id = 'node-us-1', name = 'US-SiliconValley'): ProxyNode {
  return {
    id,
    name,
    sourceId: 'src-sub-1',
    protocol: 'vless',
    server: '203.0.113.50',
    port: 443,
    tls: true,
    sni: 'cdn.example.com',
    skipCertVerify: false,
    transport: 'tcp',
    outboundConfig: {
      uuid: 'SUPER_SECRET_VLESS_UUID_DO_NOT_LEAK',
      password: 'SUPER_SECRET_PROXY_PASSWORD_999',
      'reality-opts': {
        'public-key': 'SECRET_REALITY_PUBKEY_XYZ',
        'short-id': 'deadbeef',
      },
    },
    secretRefId: 'vault-secret-ref-proxy-001',
    latencyMs: 42,
    lastError: null,
  };
}

function makeProxySource(): ProxySource {
  return {
    id: 'src-sub-1',
    name: 'PrimarySub',
    kind: 'subscription-url',
    nodeCount: 1,
    secretRefId: 'vault-secret-ref-sub-url-001',
    updatedAt: new Date().toISOString(),
  };
}

describe('@claudedeck/cli', () => {
  const tempDirs: string[] = [];
  const serversToClose: Array<http.Server | net.Server> = [];

  async function makeTempDir(prefix: string): Promise<string> {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  async function writeStateFixture(dataDir: string, fixture: StateFixtureInput): Promise<void> {
    const payload = {
      version: 1,
      profiles: fixture.profiles,
      proxySources: fixture.proxySources ?? [makeProxySource()],
      proxyNodes: fixture.proxyNodes ?? [makeSecretBearingProxyNode()],
      proxyChains: fixture.proxyChains ?? [],
    };
    await fsp.mkdir(dataDir, { recursive: true });
    await fsp.writeFile(path.join(dataDir, 'state.json'), JSON.stringify(payload, null, 2), 'utf8');
  }

  afterEach(async () => {
    for (const srv of serversToClose.splice(0, serversToClose.length)) {
      await closeServer(srv);
    }
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  describe('state-reader & help/version commands', () => {
    it('resolves platform default dataDirs and respects CLAUDEDECK_DATA_DIR override', () => {
      expect(
        resolveDataDir({
          env: { CLAUDEDECK_DATA_DIR: '/custom/claudedeck-data' },
          platform: 'darwin',
          homeDir: '/Users/alice',
        }),
      ).toBe(path.resolve('/custom/claudedeck-data'));

      expect(
        resolveDataDir({
          env: {},
          platform: 'darwin',
          homeDir: '/Users/alice',
        }),
      ).toBe('/Users/alice/Library/Application Support/claudedeck-desktop/claudedeck-data');

      expect(
        resolveDataDir({
          env: { APPDATA: '/win/AppData/Roaming' },
          platform: 'win32',
          homeDir: '/win',
        }),
      ).toBe(path.join('/win/AppData/Roaming', 'claudedeck-desktop', 'claudedeck-data'));

      expect(
        resolveDataDir({
          env: { XDG_CONFIG_HOME: '/home/alice/.xdg' },
          platform: 'linux',
          homeDir: '/home/alice',
        }),
      ).toBe('/home/alice/.xdg/claudedeck-desktop/claudedeck-data');

      expect(
        resolveDataDir({
          env: {},
          platform: 'linux',
          homeDir: '/home/alice',
        }),
      ).toBe('/home/alice/.config/claudedeck-desktop/claudedeck-data');
    });

    it('supports help, --help, --version, and rejects unknown commands with exitCode 2', async () => {
      const helpRes = await runCliCommand(['--help']);
      expect(helpRes.exitCode).toBe(0);
      expect(helpRes.stdout).toContain('ClaudeDeck CLI');
      expect(helpRes.stdout).toContain('list');
      expect(helpRes.stdout).toContain('audit');
      expect(helpRes.stdout).toContain('verify');
      expect(helpRes.stdout).toContain('inspect');
      expect(helpRes.stdout).toContain('dispatch');

      const verRes = await runCliCommand(['--version']);
      expect(verRes.exitCode).toBe(0);
      expect(verRes.stdout).toMatch(/claudedeck v\d+\.\d+\.\d+/);

      const badRes = await runCliCommand(['nonexistent-cmd']);
      expect(badRes.exitCode).toBe(2);
      expect(badRes.stderr).toContain('Unknown command');
    });
  });

  describe('list command', () => {
    it('outputs tabular text and --json without exposing proxy secrets', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-list-');
      const p1 = makeProfile({
        id: '11111111-1111-4111-8111-111111111111',
        name: 'Alpha-US',
        group: 'Core',
        runtimeMode: 'local-vm',
        mixedPort: 24100,
        dnsPort: 34100,
        exitIp: '198.51.100.11',
        countryCode: 'US',
        timezone: 'America/Los_Angeles',
        email: 'alpha@example.com',
        fiveHourUsagePercent: 18,
      });
      const p2 = makeProfile({
        id: '22222222-2222-4222-8222-222222222222',
        name: 'Beta-UK',
        group: 'Research',
        runtimeMode: 'local-container',
        mixedPort: 24101,
        dnsPort: 34101,
        proxyTargetId: null,
        expectedCountryCode: null,
        exitIp: null,
        countryCode: null,
        timezone: null,
        email: 'beta@example.com',
        fiveHourUsagePercent: 64,
        existingProfiles: [p1],
      });

      await writeStateFixture(dataDir, { profiles: [p1, p2] });

      // Text output
      const textRes = await runCliCommand(['list'], { dataDir });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.stderr).toBe('');
      expect(textRes.stdout).toContain('11111111');
      expect(textRes.stdout).toContain('Alpha-US');
      expect(textRes.stdout).toContain('Core');
      expect(textRes.stdout).toContain('local-vm');
      expect(textRes.stdout).toContain(p1.fingerprint.hostname);
      expect(textRes.stdout).toContain('US-SiliconValley (vless)');
      expect(textRes.stdout).toContain('198.51.100.11 (US)');
      expect(textRes.stdout).toContain('America/Los_Angeles');
      expect(textRes.stdout).toContain('en_US.UTF-8');
      expect(textRes.stdout).toContain('alpha@example.com (18%)');
      expect(textRes.stdout).toContain('UNBOUND');
      expect(textRes.stdout).toContain('UNVERIFIED');
      expect(textRes.stdout).not.toContain('SUPER_SECRET_VLESS_UUID_DO_NOT_LEAK');
      expect(textRes.stdout).not.toContain('SUPER_SECRET_PROXY_PASSWORD_999');

      // JSON output
      const jsonRes = await runCliCommand(['list', '--json'], { dataDir });
      expect(jsonRes.exitCode).toBe(0);
      expect(jsonRes.stdout).not.toContain('SUPER_SECRET');
      const parsed = JSON.parse(jsonRes.stdout) as {
        count: number;
        profiles: Array<{ idPrefix: string; name: string; fiveHourUsagePercent: number }>;
      };
      expect(parsed.count).toBe(2);
      expect(parsed.profiles[0]?.idPrefix).toBe('11111111');
      expect(parsed.profiles[0]?.name).toBe('Alpha-US');
      expect(parsed.profiles[0]?.fiveHourUsagePercent).toBe(18);
      expect(parsed.profiles[1]?.idPrefix).toBe('22222222');

      // Confirm state reader stripped outboundConfig & secretRefId completely
      const loaded = readDeckState({ dataDir });
      expect('outboundConfig' in loaded.proxyNodes[0]!).toBe(false);
      expect('secretRefId' in loaded.proxyNodes[0]!).toBe(false);
      expect(loaded.proxyNodes[0]?.hasSecretRef).toBe(true);
    });
  });

  describe('audit command', () => {
    it('returns exitCode 0 on a clean isolated fleet', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-audit-clean-');
      const projectDir = await makeTempDir('claudedeck-proj-clean-');

      const p1 = makeProfile({
        name: 'Clean-1',
        mixedPort: 24100,
        dnsPort: 34100,
        authorizedMounts: [
          { id: 'm1', hostPath: projectDir, guestAlias: 'app-repo', readOnly: false },
        ],
      });
      const p2 = makeProfile({
        name: 'Clean-2',
        mixedPort: 24101,
        dnsPort: 34101,
        exitIp: '203.0.113.20',
        countryCode: 'GB',
        expectedCountryCode: 'GB',
        timezone: 'Europe/London',
        existingProfiles: [p1],
      });

      await writeStateFixture(dataDir, { profiles: [p1, p2] });

      const res = await runCliCommand(['audit', '--json'], { dataDir });
      expect(res.exitCode).toBe(0);
      const report = FleetAuditReportSchema.parse(JSON.parse(res.stdout));
      expect(report.totalProfiles).toBe(2);
      expect(report.scorePercent).toBe(100);
      expect(report.findings).toEqual([]);
    });

    it('returns exitCode 1 on duplicate MAC address, hostname, subnet slot, or forbidden mount', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-audit-bad-');
      const fakeHome = await makeTempDir('claudedeck-fake-home-');
      const fakeSsh = path.join(fakeHome, '.ssh');
      await fsp.mkdir(fakeSsh, { recursive: true });

      const p1 = makeProfile({
        name: 'Dup-1',
        mixedPort: 24100,
        dnsPort: 34100,
      });
      const p2 = makeProfile({
        name: 'Dup-2',
        // 24350 wraps to identical /30 subnet slot 1 as 24100!
        mixedPort: 24350,
        dnsPort: 34101,
        authorizedMounts: [
          { id: 'bad-mount', hostPath: fakeSsh, guestAlias: 'ssh-keys', readOnly: true },
        ],
        existingProfiles: [p1],
      });

      // Inject deliberate duplicate hostname and duplicate MAC address
      p2.fingerprint = {
        ...p2.fingerprint,
        hostname: p1.fingerprint.hostname,
        macAddress: p1.fingerprint.macAddress,
      };

      await writeStateFixture(dataDir, { profiles: [p1, p2] });

      const jsonRes = await runCliCommand(['audit', '--json'], {
        dataDir,
        homeDir: fakeHome,
      });
      expect(jsonRes.exitCode).toBe(1);

      const report = FleetAuditReportSchema.parse(JSON.parse(jsonRes.stdout));
      const criticalFindings = report.findings.filter((f) => f.severity === 'critical');
      expect(criticalFindings.length).toBeGreaterThanOrEqual(4);
      expect(criticalFindings.some((f) => f.summary.includes('Duplicate hostname'))).toBe(true);
      expect(criticalFindings.some((f) => f.summary.includes('Duplicate MAC address'))).toBe(true);
      expect(criticalFindings.some((f) => f.summary.includes('/30 virtual subnet slot'))).toBe(true);
      expect(criticalFindings.some((f) => f.category === 'mount-isolation')).toBe(true);

      // Text mode also exits 1, surfaces critical findings, and redacts raw mount paths & host $HOME
      const realFakeHome = await fsp.realpath(fakeHome);
      expect(jsonRes.stdout).not.toContain(fakeHome);
      expect(jsonRes.stdout).not.toContain(realFakeHome);
      expect(jsonRes.stdout).not.toContain(fakeSsh);
      expect(jsonRes.stdout).toContain('/workspace/projects/ssh-keys');

      const textRes = await runCliCommand(['audit'], { dataDir, homeDir: fakeHome });
      expect(textRes.exitCode).toBe(1);
      expect(textRes.stdout).toContain('[CRITICAL]');
      expect(textRes.stdout).not.toContain(fakeHome);
      expect(textRes.stdout).not.toContain(realFakeHome);
      expect(textRes.stdout).not.toContain(fakeSsh);
      expect(textRes.stdout).toContain('/workspace/projects/ssh-keys');
    });
  });

  describe('inspect command', () => {
    it('is strictly read-only by default, materializes only with --write-bundle, redacts raw host paths to /workspace/projects/<alias>, and exposes zero secrets', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-inspect-');
      const projectDir = await makeTempDir('claudedeck-proj-api-');
      const realProjectDir = await fsp.realpath(projectDir);

      const profile = makeProfile({
        id: 'aaaaaaaa-1111-4111-8111-111111111111',
        name: 'Inspect-US',
        mixedPort: 24105,
        dnsPort: 34105,
        exitIp: '198.51.100.55',
        countryCode: 'US',
        timezone: 'America/New_York',
        authorizedMounts: [
          {
            id: 'mount-api',
            hostPath: projectDir,
            guestAlias: 'backend-api',
            readOnly: false,
          },
        ],
        remoteVps: {
          endpointUrl: 'wss://vps.example.com:8443',
          pinnedCertSha256: 'AA:'.repeat(31) + 'BB',
          credentialSecretId: 'vault-secret-vps-token-DO-NOT-EXPOSE',
        },
      });

      await writeStateFixture(dataDir, { profiles: [profile] });

      // 1. Default inspect is strictly READ-ONLY (never writes runtimes/<id>)
      const readOnlyRes = await runCliCommand(['inspect', 'aaaaaaaa', '--json'], { dataDir });
      expect(readOnlyRes.exitCode).toBe(0);
      expect(readOnlyRes.stderr).toBe('');
      expect(fs.existsSync(path.join(dataDir, 'runtimes', profile.id))).toBe(false);
      expect(readOnlyRes.stdout).not.toContain(projectDir);
      expect(readOnlyRes.stdout).not.toContain(realProjectDir);
      const readOnlyReport = JSON.parse(readOnlyRes.stdout) as ProfileInspectionReport;
      expect(readOnlyReport.bundleMaterialized).toBe(false);
      expect(readOnlyReport.authorizedMounts[0]?.hostPath).toBe('/workspace/projects/backend-api');

      // 2. Explicit --write-bundle materializes files to disk while still redacting raw hostPath in CLI output
      const jsonRes = await runCliCommand(['inspect', 'aaaaaaaa', '--write-bundle', '--json'], {
        dataDir,
      });
      expect(jsonRes.exitCode).toBe(0);
      expect(jsonRes.stderr).toBe('');
      expect(fs.existsSync(path.join(dataDir, 'runtimes', profile.id, 'nftables.conf'))).toBe(true);

      // Strict zero-secret-leak & zero-raw-host-path assertions across serialized JSON
      expect(jsonRes.stdout).not.toContain('SUPER_SECRET_VLESS_UUID_DO_NOT_LEAK');
      expect(jsonRes.stdout).not.toContain('SUPER_SECRET_PROXY_PASSWORD_999');
      expect(jsonRes.stdout).not.toContain('SECRET_REALITY_PUBKEY_XYZ');
      expect(jsonRes.stdout).not.toContain('vault-secret-ref-proxy-001');
      expect(jsonRes.stdout).not.toContain('vault-secret-vps-token-DO-NOT-EXPOSE');
      expect(jsonRes.stdout).not.toContain(projectDir);
      expect(jsonRes.stdout).not.toContain(realProjectDir);

      const report = JSON.parse(jsonRes.stdout) as ProfileInspectionReport;
      expect(report.bundleMaterialized).toBe(true);
      expect(report.authorizedMounts).toHaveLength(1);
      expect(report.authorizedMounts[0]).toMatchObject({
        guestAlias: 'backend-api',
        guestPath: '/workspace/projects/backend-api',
        hostPath: '/workspace/projects/backend-api',
        valid: true,
        validationError: null,
      });

      // Verify guest-env.json
      const guestEnv = report.artifacts['guest-env.json'];
      expect(guestEnv).not.toBeNull();
      expect(guestEnv?.TZ).toBe('America/New_York');
      expect(guestEnv?.LANG).toBe('en_US.UTF-8');
      expect(guestEnv?.LC_ALL).toBe('en_US.UTF-8');
      expect(guestEnv?.ALL_PROXY).toBe(`socks5h://${report.network.proxyGatewayIp}:24105`);

      // Verify nftables.conf fail-closed rules + DNS :53 DNAT
      expect(report.artifacts['nftables.conf']).toContain('policy drop');
      expect(report.artifacts['nftables.conf']).toContain(
        `dnat ip to ${report.network.proxyGatewayIp}:34105`,
      );

      // Verify lima-base.yaml contains strictly /workspace/projects/backend-api (redacted) and hostResolver disabled
      expect(report.artifacts['lima-base.yaml']).toContain('/workspace/projects/backend-api');
      expect(report.artifacts['lima-base.yaml']).not.toContain(projectDir);
      expect(report.artifacts['lima-base.yaml']).not.toContain(realProjectDir);
      expect(report.artifacts['lima-base.yaml']).toContain('loadDotSSHPubKeys: false');
      expect(report.artifacts['lima-base.yaml']).toContain('enabled: false');

      // Verify chromium-flags.json contains proxy-server & host-resolver-rules
      expect(report.artifacts['chromium-flags.json'].args).toContain(
        `--proxy-server=socks5://${report.network.proxyGatewayIp}:24105`,
      );
      expect(report.artifacts['chromium-flags.json'].args).toContain(
        '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
      );

      // Text output also contains /workspace/projects/backend-api and zero secrets or raw host paths
      const textRes = await runCliCommand(['inspect', 'Inspect-US'], { dataDir });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.stdout).toContain('/workspace/projects/backend-api');
      expect(textRes.stdout).not.toContain(projectDir);
      expect(textRes.stdout).not.toContain(realProjectDir);
      expect(textRes.stdout).toContain('--- guest-env.json ---');
      expect(textRes.stdout).toContain('--- nftables.conf ---');
      expect(textRes.stdout).toContain('--- lima-base.yaml ---');
      expect(textRes.stdout).toContain('--- chromium-flags.json ---');
      expect(textRes.stdout).not.toContain('SUPER_SECRET');
      expect(textRes.stdout).not.toContain('vault-secret-vps-token-DO-NOT-EXPOSE');
    });

    it('blocks --write-bundle on missing proxy target, country mismatch, stale geo verification, or unreadable existing files cleanly', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-write-gates-');
      const staleIso = new Date(Date.now() - 45 * 60 * 1000).toISOString();

      const pMissingProxy = makeProfile({
        id: 'ffff1111-1111-4111-8111-111111111111',
        name: 'Gate-Missing-Proxy',
        mixedPort: 24130,
        dnsPort: 34130,
        proxyTargetId: 'deleted-node-999',
      });
      const pWrongCountry = makeProfile({
        id: 'ffff2222-2222-4222-8222-222222222222',
        name: 'Gate-Wrong-Country',
        mixedPort: 24131,
        dnsPort: 34131,
        expectedCountryCode: 'US',
        countryCode: 'DE',
        existingProfiles: [pMissingProxy],
      });
      const pStaleGeo = makeProfile({
        id: 'ffff3333-3333-4333-8333-333333333333',
        name: 'Gate-Stale-Geo',
        mixedPort: 24132,
        dnsPort: 34132,
        lastVerifiedAt: staleIso,
        existingProfiles: [pMissingProxy, pWrongCountry],
      });
      const pUnreadableDisk = makeProfile({
        id: 'ffff4444-4444-4444-8444-444444444444',
        name: 'Gate-Unreadable-Disk',
        mixedPort: 24133,
        dnsPort: 34133,
        existingProfiles: [pMissingProxy, pWrongCountry, pStaleGeo],
      });

      await writeStateFixture(dataDir, {
        profiles: [pMissingProxy, pWrongCountry, pStaleGeo, pUnreadableDisk],
      });

      for (const name of ['Gate-Missing-Proxy', 'Gate-Wrong-Country', 'Gate-Stale-Geo']) {
        const res = await runCliCommand(['inspect', name, '--write-bundle', '--json'], { dataDir });
        expect(res.exitCode).toBe(0);
        const report = JSON.parse(res.stdout) as ProfileInspectionReport;
        expect(report.bundleMaterialized).toBe(false);
        expect(report.warnings.length).toBeGreaterThan(0);
      }
      expect(fs.existsSync(path.join(dataDir, 'runtimes', pMissingProxy.id))).toBe(false);
      expect(fs.existsSync(path.join(dataDir, 'runtimes', pWrongCountry.id))).toBe(false);
      expect(fs.existsSync(path.join(dataDir, 'runtimes', pStaleGeo.id))).toBe(false);

      // Put directories at nftables.conf and lima-base.yaml so readFileSync throws EISDIR -> caught as warnings!
      const badBundleDir = path.join(dataDir, 'runtimes', pUnreadableDisk.id);
      await fsp.mkdir(path.join(badBundleDir, 'nftables.conf'), { recursive: true });
      await fsp.mkdir(path.join(badBundleDir, 'lima-base.yaml'), { recursive: true });

      const unreadableRes = await runCliCommand(['inspect', 'Gate-Unreadable-Disk', '--json'], {
        dataDir,
      });
      expect(unreadableRes.exitCode).toBe(0);
      const unreadableReport = JSON.parse(unreadableRes.stdout) as ProfileInspectionReport;
      expect(
        unreadableReport.warnings.some((w) => /Could not read on-disk nftables\.conf/i.test(w)),
      ).toBe(true);
      expect(
        unreadableReport.warnings.some((w) => /Could not read on-disk lima-base\.yaml/i.test(w)),
      ).toBe(true);
      expect(unreadableReport.artifacts['nftables.conf']).toContain('policy drop');
      expect(unreadableReport.artifacts['lima-base.yaml']).toContain('hostResolver:');
    });

    it('skips bundle writes for unbound or running profiles, audits on-disk guest-env.json with hostUsername, and redacts raw host $HOME to <redacted-home> across list/inspect', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-home-redact-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const projectInHome = path.join(fakeHome, 'projects', 'demo-app');
      await fsp.mkdir(projectInHome, { recursive: true });

      const pUnbound = makeProfile({
        id: 'eeee1111-1111-4111-8111-111111111111',
        name: 'Inspect-Unbound',
        mixedPort: 24120,
        dnsPort: 34120,
        proxyTargetId: null,
        expectedCountryCode: null,
        exitIp: '198.51.100.60',
        countryCode: 'US',
        timezone: 'America/New_York',
      });

      const pRunning = makeProfile({
        id: 'eeee2222-2222-4222-8222-222222222222',
        name: 'Inspect-Running',
        mixedPort: 24121,
        dnsPort: 34121,
        status: 'running',
        authorizedMounts: [
          {
            id: 'mount-home-proj',
            hostPath: projectInHome,
            guestAlias: 'demo-app',
            readOnly: false,
          },
        ],
        existingProfiles: [pUnbound],
      });

      await writeStateFixture(dataDir, { profiles: [pUnbound, pRunning] });

      // 1. list --json redacts raw host $HOME substring to <redacted-home> in dataDir
      const listJson = await runCliCommand(['list', '--json'], { dataDir, homeDir: fakeHome });
      expect(listJson.exitCode).toBe(0);
      expect(listJson.stdout).not.toContain(fakeHome);
      expect(listJson.stdout).not.toContain(realFakeHome);
      expect(listJson.stdout).toContain('<redacted-home>/claudedeck-data');

      // 2. Empty list text output also redacts stateFilePath under $HOME
      const emptyDataDir = path.join(fakeHome, 'empty-data');
      const emptyList = await runCliCommand(['list'], {
        dataDir: emptyDataDir,
        homeDir: fakeHome,
      });
      expect(emptyList.exitCode).toBe(0);
      expect(emptyList.stdout).not.toContain(fakeHome);
      expect(emptyList.stdout).not.toContain(realFakeHome);
      expect(emptyList.stdout).toContain('<redacted-home>/empty-data/state.json');

      // 3. Unbound profile MUST skip writing bundle files to disk even with --write-bundle
      const unboundInspect = await runCliCommand(
        ['inspect', 'Inspect-Unbound', '--write-bundle', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
        },
      );
      expect(unboundInspect.exitCode).toBe(0);
      const unboundReport = JSON.parse(unboundInspect.stdout) as ProfileInspectionReport;
      expect(unboundReport.bundleMaterialized).toBe(false);
      expect(fs.existsSync(path.join(dataDir, 'runtimes', pUnbound.id))).toBe(false);
      expect(unboundInspect.stdout).not.toContain(fakeHome);
      expect(unboundInspect.stdout).not.toContain(realFakeHome);
      expect(unboundReport.bundleDir).toBe(`<redacted-home>/claudedeck-data/runtimes/${pUnbound.id}`);

      // 4. Running profile skips writing bundle files AND runs assertZeroHostEnvLeak (with hostUsername) on on-disk guest-env.json
      const runningBundleDir = path.join(dataDir, 'runtimes', pRunning.id);
      await fsp.mkdir(runningBundleDir, { recursive: true });
      const hostUser = os.userInfo().username;
      const taintedEnvPath = path.join(runningBundleDir, 'guest-env.json');
      await fsp.writeFile(
        taintedEnvPath,
        JSON.stringify(
          {
            HOME: '/home/dev_alex',
            USER: hostUser,
            LOGNAME: hostUser,
            LANG: 'en_US.UTF-8',
            LC_ALL: 'en_US.UTF-8',
            TZ: 'America/Los_Angeles',
            ANTHROPIC_API_KEY: 'sk-ant-tainted-disk-secret',
          },
          null,
          2,
        ),
        'utf8',
      );

      const runningInspect = await runCliCommand(
        ['inspect', 'Inspect-Running', '--write-bundle', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
        },
      );
      expect(runningInspect.exitCode).toBe(0);
      expect(runningInspect.stdout).not.toContain(fakeHome);
      expect(runningInspect.stdout).not.toContain(realFakeHome);
      expect(runningInspect.stdout).not.toContain(projectInHome);
      expect(runningInspect.stdout).not.toContain('sk-ant-tainted-disk-secret');

      const runningReport = JSON.parse(runningInspect.stdout) as ProfileInspectionReport;
      expect(runningReport.bundleMaterialized).toBe(false);
      expect(runningReport.artifacts['guest-env.json']).toBeNull();
      expect(
        runningReport.warnings.some((w) => /currently running/i.test(w)),
      ).toBe(true);
      expect(
        runningReport.warnings.some((w) => /On-disk guest-env\.json failed isolation check/i.test(w)),
      ).toBe(true);
      expect(runningReport.authorizedMounts[0]?.hostPath).toBe('/workspace/projects/demo-app');
      expect(runningReport.artifacts['lima-base.yaml']).toContain('/workspace/projects/demo-app');

      // Also verify text inspect output contains zero raw host $HOME or raw mount paths
      const runningText = await runCliCommand(['inspect', 'Inspect-Running'], {
        dataDir,
        homeDir: fakeHome,
      });
      expect(runningText.exitCode).toBe(0);
      expect(runningText.stdout).not.toContain(fakeHome);
      expect(runningText.stdout).not.toContain(realFakeHome);
      expect(runningText.stdout).not.toContain(projectInHome);
      expect(runningText.stdout).toContain('/workspace/projects/demo-app');

      // Verify tainted file on disk was NOT overwritten by inspect
      const stillOnDisk = await fsp.readFile(taintedEnvPath, 'utf8');
      expect(stillOnDisk).toContain('sk-ant-tainted-disk-secret');

      // 5. Also verify hostUsername leak alone (without ANTHROPIC_API_KEY) is caught by assertZeroHostEnvLeak
      await fsp.writeFile(
        taintedEnvPath,
        JSON.stringify({
          HOME: '/home/dev_alex',
          USER: hostUser,
          LANG: 'en_US.UTF-8',
          LC_ALL: 'en_US.UTF-8',
          TZ: 'America/Los_Angeles',
        }),
        'utf8',
      );
      const userLeakInspect = await runCliCommand(['inspect', 'Inspect-Running', '--json'], {
        dataDir,
        homeDir: fakeHome,
      });
      const userLeakReport = JSON.parse(userLeakInspect.stdout) as ProfileInspectionReport;
      expect(userLeakReport.artifacts['guest-env.json']).toBeNull();
      expect(
        userLeakReport.warnings.some((w) => /Leaked host username/i.test(w)),
      ).toBe(true);
    });
  });

  describe('dispatch command', () => {
    it('ranks eligible accounts deterministically across balanced vs priority-order and skips unverified TZ / disabled / over-quota profiles', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-dispatch-');

      // High priority (1), higher usage (70% 5h, 60% 7d)
      const pHighPriority = makeProfile({
        id: '10000000-0000-4000-8000-000000000001',
        name: 'Primary-Heavy',
        mixedPort: 24110,
        dnsPort: 34110,
        exitIp: '198.51.100.1',
        countryCode: 'US',
        timezone: 'America/Los_Angeles',
        autoDispatch: true,
        priority: 1,
        fiveHourUsagePercent: 70,
        sevenDayUsagePercent: 60,
      });

      // Lower priority (20), plenty of headroom (10% 5h, 15% 7d)
      const pHeadroom = makeProfile({
        id: '20000000-0000-4000-8000-000000000002',
        name: 'Secondary-Fresh',
        mixedPort: 24111,
        dnsPort: 34111,
        exitIp: '198.51.100.2',
        countryCode: 'GB',
        expectedCountryCode: 'GB',
        timezone: 'Europe/London',
        autoDispatch: true,
        priority: 20,
        fiveHourUsagePercent: 10,
        sevenDayUsagePercent: 15,
        existingProfiles: [pHighPriority],
      });

      // Unverified timezone — MUST be skipped even though usage is 0% and priority is 1!
      const pUnverifiedTz = makeProfile({
        id: '30000000-0000-4000-8000-000000000003',
        name: 'Unverified-TZ',
        mixedPort: 24112,
        dnsPort: 34112,
        exitIp: '198.51.100.3',
        countryCode: 'US',
        timezone: null,
        autoDispatch: true,
        priority: 1,
        fiveHourUsagePercent: 0,
        sevenDayUsagePercent: 0,
        existingProfiles: [pHighPriority, pHeadroom],
      });

      // autoDispatch disabled — MUST be skipped
      const pDisabled = makeProfile({
        id: '40000000-0000-4000-8000-000000000004',
        name: 'Manual-Only',
        mixedPort: 24113,
        dnsPort: 34113,
        exitIp: '198.51.100.4',
        countryCode: 'US',
        timezone: 'America/Chicago',
        autoDispatch: false,
        priority: 1,
        fiveHourUsagePercent: 0,
        sevenDayUsagePercent: 0,
        existingProfiles: [pHighPriority, pHeadroom, pUnverifiedTz],
      });

      // Over 5h threshold (95% >= 90%) — MUST be skipped
      const pExhausted = makeProfile({
        id: '50000000-0000-4000-8000-000000000005',
        name: 'Quota-Exhausted',
        mixedPort: 24114,
        dnsPort: 34114,
        exitIp: '198.51.100.5',
        countryCode: 'US',
        timezone: 'America/New_York',
        autoDispatch: true,
        priority: 1,
        fiveHourUsagePercent: 95,
        sevenDayUsagePercent: 30,
        existingProfiles: [pHighPriority, pHeadroom, pUnverifiedTz, pDisabled],
      });

      await writeStateFixture(dataDir, {
        profiles: [pHighPriority, pHeadroom, pUnverifiedTz, pDisabled, pExhausted],
      });

      // 1. Balanced strategy chooses Secondary-Fresh (more remaining headroom)
      const balancedRes = await runCliCommand(['dispatch', '--strategy', 'balanced', '--json'], {
        dataDir,
      });
      expect(balancedRes.exitCode).toBe(0);
      const balanced = AccountDispatchDecisionSchema.parse(JSON.parse(balancedRes.stdout));
      expect(balanced.selectedProfileId).toBe(pHeadroom.id);
      expect(balanced.selectedProfileName).toBe('Secondary-Fresh');
      expect(balanced.rankedCandidates.map((c) => c.profileId)).toEqual([
        pHeadroom.id,
        pHighPriority.id,
      ]);
      expect(balanced.skippedProfiles).toHaveLength(3);
      expect(
        balanced.skippedProfiles.find((s) => s.profileId === pUnverifiedTz.id)?.reason,
      ).toMatch(/IANA timezone/i);
      expect(balanced.skippedProfiles.find((s) => s.profileId === pDisabled.id)?.reason).toMatch(
        /auto-dispatch/i,
      );
      expect(balanced.skippedProfiles.find((s) => s.profileId === pExhausted.id)?.reason).toMatch(
        /5h rolling quota/i,
      );

      // 2. Priority-order strategy chooses Primary-Heavy (priority 1 < priority 20)
      const priorityRes = await runCliCommand(
        ['dispatch', '--strategy=priority-order', '--json'],
        { dataDir },
      );
      expect(priorityRes.exitCode).toBe(0);
      const priorityDecision = AccountDispatchDecisionSchema.parse(
        JSON.parse(priorityRes.stdout),
      );
      expect(priorityDecision.selectedProfileId).toBe(pHighPriority.id);
      expect(priorityDecision.rankedCandidates.map((c) => c.profileId)).toEqual([
        pHighPriority.id,
        pHeadroom.id,
      ]);

      // 3. Text output prints chosen profile + skipped reasons
      const textRes = await runCliCommand(['dispatch', '--strategy', 'balanced'], { dataDir });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.stdout).toContain('Selected Profile:  Secondary-Fresh');
      expect(textRes.stdout).toContain('Skipped Profiles:');
      expect(textRes.stdout).toContain('Unverified-TZ');

      // 4. Returns exitCode 1 if no profile qualifies (delegating directly to selectNextClaudeAccount)
      const pStopping = makeProfile({
        id: '60000000-0000-4000-8000-000000000006',
        name: 'Stopping-Profile',
        mixedPort: 24115,
        dnsPort: 34115,
        status: 'stopping',
        existingProfiles: [pHighPriority, pHeadroom, pUnverifiedTz, pDisabled, pExhausted],
      });
      const pUnauthorized = makeProfile({
        id: '70000000-0000-4000-8000-000000000007',
        name: 'Unauthorized-Profile',
        mixedPort: 24116,
        dnsPort: 34116,
        existingProfiles: [pHighPriority, pHeadroom, pUnverifiedTz, pDisabled, pExhausted, pStopping],
      });
      pUnauthorized.claudeAccount = {
        ...pUnauthorized.claudeAccount,
        desktopAuthorized: false,
        codeAuthorized: false,
      };
      const pInvalidTz = makeProfile({
        id: '80000000-0000-4000-8000-000000000008',
        name: 'InvalidTZ-Profile',
        mixedPort: 24117,
        dnsPort: 34117,
        exitIp: null,
        timezone: '+08:00',
        existingProfiles: [
          pHighPriority,
          pHeadroom,
          pUnverifiedTz,
          pDisabled,
          pExhausted,
          pStopping,
          pUnauthorized,
        ],
      });
      const pWrongCountry = makeProfile({
        id: '90000000-0000-4000-8000-000000000009',
        name: 'WrongCountry-Profile',
        mixedPort: 24118,
        dnsPort: 34118,
        exitIp: null,
        timezone: null,
        expectedCountryCode: 'US',
        countryCode: 'DE',
        existingProfiles: [
          pHighPriority,
          pHeadroom,
          pUnverifiedTz,
          pDisabled,
          pExhausted,
          pStopping,
          pUnauthorized,
          pInvalidTz,
        ],
      });

      await writeStateFixture(dataDir, {
        profiles: [pUnverifiedTz, pDisabled, pStopping, pUnauthorized, pInvalidTz, pWrongCountry],
      });
      const noneRes = await runCliCommand(['dispatch', '--json'], { dataDir });
      expect(noneRes.exitCode).toBe(1);
      const noneDecision = AccountDispatchDecisionSchema.parse(JSON.parse(noneRes.stdout));
      expect(noneDecision.selectedProfileId).toBeNull();
      expect(noneDecision.skippedProfiles).toHaveLength(6);
      expect(
        noneDecision.skippedProfiles.find((s) => s.profileId === pStopping.id)?.reason,
      ).toMatch(/stopping/i);
      expect(
        noneDecision.skippedProfiles.find((s) => s.profileId === pUnauthorized.id)?.reason,
      ).toMatch(/authorized/i);

      // Even with --allow-unverified-egress, invalid non-empty TZ and contradicting country are rejected
      const allowUnverifiedRes = await runCliCommand(
        ['dispatch', '--allow-unverified-egress', '--json'],
        { dataDir },
      );
      expect(allowUnverifiedRes.exitCode).toBe(0);
      const allowDecision = AccountDispatchDecisionSchema.parse(
        JSON.parse(allowUnverifiedRes.stdout),
      );
      expect(allowDecision.selectedProfileId).toBe(pUnverifiedTz.id);
      expect(
        allowDecision.skippedProfiles.find((s) => s.profileId === pInvalidTz.id)?.reason,
      ).toMatch(/IANA timezone/i);
      expect(
        allowDecision.skippedProfiles.find((s) => s.profileId === pWrongCountry.id)?.reason,
      ).toMatch(/country mismatch/i);
    });
  });

  describe('verify command', () => {
    it('verifies live egress through a real local HTTP proxy + mock GeoIP server and fails closed when offline or unbound', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-verify-');

      // 1. Mock GeoIP endpoint
      const geoServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ip: '198.51.100.77',
            country_code: 'US',
            country_name: 'United States',
            city: 'Los Angeles',
            asn: 'AS13335',
            timezone: 'America/Los_Angeles',
          }),
        );
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      // 2. Real local HTTP proxy (supports both CONNECT and absolute-URI forward requests)
      let proxiedRequestCount = 0;
      const proxyServer = http.createServer((clientReq, clientRes) => {
        proxiedRequestCount += 1;
        const targetUrl = new URL(clientReq.url ?? '/', `http://127.0.0.1:${geoPort}`);
        const upstreamReq = http.request(
          {
            host: targetUrl.hostname,
            port: Number(targetUrl.port || 80),
            method: clientReq.method,
            path: `${targetUrl.pathname}${targetUrl.search}`,
            headers: { Host: targetUrl.host },
          },
          (upstreamRes) => {
            clientRes.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
            upstreamRes.pipe(clientRes);
          },
        );
        upstreamReq.on('error', () => {
          clientRes.writeHead(502);
          clientRes.end('Bad Gateway');
        });
        clientReq.pipe(upstreamReq);
      });

      proxyServer.on('connect', (req, clientSocket, head) => {
        proxiedRequestCount += 1;
        const [rawHost, rawPort] = (req.url ?? '').split(':');
        const targetHost = rawHost || '127.0.0.1';
        const targetPort = Number.parseInt(rawPort ?? '80', 10);
        const upstreamSocket = net.connect(targetPort, targetHost, () => {
          clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) upstreamSocket.write(head);
          upstreamSocket.pipe(clientSocket);
          clientSocket.pipe(upstreamSocket);
        });
        upstreamSocket.on('error', () => clientSocket.destroy());
      });

      serversToClose.push(proxyServer);
      const proxyPort = await listenOnRandomLocalPort(proxyServer);
      const offlinePort = await getUnusedLocalPort();

      const pLive = makeProfile({
        id: 'bbbbbbbb-1111-4111-8111-111111111111',
        name: 'Verify-Live',
        mixedPort: proxyPort,
        dnsPort: 34200,
        expectedCountryCode: 'US',
      });
      const pOffline = makeProfile({
        id: 'cccccccc-1111-4111-8111-111111111111',
        name: 'Verify-Offline',
        mixedPort: offlinePort,
        dnsPort: 34201,
        expectedCountryCode: 'US',
        existingProfiles: [pLive],
      });
      const pUnbound = makeProfile({
        id: 'dddddddd-1111-4111-8111-111111111111',
        name: 'Verify-Unbound',
        mixedPort: 24202,
        dnsPort: 34202,
        proxyTargetId: null,
        existingProfiles: [pLive, pOffline],
      });

      await writeStateFixture(dataDir, { profiles: [pLive, pOffline, pUnbound] });
      const endpointUrl = `http://127.0.0.1:${geoPort}/geo`;

      // Live proxy verification (JSON)
      const okJson = await runCliCommand(
        ['verify', 'Verify-Live', '--endpoint', endpointUrl, '--json'],
        { dataDir },
      );
      expect(okJson.exitCode).toBe(0);
      expect(proxiedRequestCount).toBeGreaterThanOrEqual(1);
      const okPayload = JSON.parse(okJson.stdout) as {
        ok: boolean;
        egress: {
          exitIp: string;
          countryCode: string;
          timezone: string;
          alignedLocale: string;
        };
      };
      expect(okPayload.ok).toBe(true);
      expect(okPayload.egress.exitIp).toBe('198.51.100.77');
      expect(okPayload.egress.countryCode).toBe('US');
      expect(okPayload.egress.timezone).toBe('America/Los_Angeles');
      expect(okPayload.egress.alignedLocale).toBe('en_US.UTF-8');

      // Live proxy verification (text)
      const okText = await runCliCommand(
        ['verify', 'bbbbbbbb', '--endpoint', endpointUrl],
        { dataDir },
      );
      expect(okText.exitCode).toBe(0);
      expect(okText.stdout).toContain('VERIFIED');
      expect(okText.stdout).toContain('198.51.100.77');
      expect(okText.stdout).toContain('US (United States)');
      expect(okText.stdout).toContain('America/Los_Angeles');
      expect(okText.stdout).toContain('en_US.UTF-8');

      // Offline listener MUST fail closed with clear message
      const offlineRes = await runCliCommand(
        ['verify', 'Verify-Offline', '--endpoint', endpointUrl],
        { dataDir },
      );
      expect(offlineRes.exitCode).toBe(1);
      expect(offlineRes.stdout).toContain('FAILED (fail-closed)');
      expect(offlineRes.stdout).toMatch(/Connection refused|fail-closed/i);

      // Unbound profile MUST fail closed immediately
      const unboundRes = await runCliCommand(['verify', 'Verify-Unbound'], { dataDir });
      expect(unboundRes.exitCode).toBe(1);
      expect(unboundRes.stderr).toContain('no bound proxy');

      // Missing bound proxy target (dangling targetId) MUST fail closed early without invoking verifyExitFn
      const pMissingTarget = makeProfile({
        id: 'eeeeeeee-1111-4111-8111-111111111111',
        name: 'Verify-Missing-Target',
        mixedPort: proxyPort,
        dnsPort: 34203,
        proxyTargetId: 'deleted-node-id-999',
        existingProfiles: [pLive, pOffline, pUnbound],
      });
      await writeStateFixture(dataDir, { profiles: [pMissingTarget] });

      let verifyInvoked = false;
      const missingJsonRes = await runCliCommand(['verify', 'Verify-Missing-Target', '--json'], {
        dataDir,
        verifyExitFn: async () => {
          verifyInvoked = true;
          throw new Error('Should not be called when boundProxy.missingTarget is true');
        },
      });
      expect(missingJsonRes.exitCode).toBe(1);
      expect(verifyInvoked).toBe(false);
      const missingJsonPayload = JSON.parse(missingJsonRes.stdout) as {
        ok: boolean;
        error: string;
        egress: null;
      };
      expect(missingJsonPayload.ok).toBe(false);
      expect(missingJsonPayload.egress).toBeNull();
      expect(missingJsonPayload.error).toMatch(/missing proxy/i);

      const missingTextRes = await runCliCommand(['verify', 'Verify-Missing-Target'], {
        dataDir,
        verifyExitFn: async () => {
          verifyInvoked = true;
          throw new Error('Should not be called');
        },
      });
      expect(missingTextRes.exitCode).toBe(1);
      expect(verifyInvoked).toBe(false);
      expect(missingTextRes.stderr).toMatch(/missing proxy/i);
    });
  });
});
