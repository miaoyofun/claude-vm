import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import {
  AccountDispatchDecisionSchema,
  DeckStateSchema,
  FleetAuditReportSchema,
  resolveEffectiveDisplayScale,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
} from '@claudedeck/shared';
import {
  CLI_VERSION,
  persistVerifiedGeoPatchesToStateFile,
  redactHostHome,
  redactHostPaths,
  renderLimaPreviewYaml,
  replaceLiteralAll,
} from './commands.js';
import {
  handleFilesCommand,
  handlePullCommand,
  handlePushCommand,
  handleSnapshotCommand,
  handleUpgradeGuestCommand,
  readDeckState,
  resolveDataDir,
  runCliCommand,
  type BackupExportReport,
  type BackupVerifyReport,
  type BatchVerifyReport,
  type CliAskReport,
  type CliExecReport,
  type CliFilesReport,
  type CliPullReport,
  type CliPushReport,
  type CliSnapshotReport,
  type CliTranslateReport,
  type CliUpgradeGuestReport,
  type DoctorReport,
  type GuestClaudeExecRequest,
  type ProfileInspectionReport,
  type ProfileListItem,
  type PruneReport,
} from './index.js';

let nextCliTestPortCursor = 46_000 + (process.pid % 4_000);

async function listenOnRandomLocalPort(server: http.Server | net.Server): Promise<number> {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const candidatePort = 41_000 + ((nextCliTestPortCursor++ - 41_000) % 20_000);
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(candidatePort, '127.0.0.1');
      });
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        return addr.port;
      }
      throw new Error('Failed to obtain bound port');
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EADDRINUSE') {
        continue;
      }
      throw err;
    }
  }
  throw new Error('Exhausted safe CLI test port candidates in 41000..60999');
}

async function getUnusedLocalPort(): Promise<number> {
  const maxAttempts = 5;
  let lastError: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      const port = await new Promise<number>((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
          const addr = srv.address();
          if (typeof addr !== 'object' || addr === null || addr.port <= 0) {
            srv.close(() => reject(new Error('Failed to obtain ephemeral port')));
            return;
          }
          const boundPort = addr.port;
          srv.close((err) => {
            if (err) {
              reject(err);
              return;
            }
            resolve(boundPort);
          });
        });
      });

      // Confirm nothing immediately claimed the released ephemeral port on 127.0.0.1
      const isFree = await new Promise<boolean>((resolve) => {
        const probe = net.connect({ host: '127.0.0.1', port, timeout: 150 });
        probe.once('connect', () => {
          probe.destroy();
          resolve(false);
        });
        probe.once('timeout', () => {
          probe.destroy();
          resolve(true);
        });
        probe.once('error', () => {
          probe.destroy();
          resolve(true);
        });
      });
      if (isFree) {
        return port;
      }
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError instanceof Error
    ? lastError
    : new Error('Unable to allocate an unused local port');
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
  translationSettings?: Record<string, unknown>;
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
  localeMode?: Profile['geo']['localeMode'];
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
      localeMode: overrides.localeMode ?? 'en_US',
      resolvedExitIp: overrides.exitIp !== undefined ? overrides.exitIp : '198.51.100.10',
      resolvedCountryCode: overrides.countryCode !== undefined ? overrides.countryCode : 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS13335',
      resolvedTimezone:
        overrides.timezone !== undefined ? overrides.timezone : 'America/Los_Angeles',
      resolvedLocale:
        overrides.locale ?? (overrides.localeMode === 'zh_CN' ? 'zh_CN.UTF-8' : 'en_US.UTF-8'),
      resolvedBrowserLang: overrides.localeMode === 'zh_CN' ? 'zh-CN' : 'en-US',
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
      egressLockMode: 'strict-ip',
      enableSameTzFailover: false,
      standbyNodeIds: [],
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
      rateLimitedUntil: null,
      lastTelemetryAt: null,
      telemetrySource: 'manual',
      activeSessionCount: overrides.activeSessionCount ?? 0,
    },
    status: overrides.status ?? 'stopped',
    lastError: null,
    createdAt: now,
    updatedAt: now,
  };
}

function makeSecretBearingProxyNode(
  id = 'node-us-1',
  name = 'US-SiliconValley',
  server = '203.0.113.50',
): ProxyNode {
  return {
    id,
    name,
    sourceId: 'src-sub-1',
    protocol: 'vless',
    server,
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
    verifiedExitIp: null,
    verifiedCountryCode: null,
    verifiedTimezone: null,
  };
}

function makeProxySource(): ProxySource {
  return {
    id: 'src-sub-1',
    name: 'PrimarySub',
    kind: 'subscription-url',
    nodeCount: 1,
    secretRefId: 'vault-secret-ref-sub-url-001',
    autoRefreshMinutes: 0,
    lastRefreshError: null,
    subscriptionQuota: null,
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
      ...(fixture.translationSettings !== undefined
        ? { translationSettings: fixture.translationSettings }
        : {}),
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
          env: { CLAUDE_VM_DATA_DIR: '/custom/claude-vm-data' },
          platform: 'darwin',
          homeDir: '/Users/alice',
        }),
      ).toBe(path.resolve('/custom/claude-vm-data'));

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
      ).toBe('/Users/alice/Library/Application Support/Claude-VM/claude-vm-data');

      expect(
        resolveDataDir({
          env: { APPDATA: '/win/AppData/Roaming' },
          platform: 'win32',
          homeDir: '/win',
        }),
      ).toBe(path.join('/win/AppData/Roaming', 'Claude-VM', 'claude-vm-data'));

      expect(
        resolveDataDir({
          env: { XDG_CONFIG_HOME: '/home/alice/.xdg' },
          platform: 'linux',
          homeDir: '/home/alice',
        }),
      ).toBe('/home/alice/.xdg/Claude-VM/claude-vm-data');

      expect(
        resolveDataDir({
          env: {},
          platform: 'linux',
          homeDir: '/home/alice',
        }),
      ).toBe('/home/alice/.config/Claude-VM/claude-vm-data');
    });

    it('supports help, --help, --version, and rejects unknown commands with exitCode 2', async () => {
      const helpRes = await runCliCommand(['--help']);
      expect(helpRes.exitCode).toBe(0);
      expect(helpRes.stdout).toContain('Claude-VM CLI');
      expect(helpRes.stdout).toContain('list');
      expect(helpRes.stdout).toContain('audit');
      expect(helpRes.stdout).toContain('doctor');
      expect(helpRes.stdout).toContain('verify');
      expect(helpRes.stdout).toContain('verify --all');
      expect(helpRes.stdout).toContain('translate');
      expect(helpRes.stdout).toContain('ask');
      expect(helpRes.stdout).toContain('shell');
      expect(helpRes.stdout).toContain('exec');
      expect(helpRes.stdout).toContain('files');
      expect(helpRes.stdout).toContain('pull');
      expect(helpRes.stdout).toContain('push');
      expect(helpRes.stdout).toContain('snapshot');
      expect(helpRes.stdout).toContain('upgrade-guest');
      expect(helpRes.stdout).toContain('prune');
      expect(helpRes.stdout).toContain('backup export');
      expect(helpRes.stdout).toContain('backup verify');
      expect(helpRes.stdout).toContain('inspect');
      expect(helpRes.stdout).toContain('dispatch');

      const verRes = await runCliCommand(['--version']);
      expect(verRes.exitCode).toBe(0);
      expect(verRes.stdout).toBe(`claude-vm v${CLI_VERSION}\n`);
      expect(CLI_VERSION).toBe('0.2.0');

      const badRes = await runCliCommand(['nonexistent-cmd']);
      expect(badRes.exitCode).toBe(2);
      expect(badRes.stderr).toContain('Unknown command');
    });

    it('keeps CLI_VERSION === 0.2.0 in lockstep across root, apps/*, and all packages/* package.json files', async () => {
      expect(CLI_VERSION).toBe('0.2.0');

      const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));
      const relativePackageJsonPaths = [
        'package.json',
        'apps/desktop/package.json',
        'apps/server/package.json',
        'packages/shared/package.json',
        'packages/fingerprint/package.json',
        'packages/proxy-core/package.json',
        'packages/tunnel/package.json',
        'packages/runtime-driver/package.json',
        'packages/cli/package.json',
      ];

      // Also verify every directory under packages/* is covered dynamically
      const packagesRoot = path.join(repoRoot, 'packages');
      const packageDirs = await fsp.readdir(packagesRoot, { withFileTypes: true });
      for (const dirent of packageDirs) {
        if (dirent.isDirectory()) {
          const rel = `packages/${dirent.name}/package.json`;
          if (!relativePackageJsonPaths.includes(rel)) {
            relativePackageJsonPaths.push(rel);
          }
        }
      }

      for (const relPath of relativePackageJsonPaths) {
        const fullPath = path.join(repoRoot, relPath);
        const parsed = JSON.parse(await fsp.readFile(fullPath, 'utf8')) as {
          name?: string;
          version?: string;
        };
        expect(parsed.version, `${relPath} version`).toBe('0.2.0');
        expect(parsed.version, `${relPath} matches CLI_VERSION`).toBe(CLI_VERSION);
      }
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
        proxyTargetId: 'node-us-1',
        email: 'clean1@example.com',
        authorizedMounts: [
          { id: 'm1', hostPath: projectDir, guestAlias: 'app-repo', readOnly: false },
        ],
      });
      const p2 = makeProfile({
        name: 'Clean-2',
        mixedPort: 24101,
        dnsPort: 34101,
        proxyTargetId: 'node-gb-1',
        email: 'clean2@example.com',
        exitIp: '203.0.113.20',
        countryCode: 'GB',
        expectedCountryCode: 'GB',
        timezone: 'Europe/London',
        existingProfiles: [p1],
      });

      await writeStateFixture(dataDir, {
        profiles: [p1, p2],
        proxyNodes: [
          makeSecretBearingProxyNode('node-us-1', 'US-SiliconValley', '203.0.113.50'),
          makeSecretBearingProxyNode('node-gb-1', 'GB-London', '198.51.100.88'),
        ],
      });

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

      // Verify chromium-flags.json contains proxy-server & gateway-excluding host-resolver-rules
      expect(report.artifacts['chromium-flags.json'].args).toContain(
        `--proxy-server=socks5://${report.network.proxyGatewayIp}:24105`,
      );
      expect(report.artifacts['chromium-flags.json'].args).toContain(
        '--proxy-bypass-list=<-loopback>',
      );
      expect(report.artifacts['chromium-flags.json'].args).toContain(
        `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE ${report.network.proxyGatewayIp}`,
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

    it('supports inspect and inspect --write-bundle cleanly on opt-in localeMode: zh_CN profiles', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-inspect-zhcn-');
      const zhProfile = makeProfile({
        id: 'bbbbbbbb-2222-4222-8222-222222222222',
        name: 'Inspect-ZH-CN',
        mixedPort: 24140,
        dnsPort: 34140,
        exitIp: '203.0.113.88',
        countryCode: 'SG',
        expectedCountryCode: 'SG',
        timezone: 'Asia/Singapore',
        localeMode: 'zh_CN',
      });

      await writeStateFixture(dataDir, { profiles: [zhProfile] });

      // 1. Read-only inspect succeeds with zero warnings and emits zh_CN.UTF-8 guest env preview
      const previewRes = await runCliCommand(['inspect', 'Inspect-ZH-CN', '--json'], { dataDir });
      expect(previewRes.exitCode).toBe(0);
      expect(previewRes.stderr).toBe('');
      const previewReport = JSON.parse(previewRes.stdout) as ProfileInspectionReport;
      expect(previewReport.bundleMaterialized).toBe(false);
      expect(previewReport.warnings).toEqual([]);
      expect(previewReport.artifacts['guest-env.json']).toMatchObject({
        TZ: 'Asia/Singapore',
        LANG: 'zh_CN.UTF-8',
        LC_ALL: 'zh_CN.UTF-8',
        LANGUAGE: 'zh_CN',
      });

      // 2. inspect --write-bundle materializes and verifies on-disk zh_CN guest-env.json cleanly
      const writeRes = await runCliCommand(
        ['inspect', 'Inspect-ZH-CN', '--write-bundle', '--json'],
        { dataDir },
      );
      expect(writeRes.exitCode).toBe(0);
      expect(writeRes.stderr).toBe('');
      const writeReport = JSON.parse(writeRes.stdout) as ProfileInspectionReport;
      expect(writeReport.bundleMaterialized).toBe(true);
      expect(writeReport.warnings).toEqual([]);
      expect(writeReport.artifacts['guest-env.json']).toMatchObject({
        TZ: 'Asia/Singapore',
        LANG: 'zh_CN.UTF-8',
        LC_ALL: 'zh_CN.UTF-8',
        LANGUAGE: 'zh_CN',
      });
      expect(writeReport.artifacts['chromium-flags.json'].args).toContain('--lang=zh-CN');

      // 3. Subsequent read-only inspect validates the existing on-disk zh_CN guest-env.json without false leak error
      const reInspectRes = await runCliCommand(['inspect', 'Inspect-ZH-CN', '--json'], { dataDir });
      expect(reInspectRes.exitCode).toBe(0);
      const reInspectReport = JSON.parse(reInspectRes.stdout) as ProfileInspectionReport;
      expect(reInspectReport.warnings).toEqual([]);
      expect(reInspectReport.artifacts['guest-env.json']?.LANG).toBe('zh_CN.UTF-8');
    });

    it('enforces 100% display scale parity between in-memory inspect, inspect --write-bundle, and list --json', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-display-parity-');

      // Profile 1: pixelRatio=2 without customConfigured -> resolveEffectiveDisplayScale normalizes to 1
      const pDefaultScale = makeProfile({
        id: 'dddd1111-1111-4111-8111-111111111111',
        name: 'Display-Default-Scale',
        mixedPort: 24150,
        dnsPort: 34150,
      });
      pDefaultScale.fingerprint = {
        ...pDefaultScale.fingerprint,
        display: {
          ...pDefaultScale.fingerprint.display,
          screenWidth: 2560,
          screenHeight: 1440,
          pixelRatio: 2,
          customConfigured: false,
        },
      };

      // Profile 2: pixelRatio=2 with customConfigured=true -> resolveEffectiveDisplayScale preserves 2
      const pCustomScale = makeProfile({
        id: 'dddd2222-2222-4222-8222-222222222222',
        name: 'Display-Custom-Scale',
        mixedPort: 24151,
        dnsPort: 34151,
        existingProfiles: [pDefaultScale],
      });
      pCustomScale.fingerprint = {
        ...pCustomScale.fingerprint,
        display: {
          ...pCustomScale.fingerprint.display,
          screenWidth: 2880,
          screenHeight: 1800,
          pixelRatio: 2,
          customConfigured: true,
        },
      };

      await writeStateFixture(dataDir, { profiles: [pDefaultScale, pCustomScale] });

      const expectedDefaultEffective = resolveEffectiveDisplayScale(
        pDefaultScale.fingerprint.display,
      );
      const expectedCustomEffective = resolveEffectiveDisplayScale(
        pCustomScale.fingerprint.display,
      );

      // 1. Check list --json display summary
      const listRes = await runCliCommand(['list', '--json'], { dataDir });
      expect(listRes.exitCode).toBe(0);
      const listParsed = JSON.parse(listRes.stdout) as { profiles: ProfileListItem[] };
      expect(listParsed.profiles[0]?.display).toEqual({
        screenWidth: 2560,
        screenHeight: 1440,
        pixelRatio: 2,
        effectiveScaleFactor: expectedDefaultEffective,
        customConfigured: false,
      });
      expect(listParsed.profiles[1]?.display).toEqual({
        screenWidth: 2880,
        screenHeight: 1800,
        pixelRatio: 2,
        effectiveScaleFactor: expectedCustomEffective,
        customConfigured: true,
      });

      // 2. For both profiles, in-memory `inspect` and `inspect --write-bundle` must agree 100% on --force-device-scale-factor
      for (const [profile, expectedEffective, expectedCustom] of [
        [pDefaultScale, expectedDefaultEffective, false],
        [pCustomScale, expectedCustomEffective, true],
      ] as const) {
        const inMemRes = await runCliCommand(['inspect', profile.name, '--json'], { dataDir });
        expect(inMemRes.exitCode).toBe(0);
        const inMemReport = JSON.parse(inMemRes.stdout) as ProfileInspectionReport;
        expect(inMemReport.bundleMaterialized).toBe(false);
        expect(inMemReport.profile.display).toEqual({
          screenWidth: profile.fingerprint.display.screenWidth,
          screenHeight: profile.fingerprint.display.screenHeight,
          pixelRatio: profile.fingerprint.display.pixelRatio,
          effectiveScaleFactor: expectedEffective,
          customConfigured: expectedCustom,
        });

        const textInspectRes = await runCliCommand(['inspect', profile.name], { dataDir });
        expect(textInspectRes.exitCode).toBe(0);
        expect(textInspectRes.stdout).toContain(
          `Display:      ${profile.fingerprint.display.screenWidth}x${profile.fingerprint.display.screenHeight} (pixelRatio=${profile.fingerprint.display.pixelRatio}, effectiveScaleFactor=${expectedEffective}, customConfigured=${expectedCustom})`,
        );

        const writeRes = await runCliCommand(
          ['inspect', profile.name, '--write-bundle', '--json'],
          { dataDir },
        );
        expect(writeRes.exitCode).toBe(0);
        const writeReport = JSON.parse(writeRes.stdout) as ProfileInspectionReport;
        expect(writeReport.bundleMaterialized).toBe(true);

        const inMemScaleArg = inMemReport.artifacts['chromium-flags.json'].args.find((a) =>
          a.startsWith('--force-device-scale-factor='),
        );
        const writeScaleArg = writeReport.artifacts['chromium-flags.json'].args.find((a) =>
          a.startsWith('--force-device-scale-factor='),
        );
        expect(inMemScaleArg).toBe(`--force-device-scale-factor=${expectedEffective}`);
        expect(writeScaleArg).toBe(inMemScaleArg);
      }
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

  describe('doctor command', () => {
    it('is strictly read-only on a non-existent dataDir, creates zero files/dirs, and redacts $HOME', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-empty-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const nonexistentDataDir = path.join(fakeHome, 'never-created-data-dir');

      const jsonRes = await runCliCommand(
        ['doctor', '--json', '--data-dir', nonexistentDataDir],
        { homeDir: fakeHome },
      );
      expect(jsonRes.exitCode).toBe(0);
      expect(jsonRes.stderr).toBe('');
      expect(fs.existsSync(nonexistentDataDir)).toBe(false);
      expect(fs.existsSync(path.join(nonexistentDataDir, 'state.json'))).toBe(false);
      expect(fs.existsSync(path.join(nonexistentDataDir, '.vault.key'))).toBe(false);

      // Strict $HOME redaction across JSON output
      expect(jsonRes.stdout).not.toContain(fakeHome);
      expect(jsonRes.stdout).not.toContain(realFakeHome);
      expect(jsonRes.stdout).toContain('<redacted-home>/never-created-data-dir');

      const report = JSON.parse(jsonRes.stdout) as DoctorReport;
      expect(report.ok).toBe(true);
      expect(report.summary.fail).toBe(0);
      expect(report.dataDir).toBe('<redacted-home>/never-created-data-dir');
      expect(report.checks.map((c) => c.id)).toEqual([
        'node-runtime',
        'data-dir',
        'state-file',
        'vault-integrity',
        'host-tools',
        'fleet-isolation',
      ]);
      expect(report.checks.find((c) => c.id === 'node-runtime')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'data-dir')?.status).toBe('warn');
      expect(report.checks.find((c) => c.id === 'state-file')?.status).toBe('warn');
      expect(report.checks.find((c) => c.id === 'vault-integrity')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'host-tools')?.status).not.toBe('fail');
      expect(report.checks.find((c) => c.id === 'fleet-isolation')?.status).toBe('pass');

      // Text output is also read-only and redacts $HOME
      const textRes = await runCliCommand(['doctor', '--data-dir', nonexistentDataDir], {
        homeDir: fakeHome,
      });
      expect(textRes.exitCode).toBe(0);
      expect(fs.existsSync(nonexistentDataDir)).toBe(false);
      expect(textRes.stdout).toContain('Claude-VM Doctor');
      expect(textRes.stdout).toContain('(node-runtime)');
      expect(textRes.stdout).toContain('(host-tools)');
      expect(textRes.stdout).toContain('<redacted-home>/never-created-data-dir');
      expect(textRes.stdout).not.toContain(fakeHome);
      expect(textRes.stdout).not.toContain(realFakeHome);
    });

    it('passes cleanly on a healthy tight-permission dataDir, valid vault, and clean fleet (with $HOME redaction for <dataDir>/bin/mihomo)', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-ok-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const binDir = path.join(dataDir, 'bin');
      const projectDir = path.join(fakeHome, 'projects', 'clean-app');
      await fsp.mkdir(binDir, { recursive: true, mode: 0o700 });
      await fsp.chmod(dataDir, 0o700);
      await fsp.mkdir(projectDir, { recursive: true });

      // Stage a tiny executable stub for mihomo in <dataDir>/bin to verify path discovery,
      // zero process.env inheritance, and $HOME redaction
      const fakeMihomoPath = path.join(binDir, 'mihomo');
      await fsp.writeFile(
        fakeMihomoPath,
        '#!/bin/sh\necho "Mihomo Meta v1.19.0 KEY=${ANTHROPIC_API_KEY:-NONE}"\n',
        { mode: 0o700 },
      );

      const p1 = makeProfile({
        name: 'Doctor-Clean-1',
        mixedPort: 24100,
        dnsPort: 34100,
        authorizedMounts: [
          { id: 'm1', hostPath: projectDir, guestAlias: 'clean-app', readOnly: false },
        ],
      });
      await writeStateFixture(dataDir, { profiles: [p1] });
      await fsp.chmod(path.join(dataDir, 'state.json'), 0o600);

      // Valid 32-byte .vault.key (0600) and valid secrets.enc.json (0600)
      await fsp.writeFile(path.join(dataDir, '.vault.key'), crypto.randomBytes(32), {
        mode: 0o600,
      });
      await fsp.writeFile(
        path.join(dataDir, 'secrets.enc.json'),
        JSON.stringify(
          {
            version: 1,
            records: {
              sec_demo: {
                scheme: 'aes-256-gcm',
                v: 2,
                aadBound: true,
                iv: Buffer.alloc(12, 1).toString('base64'),
                tag: Buffer.alloc(16, 2).toString('base64'),
                payload: Buffer.from('ciphertext').toString('base64'),
                updatedAt: new Date().toISOString(),
              },
            },
          },
          null,
          2,
        ),
        { mode: 0o600 },
      );

      const prevApiKey = process.env.ANTHROPIC_API_KEY;
      process.env.ANTHROPIC_API_KEY = 'sk-ant-doctor-host-secret-must-not-leak';
      let jsonRes: Awaited<ReturnType<typeof runCliCommand>>;
      try {
        jsonRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      } finally {
        if (prevApiKey === undefined) {
          delete process.env.ANTHROPIC_API_KEY;
        } else {
          process.env.ANTHROPIC_API_KEY = prevApiKey;
        }
      }
      expect(jsonRes.exitCode).toBe(0);
      expect(jsonRes.stdout).not.toContain(fakeHome);
      expect(jsonRes.stdout).not.toContain(realFakeHome);
      expect(jsonRes.stdout).not.toContain(os.homedir());
      expect(jsonRes.stdout).not.toContain('sk-ant-doctor-host-secret-must-not-leak');

      const report = JSON.parse(jsonRes.stdout) as DoctorReport;
      expect(report.ok).toBe(true);
      expect(report.summary.fail).toBe(0);
      expect(report.checks.find((c) => c.id === 'node-runtime')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'data-dir')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'state-file')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'vault-integrity')?.status).toBe('pass');
      expect(report.checks.find((c) => c.id === 'fleet-isolation')?.status).toBe('pass');

      const toolsCheck = report.checks.find((c) => c.id === 'host-tools');
      expect(toolsCheck?.status).not.toBe('fail');
      expect(toolsCheck?.detail).toContain('mihomo=<redacted-home>/claudedeck-data/bin/mihomo');
      expect(toolsCheck?.detail).toContain('Mihomo Meta v1.19.0 KEY=NONE');

      const textRes = await runCliCommand(['doctor'], { dataDir, homeDir: fakeHome });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.stdout).not.toContain(fakeHome);
      expect(textRes.stdout).not.toContain(realFakeHome);
      expect(textRes.stdout).toContain('[PASS] (vault-integrity)');
      expect(textRes.stdout).toContain('[PASS] (fleet-isolation)');
    });

    it('fails closed with exitCode 1 on corrupted/truncated .vault.key without modifying the keyfile, and catches bad permissions or invalid state.json', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-vault-home-');
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      await fsp.mkdir(dataDir, { recursive: true, mode: 0o700 });
      await writeStateFixture(dataDir, { profiles: [] });
      await fsp.chmod(path.join(dataDir, 'state.json'), 0o600);

      // 1. Truncated .vault.key (16 bytes instead of 32) -> exitCode 1, file untouched
      const keyPath = path.join(dataDir, '.vault.key');
      const truncatedKey = Buffer.from('short-corrupt-16', 'utf8');
      await fsp.writeFile(keyPath, truncatedKey, { mode: 0o600 });

      const truncRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      expect(truncRes.exitCode).toBe(1);
      expect(truncRes.stdout).not.toContain(fakeHome);
      const truncReport = JSON.parse(truncRes.stdout) as DoctorReport;
      expect(truncReport.ok).toBe(false);
      const vaultCheck = truncReport.checks.find((c) => c.id === 'vault-integrity');
      expect(vaultCheck?.status).toBe('fail');
      expect(vaultCheck?.detail).toMatch(/expected 32 bytes, found 16 bytes/i);

      // Verify .vault.key on disk was NEVER modified
      const keyAfter = await fsp.readFile(keyPath);
      expect(keyAfter.equals(truncatedKey)).toBe(true);

      // 2. Valid 32-byte key but insecure 0644 POSIX permissions -> exitCode 1
      await fsp.writeFile(keyPath, crypto.randomBytes(32), { mode: 0o644 });
      await fsp.chmod(keyPath, 0o644);
      const badPermRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      expect(badPermRes.exitCode).toBe(1);
      const badPermReport = JSON.parse(badPermRes.stdout) as DoctorReport;
      expect(badPermReport.checks.find((c) => c.id === 'vault-integrity')?.status).toBe('fail');
      expect(badPermReport.checks.find((c) => c.id === 'vault-integrity')?.detail).toContain(
        '0644',
      );

      // Fix .vault.key permissions, then test corrupt secrets.enc.json JSON -> vault-integrity fails closed
      await fsp.chmod(keyPath, 0o600);
      const vaultFilePath = path.join(dataDir, 'secrets.enc.json');
      const corruptVaultRaw = '{"version":1,"records":{broken';
      await fsp.writeFile(vaultFilePath, corruptVaultRaw, { mode: 0o600 });
      const badVaultRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      expect(badVaultRes.exitCode).toBe(1);
      const badVaultReport = JSON.parse(badVaultRes.stdout) as DoctorReport;
      expect(badVaultReport.checks.find((c) => c.id === 'vault-integrity')?.status).toBe('fail');
      expect(await fsp.readFile(vaultFilePath, 'utf8')).toBe(corruptVaultRaw);
      await fsp.rm(vaultFilePath);

      // Test corrupt state.json -> state-file fails closed without crashing doctor
      const badStateRaw = JSON.stringify({ version: 99, profiles: [{ id: 'not-a-uuid' }] });
      await fsp.writeFile(path.join(dataDir, 'state.json'), badStateRaw, { mode: 0o600 });

      const badStateRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      expect(badStateRes.exitCode).toBe(1);
      const badStateReport = JSON.parse(badStateRes.stdout) as DoctorReport;
      expect(badStateReport.checks.find((c) => c.id === 'state-file')?.status).toBe('fail');
      expect(badStateReport.checks.find((c) => c.id === 'vault-integrity')?.status).toBe('pass');
      expect(badStateReport.checks.find((c) => c.id === 'fleet-isolation')?.status).toBe('warn');
      expect(await fsp.readFile(path.join(dataDir, 'state.json'), 'utf8')).toBe(badStateRaw);
    });

    it('returns exitCode 1 when fleet isolation audit finds critical violations and redacts forbidden mount paths', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-fleet-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const sshDir = path.join(fakeHome, '.ssh');
      await fsp.mkdir(dataDir, { recursive: true, mode: 0o700 });
      await fsp.mkdir(sshDir, { recursive: true });

      const p1 = makeProfile({
        name: 'Fleet-Crit-1',
        mixedPort: 24100,
        dnsPort: 34100,
      });
      const p2 = makeProfile({
        name: 'Fleet-Crit-2',
        mixedPort: 24350, // wraps to same /30 subnet slot 1
        dnsPort: 34101,
        authorizedMounts: [
          { id: 'bad-ssh-mount', hostPath: sshDir, guestAlias: 'leaked-ssh', readOnly: true },
        ],
        existingProfiles: [p1],
      });
      p2.fingerprint = {
        ...p2.fingerprint,
        hostname: p1.fingerprint.hostname,
        macAddress: p1.fingerprint.macAddress,
      };

      await writeStateFixture(dataDir, { profiles: [p1, p2] });
      await fsp.chmod(path.join(dataDir, 'state.json'), 0o600);

      const jsonRes = await runCliCommand(['doctor', '--json'], { dataDir, homeDir: fakeHome });
      expect(jsonRes.exitCode).toBe(1);
      expect(jsonRes.stdout).not.toContain(fakeHome);
      expect(jsonRes.stdout).not.toContain(realFakeHome);
      expect(jsonRes.stdout).not.toContain(sshDir);
      expect(jsonRes.stdout).toContain('/workspace/projects/leaked-ssh');

      const report = JSON.parse(jsonRes.stdout) as DoctorReport;
      expect(report.ok).toBe(false);
      const fleetCheck = report.checks.find((c) => c.id === 'fleet-isolation');
      expect(fleetCheck?.status).toBe('fail');
      expect(fleetCheck?.summary).toMatch(/critical/i);
      expect(fleetCheck?.detail).toContain('/workspace/projects/leaked-ssh');

      // Permissive dataDir (0755) + state.json (0644) warn without failing on an otherwise clean fleet
      const warnDataDir = path.join(fakeHome, 'warn-data');
      await fsp.mkdir(warnDataDir, { recursive: true, mode: 0o755 });
      await fsp.chmod(warnDataDir, 0o755);
      const warnProfile = makeProfile({
        name: 'Stopped-Unbound',
        mixedPort: 24105,
        dnsPort: 34105,
        proxyTargetId: null,
        expectedCountryCode: null,
        exitIp: null,
        countryCode: null,
        timezone: null,
      });
      await writeStateFixture(warnDataDir, { profiles: [warnProfile] });
      await fsp.chmod(path.join(warnDataDir, 'state.json'), 0o644);

      const warnRes = await runCliCommand(['doctor', '--json'], {
        dataDir: warnDataDir,
        homeDir: fakeHome,
      });
      expect(warnRes.exitCode).toBe(0);
      const warnReport = JSON.parse(warnRes.stdout) as DoctorReport;
      expect(warnReport.ok).toBe(true);
      expect(warnReport.checks.find((c) => c.id === 'data-dir')?.status).toBe('warn');
      expect(warnReport.checks.find((c) => c.id === 'state-file')?.status).toBe('warn');
      expect(warnReport.checks.find((c) => c.id === 'fleet-isolation')?.status).toBe('warn');
    });

    it('fails closed when aes-256-gcm records exist without .vault.key, detects <dataDir>/mihomo/bin/mihomo ahead of <dataDir>/bin/mihomo, and skips insecure 0777 dataDir', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-m6-home-');
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const mihomoBinDir = path.join(dataDir, 'mihomo', 'bin');
      const legacyBinDir = path.join(dataDir, 'bin');
      await fsp.mkdir(mihomoBinDir, { recursive: true, mode: 0o700 });
      await fsp.mkdir(legacyBinDir, { recursive: true, mode: 0o700 });
      await fsp.chmod(dataDir, 0o700);
      await fsp.chmod(path.join(dataDir, 'mihomo'), 0o700);
      await fsp.chmod(mihomoBinDir, 0o700);
      await fsp.chmod(legacyBinDir, 0o700);

      await writeStateFixture(dataDir, { profiles: [] });
      await fsp.chmod(path.join(dataDir, 'state.json'), 0o600);

      // Place stubs in BOTH <dataDir>/mihomo/bin/mihomo and <dataDir>/bin/mihomo -> mihomo/bin wins
      await fsp.writeFile(
        path.join(mihomoBinDir, 'mihomo'),
        '#!/bin/sh\necho "Mihomo Meta v1.19.2-mihomo-dir"\n',
        { mode: 0o700 },
      );
      await fsp.writeFile(
        path.join(legacyBinDir, 'mihomo'),
        '#!/bin/sh\necho "Mihomo Meta v1.18.0-legacy-dir"\n',
        { mode: 0o700 },
      );

      // 1. Missing .vault.key while secrets.enc.json has aes-256-gcm records -> fail-closed exitCode 1
      await fsp.writeFile(
        path.join(dataDir, 'secrets.enc.json'),
        JSON.stringify(
          {
            version: 1,
            records: {
              sec_missing_key: {
                scheme: 'aes-256-gcm',
                v: 2,
                aadBound: true,
                iv: Buffer.alloc(12, 3).toString('base64'),
                tag: Buffer.alloc(16, 4).toString('base64'),
                payload: Buffer.from('ciphertext').toString('base64'),
                updatedAt: new Date().toISOString(),
              },
            },
          },
          null,
          2,
        ),
        { mode: 0o600 },
      );

      const missingKeyRes = await runCliCommand(['doctor', '--json'], {
        dataDir,
        homeDir: fakeHome,
      });
      expect(missingKeyRes.exitCode).toBe(1);
      const missingKeyReport = JSON.parse(missingKeyRes.stdout) as DoctorReport;
      expect(missingKeyReport.ok).toBe(false);
      const missingKeyVaultCheck = missingKeyReport.checks.find((c) => c.id === 'vault-integrity');
      expect(missingKeyVaultCheck?.status).toBe('fail');
      expect(missingKeyVaultCheck?.detail).toMatch(/aes-256-gcm.*\.vault\.key.*missing/i);

      // Also verify <dataDir>/mihomo/bin/mihomo was preferred ahead of <dataDir>/bin/mihomo
      const mihomoDirToolsCheck = missingKeyReport.checks.find((c) => c.id === 'host-tools');
      expect(mihomoDirToolsCheck?.detail).toContain(
        'mihomo=<redacted-home>/claudedeck-data/mihomo/bin/mihomo',
      );
      expect(mihomoDirToolsCheck?.detail).toContain('Mihomo Meta v1.19.2-mihomo-dir');
      expect(mihomoDirToolsCheck?.detail).not.toContain('v1.18.0-legacy-dir');

      // 2. Restore valid 32-byte key -> now doctor passes; then chmod dataDir to 0777 ->
      //    skips probing <dataDir>/mihomo/bin & <dataDir>/bin completely (never executes untrusted binary!)
      await fsp.writeFile(path.join(dataDir, '.vault.key'), crypto.randomBytes(32), {
        mode: 0o600,
      });
      const canaryFile = path.join(fakeHome, 'insecure-mihomo-ran.canary');
      await fsp.writeFile(
        path.join(mihomoBinDir, 'mihomo'),
        `#!/bin/sh\ntouch "${canaryFile}"\necho "INSECURE_MIHOMO_EXECUTED"\n`,
        { mode: 0o700 },
      );
      await fsp.writeFile(
        path.join(legacyBinDir, 'mihomo'),
        `#!/bin/sh\ntouch "${canaryFile}"\necho "INSECURE_LEGACY_EXECUTED"\n`,
        { mode: 0o700 },
      );
      await fsp.chmod(dataDir, 0o777);

      const insecureRes = await runCliCommand(['doctor', '--json'], {
        dataDir,
        homeDir: fakeHome,
      });
      expect(insecureRes.exitCode).toBe(0);
      expect(fs.existsSync(canaryFile)).toBe(false);
      const insecureReport = JSON.parse(insecureRes.stdout) as DoctorReport;
      const insecureToolsCheck = insecureReport.checks.find((c) => c.id === 'host-tools');
      expect(insecureToolsCheck?.detail).not.toContain('<redacted-home>/claudedeck-data/mihomo/bin/mihomo');
      expect(insecureToolsCheck?.detail).not.toContain('<redacted-home>/claudedeck-data/bin/mihomo');
      expect(insecureToolsCheck?.detail).not.toContain('INSECURE_MIHOMO_EXECUTED');
      expect(insecureToolsCheck?.detail).not.toContain('INSECURE_LEGACY_EXECUTED');
    });

    it('discovers managed <dataDir>/lima/bin/limactl with safe 0700/0755 permissions and ignores world/group-writable 0777 <dataDir>/lima/bin on POSIX', async () => {
      const fakeHome = await makeTempDir('claudedeck-doctor-managed-lima-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const limaDir = path.join(dataDir, 'lima');
      const limaBinDir = path.join(limaDir, 'bin');
      const isolatedStdBinDir = path.join(fakeHome, 'empty-std-bin');

      await fsp.mkdir(limaBinDir, { recursive: true, mode: 0o755 });
      await fsp.mkdir(isolatedStdBinDir, { recursive: true, mode: 0o700 });
      await fsp.chmod(dataDir, 0o700);
      await fsp.chmod(limaDir, 0o700);
      await fsp.chmod(limaBinDir, 0o755);

      await writeStateFixture(dataDir, { profiles: [] });
      await fsp.chmod(path.join(dataDir, 'state.json'), 0o600);

      const isWin = process.platform === 'win32';
      const managedLimactlPath = path.join(limaBinDir, isWin ? 'limactl.exe' : 'limactl');
      await fsp.writeFile(
        managedLimactlPath,
        '#!/bin/sh\necho "limactl version 2.1.1-onboarding-wizard"\n',
        { mode: 0o755 },
      );

      // 1. Safe permissions (<dataDir>/lima 0700, <dataDir>/lima/bin 0755) -> discovers managed limactl
      const safeRes = await runCliCommand(['doctor', '--json'], {
        dataDir,
        homeDir: fakeHome,
        doctorBinDirs: [isolatedStdBinDir],
        ...(isWin
          ? {
              execFileImpl: async (bin, args) => {
                if (bin === managedLimactlPath && args[0] === '--version') {
                  return {
                    stdout: 'limactl version 2.1.1-onboarding-wizard\n',
                    stderr: '',
                    exitCode: 0,
                  };
                }
                return { stdout: '', stderr: '', exitCode: 0 };
              },
            }
          : {}),
      });
      expect(safeRes.exitCode).toBe(0);
      expect(safeRes.stdout).not.toContain(fakeHome);
      expect(safeRes.stdout).not.toContain(realFakeHome);

      const safeReport = JSON.parse(safeRes.stdout) as DoctorReport;
      expect(safeReport.ok).toBe(true);
      const safeToolsCheck = safeReport.checks.find((c) => c.id === 'host-tools');
      expect(safeToolsCheck?.detail).toContain(
        `limactl=<redacted-home>/claudedeck-data/lima/bin/${isWin ? 'limactl.exe' : 'limactl'}`,
      );
      expect(safeToolsCheck?.detail).toContain('limactl version 2.1.1-onboarding-wizard');

      // 2. World/group-writable <dataDir>/lima/bin (0777) on POSIX -> ignored and never executed
      if (!isWin) {
        const canaryFile = path.join(fakeHome, 'insecure-limactl-ran.canary');
        await fsp.writeFile(
          managedLimactlPath,
          `#!/bin/sh\ntouch "${canaryFile}"\necho "INSECURE_LIMACTL_EXECUTED"\n`,
          { mode: 0o755 },
        );
        await fsp.chmod(limaBinDir, 0o777);

        const insecureRes = await runCliCommand(['doctor', '--json'], {
          dataDir,
          homeDir: fakeHome,
          doctorBinDirs: [isolatedStdBinDir],
        });
        expect(insecureRes.exitCode).toBe(0);
        expect(fs.existsSync(canaryFile)).toBe(false);

        const insecureReport = JSON.parse(insecureRes.stdout) as DoctorReport;
        const insecureToolsCheck = insecureReport.checks.find((c) => c.id === 'host-tools');
        expect(insecureToolsCheck?.detail).toContain('limactl=missing (optional)');
        expect(insecureToolsCheck?.detail).not.toContain(
          '<redacted-home>/claudedeck-data/lima/bin/limactl',
        );
        expect(insecureToolsCheck?.detail).not.toContain('INSECURE_LIMACTL_EXECUTED');
      }
    });
  });

  describe('verify --all batch command', () => {
    it('runs bounded parallel egress verification, skips unbound profiles, aligns TZ/locale, redacts $HOME, and exits 0 when all bound profiles pass', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-verify-all-ok-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');

      const p1 = makeProfile({
        id: '10101010-1111-4111-8111-111111111111',
        name: 'Batch-US-1',
        mixedPort: 24301,
        dnsPort: 34301,
        expectedCountryCode: 'US',
        localeMode: 'en_US',
      });
      const p2 = makeProfile({
        id: '20202020-2222-4222-8222-222222222222',
        name: 'Batch-GB-2',
        mixedPort: 24302,
        dnsPort: 34302,
        expectedCountryCode: 'GB',
        localeMode: 'auto-english-by-country',
        existingProfiles: [p1],
      });
      const p3 = makeProfile({
        id: '30303030-3333-4333-8333-333333333333',
        name: 'Batch-Unbound-3',
        mixedPort: 24303,
        dnsPort: 34303,
        proxyTargetId: null,
        expectedCountryCode: null,
        existingProfiles: [p1, p2],
      });
      const p4 = makeProfile({
        id: '40404040-4444-4444-8444-444444444444',
        name: 'Batch-US-4',
        mixedPort: 24304,
        dnsPort: 34304,
        expectedCountryCode: 'US',
        localeMode: 'en_US',
        existingProfiles: [p1, p2, p3],
      });
      const p5 = makeProfile({
        id: '50505050-5555-4555-8555-555555555555',
        name: 'Batch-AU-5',
        mixedPort: 24305,
        dnsPort: 34305,
        expectedCountryCode: 'AU',
        localeMode: 'auto-english-by-country',
        existingProfiles: [p1, p2, p3, p4],
      });

      await writeStateFixture(dataDir, { profiles: [p1, p2, p3, p4, p5] });

      let inFlight = 0;
      let maxInFlight = 0;
      const verifiedPorts: number[] = [];

      const mockVerify: NonNullable<Parameters<typeof runCliCommand>[1]>['verifyExitFn'] = async (
        opts,
      ) => {
        inFlight += 1;
        if (inFlight > maxInFlight) maxInFlight = inFlight;
        verifiedPorts.push(opts.mixedPort);
        await new Promise((resolve) => setTimeout(resolve, 25));
        inFlight -= 1;

        if (opts.mixedPort === 24302) {
          return {
            ok: true,
            exitIp: '198.51.100.22',
            countryCode: 'GB',
            countryName: 'United Kingdom',
            city: 'London',
            asn: 'AS13335',
            timezone: 'europe/london',
            alignedLocale: 'en_GB.UTF-8',
            alignedBrowserLang: 'en-GB',
            latencyMs: 31,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        }
        if (opts.mixedPort === 24305) {
          return {
            ok: true,
            exitIp: '198.51.100.55',
            countryCode: 'AU',
            countryName: 'Australia',
            city: 'Sydney',
            asn: 'AS13335',
            timezone: 'Australia/Sydney',
            alignedLocale: 'en_AU.UTF-8',
            alignedBrowserLang: 'en-AU',
            latencyMs: 54,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        }
        return {
          ok: true,
          exitIp: `198.51.100.${opts.mixedPort - 24300}`,
          countryCode: 'US',
          countryName: 'United States',
          city: 'Los Angeles',
          asn: 'AS13335',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 18,
          checkedAt: new Date().toISOString(),
          error: null,
        };
      };

      const jsonRes = await runCliCommand(
        ['verify', '--all', '--concurrency', '2', '--json'],
        { dataDir, homeDir: fakeHome, verifyExitFn: mockVerify },
      );
      expect(jsonRes.exitCode).toBe(0);
      expect(jsonRes.stderr).toBe('');
      expect(maxInFlight).toBe(2);
      // Unbound profile port (24303) MUST NOT be probed
      expect(verifiedPorts).not.toContain(24303);
      expect(verifiedPorts).toHaveLength(4);

      // Strict $HOME redaction
      expect(jsonRes.stdout).not.toContain(fakeHome);
      expect(jsonRes.stdout).not.toContain(realFakeHome);
      expect(jsonRes.stdout).toContain('<redacted-home>/claudedeck-data');

      const report = JSON.parse(jsonRes.stdout) as BatchVerifyReport;
      expect(report.ok).toBe(true);
      expect(report.concurrency).toBe(2);
      expect(report.total).toBe(5);
      expect(report.verifiedCount).toBe(4);
      expect(report.skippedCount).toBe(1);
      expect(report.failedCount).toBe(0);
      // Deterministic input ordering preserved
      expect(report.results.map((r) => r.profileName)).toEqual([
        'Batch-US-1',
        'Batch-GB-2',
        'Batch-Unbound-3',
        'Batch-US-4',
        'Batch-AU-5',
      ]);
      expect(report.results[1]?.timezone).toBe('Europe/London');
      expect(report.results[1]?.alignedLocale).toBe('en_GB.UTF-8');
      expect(report.results[2]?.status).toBe('skipped');
      expect(report.results[4]?.alignedLocale).toBe('en_AU.UTF-8');

      // Text summary table output
      const textRes = await runCliCommand(['verify', '--all', '--concurrency=2'], {
        dataDir,
        homeDir: fakeHome,
        verifyExitFn: mockVerify,
      });
      expect(textRes.exitCode).toBe(0);
      expect(textRes.stdout).toContain('Batch Egress Verification (concurrency=2');
      expect(textRes.stdout).toContain('4 verified, 1 skipped, 0 failed (5 total)');
      expect(textRes.stdout).toContain('Batch-GB-2');
      expect(textRes.stdout).toContain('Europe/London');
      expect(textRes.stdout).toContain('en_GB.UTF-8');
      expect(textRes.stdout).toContain('SKIPPED');
      expect(textRes.stdout).not.toContain(fakeHome);
      expect(textRes.stdout).not.toContain(realFakeHome);
    });

    it('exits 1 on mixed verified/skipped/failed/country-mismatch/missing-target results and rejects invalid concurrency or mixed selector flags', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-verify-all-mixed-');

      const pOk = makeProfile({
        name: 'Mix-OK',
        mixedPort: 24310,
        dnsPort: 34310,
        expectedCountryCode: 'US',
      });
      const pSkip = makeProfile({
        name: 'Mix-Unbound',
        mixedPort: 24311,
        dnsPort: 34311,
        proxyTargetId: null,
        expectedCountryCode: null,
        existingProfiles: [pOk],
      });
      const pMissingTarget = makeProfile({
        name: 'Mix-MissingTarget',
        mixedPort: 24312,
        dnsPort: 34312,
        proxyTargetId: 'nonexistent-node-404',
        expectedCountryCode: 'US',
        existingProfiles: [pOk, pSkip],
      });
      const pMismatch = makeProfile({
        name: 'Mix-CountryMismatch',
        mixedPort: 24313,
        dnsPort: 34313,
        expectedCountryCode: 'US',
        existingProfiles: [pOk, pSkip, pMissingTarget],
      });
      const pError = makeProfile({
        name: 'Mix-Offline',
        mixedPort: 24314,
        dnsPort: 34314,
        expectedCountryCode: 'US',
        existingProfiles: [pOk, pSkip, pMissingTarget, pMismatch],
      });

      await writeStateFixture(dataDir, {
        profiles: [pOk, pSkip, pMissingTarget, pMismatch, pError],
      });

      const probedPorts: number[] = [];
      const mockVerify: NonNullable<Parameters<typeof runCliCommand>[1]>['verifyExitFn'] = async (
        opts,
      ) => {
        probedPorts.push(opts.mixedPort);
        if (opts.mixedPort === 24310) {
          return {
            ok: true,
            exitIp: '198.51.100.10',
            countryCode: 'US',
            countryName: 'United States',
            city: 'San Jose',
            asn: 'AS13335',
            timezone: 'America/Los_Angeles',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 22,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        }
        if (opts.mixedPort === 24313) {
          // Simulate mismatched exit country (DE when expected US)
          return {
            ok: true,
            exitIp: '203.0.113.44',
            countryCode: 'DE',
            countryName: 'Germany',
            city: 'Frankfurt',
            asn: 'AS24940',
            timezone: 'Europe/Berlin',
            alignedLocale: 'en_US.UTF-8',
            alignedBrowserLang: 'en-US',
            latencyMs: 40,
            checkedAt: new Date().toISOString(),
            error: null,
          };
        }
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
          error: 'Connection refused on 127.0.0.1:24314',
        };
      };

      const res = await runCliCommand(['verify', '--all', '--json'], {
        dataDir,
        verifyExitFn: mockVerify,
      });
      expect(res.exitCode).toBe(1);
      // Missing target (24312) and unbound (24311) must NOT invoke verifyExitFn
      expect(probedPorts).not.toContain(24311);
      expect(probedPorts).not.toContain(24312);

      const report = JSON.parse(res.stdout) as BatchVerifyReport;
      expect(report.ok).toBe(false);
      expect(report.concurrency).toBe(3); // default concurrency
      expect(report.verifiedCount).toBe(1);
      expect(report.skippedCount).toBe(1);
      expect(report.failedCount).toBe(3);

      expect(report.results.find((r) => r.profileName === 'Mix-OK')?.status).toBe('verified');
      expect(report.results.find((r) => r.profileName === 'Mix-Unbound')?.status).toBe('skipped');
      expect(report.results.find((r) => r.profileName === 'Mix-MissingTarget')).toMatchObject({
        status: 'failed',
      });
      expect(report.results.find((r) => r.profileName === 'Mix-MissingTarget')?.reason).toMatch(
        /missing/i,
      );
      expect(report.results.find((r) => r.profileName === 'Mix-CountryMismatch')).toMatchObject({
        status: 'failed',
      });
      expect(report.results.find((r) => r.profileName === 'Mix-CountryMismatch')?.reason).toMatch(
        /country mismatch/i,
      );
      expect(report.results.find((r) => r.profileName === 'Mix-Offline')?.status).toBe('failed');

      // Argument validation bounds
      const tooLow = await runCliCommand(['verify', '--all', '--concurrency', '0'], { dataDir });
      expect(tooLow.exitCode).toBe(2);
      expect(tooLow.stderr).toMatch(/between 1 and 6/i);

      const tooHigh = await runCliCommand(['verify', '--all', '--concurrency', '7'], { dataDir });
      expect(tooHigh.exitCode).toBe(2);
      expect(tooHigh.stderr).toMatch(/between 1 and 6/i);

      const conflict = await runCliCommand(['verify', 'Mix-OK', '--all'], { dataDir });
      expect(conflict.exitCode).toBe(2);
      expect(conflict.stderr).toMatch(/Cannot combine --all/i);
    });
  });

  describe('backup export & backup verify commands', () => {
    it('exports v3 .cdeck with 0600 permissions via --passphrase-file and --passphrase-env, verifies cleanly, and leaks zero secrets or raw hostPaths', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-backup-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const projectDir = path.join(fakeHome, 'secret-projects', 'alpha-repo');
      await fsp.mkdir(projectDir, { recursive: true });

      const p1 = makeProfile({
        id: '1111aaaa-1111-4111-8111-111111111111',
        name: 'Backup-Alpha',
        runtimeMode: 'local-vm',
        localeMode: 'auto-english-by-country',
        mixedPort: 24401,
        dnsPort: 34401,
        authorizedMounts: [
          {
            id: 'm-secret',
            hostPath: projectDir,
            guestAlias: 'alpha-repo',
            readOnly: false,
          },
        ],
        remoteVps: {
          endpointUrl: 'wss://vps.example.com:8443',
          pinnedCertSha256: 'AA:'.repeat(31) + 'BB',
          credentialSecretId: 'vault-secret-vps-DO-NOT-LEAK',
        },
      });
      const p2 = makeProfile({
        id: '2222bbbb-2222-4222-8222-222222222222',
        name: 'Backup-Beta',
        runtimeMode: 'local-container',
        localeMode: 'en_US',
        mixedPort: 24402,
        dnsPort: 34402,
        existingProfiles: [p1],
      });

      await writeStateFixture(dataDir, { profiles: [p1, p2] });

      // 1. Export all profiles using --passphrase-file (with trailing CRLF trimmed)
      const secretPass = 'ultra-secret-backup-passphrase-2026!';
      const passFilePath = path.join(fakeHome, 'backup.pass');
      await fsp.writeFile(passFilePath, `${secretPass}\r\n`, { mode: 0o600 });
      const outFileAll = path.join(fakeHome, 'exports', 'fleet.cdeck');

      const exportRes = await runCliCommand(
        ['backup', 'export', '--out', outFileAll, '--passphrase-file', passFilePath, '--json'],
        { dataDir, homeDir: fakeHome },
      );
      expect(exportRes.exitCode).toBe(0);
      expect(exportRes.stderr).toBe('');
      expect(exportRes.stdout).not.toContain(secretPass);
      expect(exportRes.stdout).not.toContain(fakeHome);
      expect(exportRes.stdout).not.toContain(realFakeHome);
      expect(exportRes.stdout).not.toContain(projectDir);
      expect(exportRes.stdout).not.toContain('vault-secret-vps-DO-NOT-LEAK');

      const exportReport = JSON.parse(exportRes.stdout) as BackupExportReport;
      expect(exportReport.ok).toBe(true);
      expect(exportReport.version).toBe(3);
      expect(exportReport.count).toBe(2);
      expect(exportReport.byteLength).toBeGreaterThan(100);
      expect(exportReport.outputPath).toBe('<redacted-home>/exports/fleet.cdeck');

      // Check strict 0600 POSIX permissions on exported file
      const outStat = await fsp.lstat(outFileAll);
      expect(outStat.isFile()).toBe(true);
      expect(outStat.isSymbolicLink()).toBe(false);
      if (process.platform !== 'win32') {
        expect(outStat.mode & 0o777).toBe(0o600);
      }

      // 2. Verify read-only via --passphrase-env (even against a non-existent dataDir!)
      const verifyJsonRes = await runCliCommand(
        ['backup', 'verify', '--in', outFileAll, '--passphrase-env', 'CDECK_TEST_PASS', '--json'],
        {
          dataDir: path.join(fakeHome, 'nonexistent-dir'),
          homeDir: fakeHome,
          env: { CDECK_TEST_PASS: secretPass },
        },
      );
      expect(verifyJsonRes.exitCode).toBe(0);
      expect(verifyJsonRes.stderr).toBe('');
      expect(verifyJsonRes.stdout).not.toContain(secretPass);
      expect(verifyJsonRes.stdout).not.toContain(fakeHome);
      expect(verifyJsonRes.stdout).not.toContain(realFakeHome);
      expect(verifyJsonRes.stdout).not.toContain(projectDir);
      expect(verifyJsonRes.stdout).not.toContain('vault-secret-vps-DO-NOT-LEAK');

      const verifyReport = JSON.parse(verifyJsonRes.stdout) as BackupVerifyReport;
      expect(verifyReport.ok).toBe(true);
      expect(verifyReport.format).toBe('claudedeck-backup');
      expect(verifyReport.version).toBe(3);
      expect(verifyReport.kdf).toBe('scrypt');
      expect(verifyReport.scryptN).toBe(131072);
      expect(verifyReport.cipher).toBe('aes-256-gcm');
      expect(verifyReport.count).toBe(2);
      expect(verifyReport.inputPath).toBe('<redacted-home>/exports/fleet.cdeck');
      expect(verifyReport.profiles).toEqual([
        {
          id: p1.id,
          idPrefix: '1111aaaa',
          name: 'Backup-Alpha',
          runtimeMode: 'local-vm',
          localeMode: 'auto-english-by-country',
          mountCount: 0,
        },
        {
          id: p2.id,
          idPrefix: '2222bbbb',
          name: 'Backup-Beta',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          mountCount: 0,
        },
      ]);

      // 3. Export filtered subset (--profile) using --passphrase-env and verify text output
      const outFileSingle = path.join(fakeHome, 'exports', 'single.cdeck');
      const exportSingleRes = await runCliCommand(
        [
          'backup',
          'export',
          '--out',
          outFileSingle,
          '--profile',
          'Backup-Beta',
          '--passphrase-env',
          'CDECK_TEST_PASS',
        ],
        {
          dataDir,
          homeDir: fakeHome,
          env: { CDECK_TEST_PASS: secretPass },
        },
      );
      expect(exportSingleRes.exitCode).toBe(0);
      expect(exportSingleRes.stdout).toContain('Profiles:    1');
      expect(exportSingleRes.stdout).toContain('<redacted-home>/exports/single.cdeck');
      expect(exportSingleRes.stdout).not.toContain(secretPass);

      const verifyTextRes = await runCliCommand(
        ['backup', 'verify', '--in', outFileSingle, '--passphrase-file', passFilePath],
        { homeDir: fakeHome },
      );
      expect(verifyTextRes.exitCode).toBe(0);
      expect(verifyTextRes.stdout).toContain('Backup Verification: VERIFIED');
      expect(verifyTextRes.stdout).toContain('Backup-Beta');
      expect(verifyTextRes.stdout).not.toContain('Backup-Alpha');
      expect(verifyTextRes.stdout).not.toContain(secretPass);
      expect(verifyTextRes.stdout).not.toContain(fakeHome);
    });

    it('rejects raw --passphrase flag, symlinks, wrong passphrase, and leaks zero hostPath/passphrase even on legacy v1 backups with mounts', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-backup-sec-');
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const p1 = makeProfile({ name: 'Sec-Profile', mixedPort: 24410, dnsPort: 34410 });
      await writeStateFixture(dataDir, { profiles: [p1] });

      // 1. NEVER accept raw --passphrase <secret> or --passphrase=<secret> and NEVER echo the secret
      const leakedCandidate = 'RAW_CLI_SECRET_MUST_NEVER_ECHO_999';
      const rawFlagRes1 = await runCliCommand(
        ['backup', 'export', '--out', path.join(fakeHome, 'a.cdeck'), '--passphrase', leakedCandidate],
        { dataDir, homeDir: fakeHome },
      );
      expect(rawFlagRes1.exitCode).toBe(2);
      expect(rawFlagRes1.stderr).toMatch(/--passphrase is forbidden/i);
      expect(rawFlagRes1.stderr).not.toContain(leakedCandidate);
      expect(rawFlagRes1.stdout).not.toContain(leakedCandidate);

      const rawFlagRes2 = await runCliCommand(
        ['backup', 'verify', '--in', path.join(fakeHome, 'a.cdeck'), `--passphrase=${leakedCandidate}`],
        { dataDir, homeDir: fakeHome },
      );
      expect(rawFlagRes2.exitCode).toBe(2);
      expect(rawFlagRes2.stderr).toMatch(/--passphrase is forbidden/i);
      expect(rawFlagRes2.stderr).not.toContain(leakedCandidate);

      // 2. Reject symlinks for --passphrase-file, --out, and --in
      const realPassFile = path.join(fakeHome, 'real.pass');
      await fsp.writeFile(realPassFile, 'valid-passphrase-12345\n', { mode: 0o600 });
      const symlinkPassFile = path.join(fakeHome, 'link.pass');
      await fsp.symlink(realPassFile, symlinkPassFile);

      const symPassRes = await runCliCommand(
        [
          'backup',
          'export',
          '--out',
          path.join(fakeHome, 'ok.cdeck'),
          '--passphrase-file',
          symlinkPassFile,
        ],
        { dataDir, homeDir: fakeHome },
      );
      expect(symPassRes.exitCode).toBe(1);
      expect(symPassRes.stderr).toMatch(/symbolic link/i);
      expect(symPassRes.stderr).not.toContain(fakeHome);

      const realTarget = path.join(fakeHome, 'real-target.cdeck');
      await fsp.writeFile(realTarget, 'DO-NOT-OVERWRITE', 'utf8');
      const symlinkOut = path.join(fakeHome, 'out-link.cdeck');
      await fsp.symlink(realTarget, symlinkOut);

      const symOutRes = await runCliCommand(
        ['backup', 'export', '--out', symlinkOut, '--passphrase-file', realPassFile],
        { dataDir, homeDir: fakeHome },
      );
      expect(symOutRes.exitCode).toBe(1);
      expect(symOutRes.stderr).toMatch(/symbolic link/i);
      expect(await fsp.readFile(realTarget, 'utf8')).toBe('DO-NOT-OVERWRITE');

      // Dangling symlink on --out MUST also be rejected
      const danglingOut = path.join(fakeHome, 'dangling-out.cdeck');
      await fsp.symlink(path.join(fakeHome, 'does-not-exist-yet.cdeck'), danglingOut);
      const danglingOutRes = await runCliCommand(
        ['backup', 'export', '--out', danglingOut, '--passphrase-file', realPassFile],
        { dataDir, homeDir: fakeHome },
      );
      expect(danglingOutRes.exitCode).toBe(1);
      expect(danglingOutRes.stderr).toMatch(/symbolic link/i);
      expect(fs.existsSync(path.join(fakeHome, 'does-not-exist-yet.cdeck'))).toBe(false);

      // Mutually exclusive --passphrase-file and --passphrase-env -> exitCode 2
      const bothSourcesRes = await runCliCommand(
        [
          'backup',
          'export',
          '--out',
          path.join(fakeHome, 'both.cdeck'),
          '--passphrase-file',
          realPassFile,
          '--passphrase-env',
          'MY_PASS',
        ],
        { dataDir, homeDir: fakeHome, env: { MY_PASS: 'valid-passphrase-12345' } },
      );
      expect(bothSourcesRes.exitCode).toBe(2);
      expect(bothSourcesRes.stderr).toMatch(/not both/i);

      // Export a real backup then test symlink --in and wrong passphrase
      const realBackupPath = path.join(fakeHome, 'real-valid.cdeck');
      const validExport = await runCliCommand(
        ['backup', 'export', '--out', realBackupPath, '--passphrase-file', realPassFile],
        { dataDir, homeDir: fakeHome },
      );
      expect(validExport.exitCode).toBe(0);

      const symlinkIn = path.join(fakeHome, 'in-link.cdeck');
      await fsp.symlink(realBackupPath, symlinkIn);
      const symInRes = await runCliCommand(
        ['backup', 'verify', '--in', symlinkIn, '--passphrase-file', realPassFile],
        { homeDir: fakeHome },
      );
      expect(symInRes.exitCode).toBe(1);
      expect(symInRes.stderr).toMatch(/symbolic link/i);

      // 3. Wrong passphrase -> exitCode 1, zero passphrase echo
      const wrongPass = 'WRONG_SECRET_PASSPHRASE_888';
      const wrongPassJson = await runCliCommand(
        ['backup', 'verify', '--in', realBackupPath, '--passphrase-env', 'WRONG_P', '--json'],
        { homeDir: fakeHome, env: { WRONG_P: wrongPass } },
      );
      expect(wrongPassJson.exitCode).toBe(1);
      expect(wrongPassJson.stdout).not.toContain(wrongPass);
      expect(wrongPassJson.stderr).not.toContain(wrongPass);
      const wrongParsed = JSON.parse(wrongPassJson.stdout) as { ok: boolean; error: string };
      expect(wrongParsed.ok).toBe(false);
      expect(wrongParsed.error).toMatch(/decrypt|passphrase|tampered/i);

      // 4. Legacy v1 archive containing an authorizedMount raw hostPath MUST NEVER leak hostPath during verify
      const sensitiveHostPath = '/Users/victim/super-private-client-code';
      const legacyProfile: Profile = {
        ...p1,
        authorizedMounts: [
          {
            id: 'legacy-m1',
            hostPath: sensitiveHostPath,
            guestAlias: 'client-code',
            readOnly: true,
          },
        ],
      };
      const v1Pass = 'legacy-v1-verify-passphrase';
      const v1Salt = crypto.randomBytes(32);
      const v1Iv = crypto.randomBytes(12);
      const v1Key = crypto.scryptSync(v1Pass, v1Salt, 32, { N: 16384, r: 8, p: 1 });
      const v1Cipher = crypto.createCipheriv('aes-256-gcm', v1Key, v1Iv);
      v1Cipher.setAAD(Buffer.from('claudedeck-backup-v1', 'utf8'));
      const v1Plain = JSON.stringify({
        version: 1,
        exportedAt: '2026-02-01T00:00:00.000Z',
        profiles: [legacyProfile],
      });
      const v1Ct = Buffer.concat([v1Cipher.update(v1Plain, 'utf8'), v1Cipher.final()]);
      const v1Tag = v1Cipher.getAuthTag();
      const legacyFile = path.join(fakeHome, 'legacy-v1.cdeck');
      await fsp.writeFile(
        legacyFile,
        JSON.stringify({
          format: 'claudedeck-backup',
          version: 1,
          kdf: 'scrypt',
          kdfParams: { N: 16384, r: 8, p: 1 },
          cipher: 'aes-256-gcm',
          salt: v1Salt.toString('base64'),
          iv: v1Iv.toString('base64'),
          tag: v1Tag.toString('base64'),
          ciphertext: v1Ct.toString('base64'),
        }),
        { mode: 0o600 },
      );

      const legacyVerifyRes = await runCliCommand(
        ['backup', 'verify', '--in', legacyFile, '--passphrase-env', 'LEGACY_PASS', '--json'],
        { homeDir: fakeHome, env: { LEGACY_PASS: v1Pass } },
      );
      expect(legacyVerifyRes.exitCode).toBe(0);
      expect(legacyVerifyRes.stdout).not.toContain(sensitiveHostPath);
      expect(legacyVerifyRes.stdout).not.toContain(v1Pass);
      const legacyReport = JSON.parse(legacyVerifyRes.stdout) as BackupVerifyReport;
      expect(legacyReport.version).toBe(1);
      expect(legacyReport.scryptN).toBe(16384);
      expect(legacyReport.profiles[0]?.mountCount).toBe(1);

      // 5. Hyphen-prefixed --passphrase value MUST NEVER be echoed as "Unknown flag" in stderr
      const hyphenSecret = '-SuperSecretHyphenPass999';
      const hyphenPassRes = await runCliCommand(
        ['backup', 'export', '--out', path.join(fakeHome, 'never.cdeck'), '--passphrase', hyphenSecret],
        { dataDir, homeDir: fakeHome },
      );
      expect(hyphenPassRes.exitCode).toBe(2);
      expect(hyphenPassRes.stderr).toMatch(/--passphrase is forbidden/i);
      expect(hyphenPassRes.stderr).not.toContain(hyphenSecret);
      expect(hyphenPassRes.stdout).not.toContain(hyphenSecret);
    });
  });

  describe('verify geo persistence & inspect --write-bundle --force hardening', () => {
    it('persists verified geo alignment back to state.json (preserving proxy secrets) and refuses to clobber existing runtime bundle dir without --force', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-persist-force-');

      // Start profile with UNVERIFIED geo fields in state.json
      const unverifiedProfile = makeProfile({
        id: '12121212-3434-4545-8686-787878787878',
        name: 'Unverified-To-Live',
        mixedPort: 24250,
        dnsPort: 34250,
        expectedCountryCode: 'US',
        exitIp: null,
        countryCode: null,
        timezone: null,
        lastVerifiedAt: null,
      });
      await writeStateFixture(dataDir, { profiles: [unverifiedProfile] });

      // 1. Before verify: inspect --write-bundle refuses because geo is unverified
      const preInspect = await runCliCommand(
        ['inspect', 'Unverified-To-Live', '--write-bundle', '--json'],
        { dataDir },
      );
      expect(preInspect.exitCode).toBe(0);
      expect((JSON.parse(preInspect.stdout) as ProfileInspectionReport).bundleMaterialized).toBe(
        false,
      );

      // 2. Run verify -> persists resolvedExitIp, resolvedCountryCode, resolvedCity, resolvedAsn,
      //    resolvedTimezone, resolvedLocale, resolvedBrowserLang, lastVerifiedAt back to state.json!
      const verifiedAtIso = new Date().toISOString();
      const verifyRes = await runCliCommand(['verify', 'Unverified-To-Live', '--json'], {
        dataDir,
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.201',
          countryCode: 'US',
          countryName: 'United States',
          city: 'Seattle',
          asn: 'AS16509',
          timezone: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 42,
          checkedAt: verifiedAtIso,
          error: null,
        }),
      });
      expect(verifyRes.exitCode).toBe(0);

      const persistedRaw = JSON.parse(
        await fsp.readFile(path.join(dataDir, 'state.json'), 'utf8'),
      ) as {
        profiles: Profile[];
        proxyNodes: Array<{ outboundConfig?: Record<string, unknown>; secretRefId?: string }>;
      };
      expect(persistedRaw.profiles[0]?.geo).toMatchObject({
        resolvedExitIp: '198.51.100.201',
        resolvedCountryCode: 'US',
        resolvedCity: 'Seattle',
        resolvedAsn: 'AS16509',
        resolvedTimezone: 'America/Los_Angeles',
        resolvedLocale: 'en_US.UTF-8',
        resolvedBrowserLang: 'en-US',
        lastVerifiedAt: verifiedAtIso,
      });
      // Raw proxy node secrets in state.json MUST remain completely intact!
      expect(persistedRaw.proxyNodes[0]?.secretRefId).toBe('vault-secret-ref-proxy-001');
      expect(JSON.stringify(persistedRaw.proxyNodes[0]?.outboundConfig)).toContain(
        'SUPER_SECRET_VLESS_UUID_DO_NOT_LEAK',
      );

      // 3. First inspect --write-bundle (bundleDir does not exist yet) succeeds using freshly persisted geo!
      const firstWrite = await runCliCommand(
        ['inspect', 'Unverified-To-Live', '--write-bundle', '--json'],
        { dataDir },
      );
      expect(firstWrite.exitCode).toBe(0);
      expect((JSON.parse(firstWrite.stdout) as ProfileInspectionReport).bundleMaterialized).toBe(
        true,
      );

      // Simulate live Lima HOST_PROXY_UPSTREAM=192.168.5.2 in bootstrap.env inside bundleDir
      const bundleDir = path.join(dataDir, 'runtimes', unverifiedProfile.id);
      const bootstrapPath = path.join(bundleDir, 'bootstrap.env');
      const origBootstrap = await fsp.readFile(bootstrapPath, 'utf8');
      await fsp.writeFile(
        bootstrapPath,
        `${origBootstrap}HOST_PROXY_UPSTREAM=192.168.5.2\n# LIVE_CANARY\n`,
        { mode: 0o600 },
      );

      // 4. Second inspect --write-bundle WITHOUT --force refuses to clobber existing Lima bundle dir!
      const blockedClobber = await runCliCommand(
        ['inspect', 'Unverified-To-Live', '--write-bundle', '--json'],
        { dataDir },
      );
      expect(blockedClobber.exitCode).toBe(0);
      const blockedReport = JSON.parse(blockedClobber.stdout) as ProfileInspectionReport;
      expect(blockedReport.bundleMaterialized).toBe(false);
      expect(blockedReport.warnings.some((w) => /without --force/i.test(w))).toBe(true);
      expect(await fsp.readFile(bootstrapPath, 'utf8')).toContain('# LIVE_CANARY');

      // 5. Passing --write-bundle --force overwrites bundleDir cleanly while preserving HOST_PROXY_UPSTREAM!
      const forcedWrite = await runCliCommand(
        ['inspect', 'Unverified-To-Live', '--write-bundle', '--force', '--json'],
        { dataDir },
      );
      expect(forcedWrite.exitCode).toBe(0);
      const forcedReport = JSON.parse(forcedWrite.stdout) as ProfileInspectionReport;
      expect(forcedReport.bundleMaterialized).toBe(true);
      const rewrittenBootstrap = await fsp.readFile(bootstrapPath, 'utf8');
      expect(rewrittenBootstrap).not.toContain('# LIVE_CANARY');
      expect(rewrittenBootstrap).toContain('HOST_PROXY_UPSTREAM=192.168.5.2');
    });

    it('validates DeckStateSchema before persisting geo patches, refreshes state.json.bak cleanly, and rejects invalid country codes without corrupting state.json', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-geo-schema-guard-');
      const profile = makeProfile({
        id: '98989898-1212-4343-8585-969696969696',
        name: 'Schema-Guarded-Profile',
        mixedPort: 24260,
        dnsPort: 34260,
        expectedCountryCode: null,
        exitIp: null,
        countryCode: null,
        timezone: null,
        lastVerifiedAt: null,
      });
      await writeStateFixture(dataDir, { profiles: [profile] });

      const stateFilePath = path.join(dataDir, 'state.json');
      const backupFilePath = `${stateFilePath}.bak`;
      const initialStateRaw = await fsp.readFile(stateFilePath, 'utf8');
      await fsp.writeFile(backupFilePath, initialStateRaw, { mode: 0o600 });

      // 1. Direct persistVerifiedGeoPatchesToStateFile call with malformed country codes MUST throw via DeckStateSchema
      for (const badCountryCode of ['USA', '12', 'invalid', 'U$']) {
        await expect(
          persistVerifiedGeoPatchesToStateFile(
            stateFilePath,
            new Map([
              [
                profile.id,
                {
                  resolvedExitIp: '198.51.100.88',
                  resolvedCountryCode: badCountryCode,
                  resolvedCity: 'Nowhere',
                  resolvedAsn: 'AS64500',
                  resolvedTimezone: 'America/New_York',
                  resolvedLocale: 'en_US.UTF-8',
                  resolvedBrowserLang: 'en-US',
                  lastVerifiedAt: new Date().toISOString(),
                },
              ],
            ]),
          ),
        ).rejects.toThrow();

        // Both state.json and state.json.bak MUST remain completely unmodified
        expect(await fsp.readFile(stateFilePath, 'utf8')).toBe(initialStateRaw);
        expect(await fsp.readFile(backupFilePath, 'utf8')).toBe(initialStateRaw);
      }

      // 2. CLI `verify` and `verify --all` fail closed on malformed GeoIP countryCode without corrupting state.json
      const badSingleRes = await runCliCommand(['verify', 'Schema-Guarded-Profile', '--json'], {
        dataDir,
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.89',
          countryCode: 'INVALID_CC',
          countryName: 'Unknown',
          city: 'Unknown',
          asn: 'AS64500',
          timezone: 'America/New_York',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 19,
          checkedAt: new Date().toISOString(),
          error: null,
        }),
      });
      expect(badSingleRes.exitCode).toBe(1);
      expect(await fsp.readFile(stateFilePath, 'utf8')).toBe(initialStateRaw);

      const badBatchRes = await runCliCommand(['verify', '--all', '--json'], {
        dataDir,
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.89',
          countryCode: 'USA',
          countryName: 'United States',
          city: 'New York',
          asn: 'AS64500',
          timezone: 'America/New_York',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 19,
          checkedAt: new Date().toISOString(),
          error: null,
        }),
      });
      expect(badBatchRes.exitCode).toBe(1);
      expect(await fsp.readFile(stateFilePath, 'utf8')).toBe(initialStateRaw);

      // 3. Valid geo verification updates BOTH state.json and state.json.bak cleanly with schema-valid payload
      const checkedAt = new Date().toISOString();
      const goodRes = await runCliCommand(['verify', 'Schema-Guarded-Profile', '--json'], {
        dataDir,
        verifyExitFn: async () => ({
          ok: true,
          exitIp: '198.51.100.90',
          countryCode: 'CA',
          countryName: 'Canada',
          city: 'Toronto',
          asn: 'AS64501',
          timezone: 'America/Toronto',
          alignedLocale: 'en_US.UTF-8',
          alignedBrowserLang: 'en-US',
          latencyMs: 24,
          checkedAt,
          error: null,
        }),
      });
      expect(goodRes.exitCode).toBe(0);

      const updatedStateRaw = await fsp.readFile(stateFilePath, 'utf8');
      const updatedBakRaw = await fsp.readFile(backupFilePath, 'utf8');
      expect(updatedBakRaw).toBe(updatedStateRaw);
      const parsedDeckState = DeckStateSchema.parse(JSON.parse(updatedStateRaw));
      expect(parsedDeckState.profiles[0]?.geo.resolvedCountryCode).toBe('CA');
      expect(parsedDeckState.profiles[0]?.geo.resolvedTimezone).toBe('America/Toronto');
      if (process.platform !== 'win32') {
        expect((await fsp.stat(stateFilePath)).mode & 0o777).toBe(0o600);
        expect((await fsp.stat(backupFilePath)).mode & 0o777).toBe(0o600);
      }
    });
  });

  describe('legacy dataDir fallback, path redaction, Lima YAML preview, win32 doctor & claude-vm usage', () => {
    it('falls back to legacy claudedeck-desktop/claudedeck-data when Claude-VM/claude-vm-data exists empty without state.json', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-legacy-fallback-');

      // 1. macOS: primary Claude-VM/claude-vm-data exists WITHOUT state.json, legacy has state.json -> returns legacy
      const darwinPrimary = path.join(
        fakeHome,
        'Library',
        'Application Support',
        'Claude-VM',
        'claude-vm-data',
      );
      const darwinLegacy = path.join(
        fakeHome,
        'Library',
        'Application Support',
        'claudedeck-desktop',
        'claudedeck-data',
      );
      await fsp.mkdir(darwinPrimary, { recursive: true });
      await writeStateFixture(darwinLegacy, { profiles: [] });

      expect(
        resolveDataDir({
          env: {},
          platform: 'darwin',
          homeDir: fakeHome,
        }),
      ).toBe(darwinLegacy);

      // Once primary state.json exists, primary Claude-VM/claude-vm-data takes precedence
      await writeStateFixture(darwinPrimary, { profiles: [] });
      expect(
        resolveDataDir({
          env: {},
          platform: 'darwin',
          homeDir: fakeHome,
        }),
      ).toBe(darwinPrimary);

      // 2. Windows & Linux also fall back cleanly when primary dir exists empty without state.json
      const winAppData = path.join(fakeHome, 'WinRoaming');
      const winPrimary = path.join(winAppData, 'Claude-VM', 'claude-vm-data');
      const winLegacy = path.join(winAppData, 'claudedeck-desktop', 'claudedeck-data');
      await fsp.mkdir(winPrimary, { recursive: true });
      await writeStateFixture(winLegacy, { profiles: [] });
      expect(
        resolveDataDir({
          env: { APPDATA: winAppData },
          platform: 'win32',
          homeDir: fakeHome,
        }),
      ).toBe(winLegacy);

      const linuxXdg = path.join(fakeHome, 'xdg-config');
      const linuxPrimary = path.join(linuxXdg, 'Claude-VM', 'claude-vm-data');
      const linuxLegacy = path.join(linuxXdg, 'claudedeck-desktop', 'claudedeck-data');
      await fsp.mkdir(linuxPrimary, { recursive: true });
      await writeStateFixture(linuxLegacy, { profiles: [] });
      expect(
        resolveDataDir({
          env: { XDG_CONFIG_HOME: linuxXdg },
          platform: 'linux',
          homeDir: fakeHome,
        }),
      ).toBe(linuxLegacy);
    });

    it('performs case-insensitive and slash-normalized path redaction without regex or dollar-sign replacement bugs', () => {
      // 1. Windows mixed-case, forward-slash, backslash, and JSON double-backslash redaction
      const winHome = 'C:\\Users\\Alice.Dev+1 (Corp)';
      const winMount = 'C:\\Users\\Alice.Dev+1 (Corp)\\Projects\\Secret[App]$1';
      const rawLog = [
        'mount1=c:/users/alice.dev+1 (corp)/projects/secret[app]$1/src/index.ts',
        'mount2=C:\\USERS\\ALICE.DEV+1 (CORP)\\PROJECTS\\SECRET[APP]$1\\env',
        `json=${JSON.stringify({ path: `${winMount}\\config.json`, home: `${winHome}\\state.json` })}`,
        'homeSlash=c:/USERS/alice.dev+1 (corp)/AppData/Roaming/Claude-VM',
      ].join('\n');

      const redacted = redactHostPaths(rawLog, winHome, [
        { hostPath: winMount, guestAlias: 'secret-app' },
      ]);
      expect(redacted).not.toMatch(/alice\.dev/i);
      expect(redacted).not.toMatch(/secret\[app\]/i);
      expect(redacted).toContain('mount1=/workspace/projects/secret-app/src/index.ts');
      expect(redacted).toContain('mount2=/workspace/projects/secret-app\\env');
      expect(redacted).toContain('homeSlash=<redacted-home>/AppData/Roaming/Claude-VM');
      // Verify embedded JSON remains valid JSON after redacting JSON-escaped Windows backslashes
      const jsonLine = redacted.split('\n').find((line) => line.startsWith('json='))!;
      const parsedEmbedded = JSON.parse(jsonLine.slice('json='.length)) as {
        path: string;
        home: string;
      };
      expect(parsedEmbedded.path).toBe('/workspace/projects/secret-app\\config.json');
      expect(parsedEmbedded.home).toBe('<redacted-home>\\state.json');

      // 2. macOS case-insensitive $HOME redaction
      const macRedacted = redactHostHome(
        'Found at /users/alice/Library/Application Support and /USERS/ALICE/.ssh',
        '/Users/Alice',
      );
      expect(macRedacted).toBe(
        'Found at <redacted-home>/Library/Application Support and <redacted-home>/.ssh',
      );

      // 3. Dollar-sign replacement patterns ($&, $$, $', $`, $1) are NEVER expanded
      const trickyReplacement = '/workspace/projects/$&$$$\'$`$1';
      const dollarOut = replaceLiteralAll(
        'prefix C:/Users/Bob$2/repo suffix',
        'c:\\users\\bob$2\\repo',
        trickyReplacement,
      );
      expect(dollarOut).toBe(`prefix ${trickyReplacement} suffix`);
    });

    it('renders valid Lima preview YAML with aarch64/x86_64 arch and Debian 13 images block', async () => {
      const armYaml = renderLimaPreviewYaml({
        proxyGatewayIp: '10.200.1.1',
        mounts: [],
        platform: 'darwin',
        arch: 'arm64',
      });
      expect(armYaml).toContain('vmType: vz\n');
      expect(armYaml).toContain('\narch: aarch64\n');
      expect(armYaml).not.toContain('arch: arm64');
      expect(armYaml).toContain('\nimages:\n');
      expect(armYaml).toContain(
        'location: https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-arm64-daily.qcow2',
      );
      expect(armYaml).toContain(
        'location: https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-amd64-daily.qcow2',
      );
      expect(armYaml).toContain('mountType: virtiofs\n');

      const x64Yaml = renderLimaPreviewYaml({
        proxyGatewayIp: '10.200.2.1',
        mounts: [],
        platform: 'linux',
        arch: 'x64',
      });
      expect(x64Yaml).toContain('vmType: qemu\n');
      expect(x64Yaml).toContain('\narch: x86_64\n');
      expect(x64Yaml).not.toContain('arch: x64');
      expect(x64Yaml).toContain('\nimages:\n');
      expect(x64Yaml).toContain('mountType: 9p\n');

      // Also verify `claude-vm inspect` preview output includes `images:` and valid Lima arch
      const dataDir = await makeTempDir('claudedeck-cli-lima-preview-');
      const pPreview = makeProfile({
        name: 'Lima-Preview-Check',
        mixedPort: 24270,
        dnsPort: 34270,
      });
      await writeStateFixture(dataDir, { profiles: [pPreview] });
      const inspectRes = await runCliCommand(['inspect', 'Lima-Preview-Check', '--json'], {
        dataDir,
      });
      expect(inspectRes.exitCode).toBe(0);
      const report = JSON.parse(inspectRes.stdout) as ProfileInspectionReport;
      expect(report.artifacts['lima-base.yaml']).toContain('\nimages:\n');
      expect(report.artifacts['lima-base.yaml']).toMatch(/\narch: (?:aarch64|x86_64)\n/);
      expect(report.artifacts['lima-base.yaml']).not.toMatch(/\narch: (?:arm64|x64)\n/);
    });

    it('runs doctor assertZeroHostEnvLeak cleanly on win32 and emits claude-vm in all CLI usage errors', async () => {
      const tempDir = await makeTempDir('claudedeck-cli-win32-doctor-');
      const winDoctorRes = await runCliCommand(['doctor', '--json', '--data-dir', tempDir], {
        platform: 'win32',
        homeDir: 'C:\\Users\\Alice',
      });
      expect(winDoctorRes.exitCode).toBe(0);
      const winDoctorReport = JSON.parse(winDoctorRes.stdout) as DoctorReport;
      expect(winDoctorReport.ok).toBe(true);
      expect(winDoctorReport.platform).toBe('win32');

      // Check all CLI usage strings emit `claude-vm` instead of `claudedeck`
      const usageInvocations: string[][] = [
        ['verify'],
        ['verify', 'some-profile', '--all'],
        ['inspect'],
        ['prune', 'unexpected-positional'],
        ['prune', '--dry-run', '--yes'],
        ['backup'],
        ['backup', 'unknown-sub'],
        ['backup', 'export'],
        ['backup', 'export', 'extra-arg', '--out', 'a.cdeck'],
        ['backup', 'verify'],
        ['backup', 'verify', 'extra-arg', '--in', 'a.cdeck'],
      ];
      for (const argv of usageInvocations) {
        const res = await runCliCommand(argv, { dataDir: tempDir });
        expect(res.exitCode).toBe(2);
        expect(res.stderr).toContain('claude-vm ');
        expect(res.stderr).not.toContain('claudedeck ');
      }
    });
  });

  describe('prune command (storage & cache hygiene)', () => {
    it('defaults safely to dry-run without deleting anything, then deletes orphaned runtimes, stale mihomo/temp artifacts & regenerable browser caches with --yes while preserving active profile data, cookies, storage, and secrets', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-prune-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const userDataDir = path.join(fakeHome, 'Library', 'Application Support', 'Claude-VM');
      const dataDir = path.join(userDataDir, 'claude-vm-data');
      const partitionsDir = path.join(userDataDir, 'Partitions');
      const isolatedTmpDir = path.join(fakeHome, 'isolated-tmp');
      await fsp.mkdir(isolatedTmpDir, { recursive: true, mode: 0o700 });

      const stoppedProfile = makeProfile({
        id: '11112222-3333-4444-8555-666677778888',
        name: 'Stopped-Keep',
        status: 'stopped',
        mixedPort: 24501,
        dnsPort: 34501,
      });
      const deletedProfileId = '99998888-7777-4666-8555-444433332222';

      await writeStateFixture(dataDir, { profiles: [stoppedProfile] });
      const secretsPath = path.join(dataDir, 'secrets.enc.json');
      const vaultKeyPath = path.join(dataDir, '.vault.key');
      await fsp.writeFile(secretsPath, '{"version":1,"records":{}}', { mode: 0o600 });
      await fsp.writeFile(vaultKeyPath, crypto.randomBytes(32), { mode: 0o600 });

      // 1. Active/known profile runtime dir (MUST be preserved) vs orphaned runtime dir (MUST be pruned)
      const keptRuntimeFile = path.join(dataDir, 'runtimes', stoppedProfile.id, 'nftables.conf');
      const orphanRuntimeDir = path.join(dataDir, 'runtimes', deletedProfileId);
      const orphanRuntimeFile = path.join(orphanRuntimeDir, 'lima-base.yaml');
      await fsp.mkdir(path.dirname(keptRuntimeFile), { recursive: true });
      await fsp.mkdir(orphanRuntimeDir, { recursive: true });
      await fsp.writeFile(keptRuntimeFile, 'table inet filter {}', 'utf8');
      await fsp.writeFile(orphanRuntimeFile, 'orphan-lima-bundle-bytes-1234567890', 'utf8');

      // 2. <dataDir>/mihomo: *.tmp, *.yaml, instance-* (MUST be pruned) vs bin/mihomo & country.mmdb (MUST be preserved)
      const mihomoDir = path.join(dataDir, 'mihomo');
      const mihomoBinFile = path.join(mihomoDir, 'bin', 'mihomo');
      const mihomoMmdbFile = path.join(mihomoDir, 'country.mmdb');
      const mihomoTmpFile = path.join(mihomoDir, 'compile-991.tmp');
      const mihomoYamlFile = path.join(mihomoDir, 'stale-profile.yaml');
      const mihomoInstanceDir = path.join(mihomoDir, 'instance-24599');
      await fsp.mkdir(path.dirname(mihomoBinFile), { recursive: true });
      await fsp.mkdir(mihomoInstanceDir, { recursive: true });
      await fsp.writeFile(mihomoBinFile, '#!/bin/sh\n', { mode: 0o700 });
      await fsp.writeFile(mihomoMmdbFile, 'MMDB-KEEP', 'utf8');
      await fsp.writeFile(mihomoTmpFile, 'tmp-bytes', 'utf8');
      await fsp.writeFile(mihomoYamlFile, 'mixed-port: 24599\n', 'utf8');
      await fsp.writeFile(path.join(mihomoInstanceDir, 'cache.db'), 'instance-cache', 'utf8');

      // 3. tmpDir entries: matching stale prefixes (MUST be pruned) vs active PID-locked & unrelated temp dirs (MUST be preserved)
      const tmpMihomoRuntime = path.join(isolatedTmpDir, 'claudedeck-mihomo-runtime-stale1');
      const tmpMihomoHome = path.join(isolatedTmpDir, 'claudedeck-mihomo-home-stale2');
      const tmpScratch = path.join(isolatedTmpDir, 'claudedeck-scratch-stale3');
      const tmpElectronCache = path.join(isolatedTmpDir, 'claude-vm-electron-cache-stale4');
      const tmpActiveLocked = path.join(isolatedTmpDir, 'claudedeck-mihomo-runtime-active');
      const tmpUnrelated = path.join(isolatedTmpDir, 'other-app-temp-keep');
      for (const d of [
        tmpMihomoRuntime,
        tmpMihomoHome,
        tmpScratch,
        tmpElectronCache,
        tmpActiveLocked,
        tmpUnrelated,
      ]) {
        await fsp.mkdir(d, { recursive: true });
        await fsp.writeFile(path.join(d, 'payload.bin'), 'temp-payload-data', 'utf8');
      }
      // Mark tmpActiveLocked with our live process.pid so it is recognized as active
      await fsp.writeFile(path.join(tmpActiveLocked, 'mihomo.pid'), `${process.pid}\n`, 'utf8');

      // 4. Adjacent Electron Partitions:
      //    - Stopped profile partition: Cache, Code Cache, GPUCache, DawnGraphiteCache, DawnWebGPUCache (pruned ONLY with --include-browser-cache)
      //      AND Cookies, Local Storage, IndexedDB (NEVER touched!)
      //    - Orphaned partition claudedeck-p-<deletedId>: pruned completely ONLY with --include-browser-cache
      const stoppedPartDir = path.join(partitionsDir, `claudedeck-p-${stoppedProfile.id}`);
      const cacheDirs = [
        'Cache',
        'Code Cache',
        'GPUCache',
        'DawnGraphiteCache',
        'DawnWebGPUCache',
      ];
      for (const sub of cacheDirs) {
        const subDir = path.join(stoppedPartDir, sub);
        await fsp.mkdir(subDir, { recursive: true });
        await fsp.writeFile(path.join(subDir, 'data_0'), `cache-${sub}`, 'utf8');
      }
      const cookiesFile = path.join(stoppedPartDir, 'Cookies');
      const localStorageDir = path.join(stoppedPartDir, 'Local Storage', 'leveldb');
      const indexedDbDir = path.join(stoppedPartDir, 'IndexedDB', 'https_claude.ai_0.indexeddb');
      await fsp.mkdir(localStorageDir, { recursive: true });
      await fsp.mkdir(indexedDbDir, { recursive: true });
      await fsp.writeFile(cookiesFile, 'SQLite-session-cookies-KEEP', 'utf8');
      await fsp.writeFile(path.join(localStorageDir, '000003.log'), 'local-storage-KEEP', 'utf8');
      await fsp.writeFile(path.join(indexedDbDir, 'blob'), 'indexeddb-KEEP', 'utf8');

      const orphanPartDir = path.join(partitionsDir, `claudedeck-p-${deletedProfileId}`);
      await fsp.mkdir(orphanPartDir, { recursive: true });
      await fsp.writeFile(path.join(orphanPartDir, 'CacheData'), 'orphan-partition-bytes', 'utf8');

      // Step A: Default `claude-vm prune` (no --yes) is DRY-RUN, redacts $HOME, and deletes NOTHING!
      const dryDefaultRes = await runCliCommand(['prune', '--include-browser-cache', '--json'], {
        dataDir,
        homeDir: fakeHome,
        tmpDir: isolatedTmpDir,
      });
      expect(dryDefaultRes.exitCode).toBe(0);
      expect(dryDefaultRes.stderr).toBe('');
      expect(dryDefaultRes.stdout).not.toContain(fakeHome);
      expect(dryDefaultRes.stdout).not.toContain(realFakeHome);
      expect(dryDefaultRes.stdout).toContain('<redacted-home>');

      const dryReport = JSON.parse(dryDefaultRes.stdout) as PruneReport;
      expect(dryReport.ok).toBe(true);
      expect(dryReport.dryRun).toBe(true);
      expect(dryReport.prunedCount).toBe(0);
      expect(dryReport.reclaimedBytes).toBeGreaterThan(100);
      expect(dryReport.items.length).toBe(1 + 3 + 4 + 5 + 1); // 1 orphan runtime + 3 mihomo + 4 temp + 5 cache subdirs + 1 orphan partition
      expect(dryReport.items.every((item) => item.pruned === false)).toBe(true);

      // Confirm human-readable dry-run text output also redacts $HOME and deletes nothing
      const dryTextRes = await runCliCommand(['prune', '--dry-run', '--include-browser-cache'], {
        dataDir,
        homeDir: fakeHome,
        tmpDir: isolatedTmpDir,
      });
      expect(dryTextRes.exitCode).toBe(0);
      expect(dryTextRes.stdout).toContain('DRY RUN');
      expect(dryTextRes.stdout).not.toContain(fakeHome);
      expect(dryTextRes.stdout).not.toContain(realFakeHome);
      expect(fs.existsSync(orphanRuntimeFile)).toBe(true);
      expect(fs.existsSync(mihomoTmpFile)).toBe(true);
      expect(fs.existsSync(tmpScratch)).toBe(true);
      expect(fs.existsSync(orphanPartDir)).toBe(true);

      // Step B: `claude-vm prune --yes` WITHOUT --include-browser-cache deletes non-browser items but leaves Partitions untouched
      const pruneNoBrowserRes = await runCliCommand(['prune', '--yes', '--json'], {
        dataDir,
        homeDir: fakeHome,
        tmpDir: isolatedTmpDir,
      });
      expect(pruneNoBrowserRes.exitCode).toBe(0);
      const noBrowserReport = JSON.parse(pruneNoBrowserRes.stdout) as PruneReport;
      expect(noBrowserReport.ok).toBe(true);
      expect(noBrowserReport.dryRun).toBe(false);
      expect(noBrowserReport.prunedCount).toBe(8); // 1 orphan runtime + 3 mihomo + 4 temp
      expect(noBrowserReport.reclaimedBytes).toBeGreaterThan(50);

      expect(fs.existsSync(orphanRuntimeDir)).toBe(false);
      expect(fs.existsSync(mihomoTmpFile)).toBe(false);
      expect(fs.existsSync(mihomoYamlFile)).toBe(false);
      expect(fs.existsSync(mihomoInstanceDir)).toBe(false);
      expect(fs.existsSync(tmpMihomoRuntime)).toBe(false);
      expect(fs.existsSync(tmpMihomoHome)).toBe(false);
      expect(fs.existsSync(tmpScratch)).toBe(false);
      expect(fs.existsSync(tmpElectronCache)).toBe(false);

      // Preserved items check!
      expect(fs.existsSync(keptRuntimeFile)).toBe(true);
      expect(fs.existsSync(mihomoBinFile)).toBe(true);
      expect(fs.existsSync(mihomoMmdbFile)).toBe(true);
      expect(fs.existsSync(tmpActiveLocked)).toBe(true);
      expect(fs.existsSync(tmpUnrelated)).toBe(true);
      expect(fs.existsSync(path.join(stoppedPartDir, 'Cache'))).toBe(true);
      expect(fs.existsSync(orphanPartDir)).toBe(true);

      // Step C: `claude-vm prune --yes --include-browser-cache` prunes stopped cache subdirs + orphaned partition while preserving Cookies/Storage/Secrets!
      const pruneBrowserRes = await runCliCommand(
        ['prune', '--yes', '--include-browser-cache', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          tmpDir: isolatedTmpDir,
        },
      );
      expect(pruneBrowserRes.exitCode).toBe(0);
      expect(pruneBrowserRes.stdout).not.toContain(fakeHome);
      expect(pruneBrowserRes.stdout).not.toContain(realFakeHome);
      const browserReport = JSON.parse(pruneBrowserRes.stdout) as PruneReport;
      expect(browserReport.ok).toBe(true);
      expect(browserReport.dryRun).toBe(false);
      expect(browserReport.prunedCount).toBe(6); // 5 cache subdirs + 1 orphan partition

      for (const sub of cacheDirs) {
        expect(fs.existsSync(path.join(stoppedPartDir, sub))).toBe(false);
      }
      expect(fs.existsSync(orphanPartDir)).toBe(false);

      // Strictly preserved session & vault files!
      expect(await fsp.readFile(cookiesFile, 'utf8')).toBe('SQLite-session-cookies-KEEP');
      expect(await fsp.readFile(path.join(localStorageDir, '000003.log'), 'utf8')).toBe(
        'local-storage-KEEP',
      );
      expect(await fsp.readFile(path.join(indexedDbDir, 'blob'), 'utf8')).toBe('indexeddb-KEEP');
      expect(fs.existsSync(path.join(dataDir, 'state.json'))).toBe(true);
      expect(fs.existsSync(secretsPath)).toBe(true);
      expect(fs.existsSync(vaultKeyPath)).toBe(true);
    });

    it('refuses to delete anything with exitCode 1 when any profile is running, provisioning, verifying_egress, or stopping', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-prune-active-');
      const dataDir = path.join(fakeHome, 'claudedeck-data');
      const isolatedTmpDir = path.join(fakeHome, 'tmp');
      await fsp.mkdir(isolatedTmpDir, { recursive: true });

      const orphanRuntimeDir = path.join(dataDir, 'runtimes', 'deadbeef-0000-4000-8000-000000000000');
      await fsp.mkdir(orphanRuntimeDir, { recursive: true });
      await fsp.writeFile(path.join(orphanRuntimeDir, 'artifact.txt'), 'do-not-delete', 'utf8');

      for (const activeStatus of [
        'running',
        'provisioning',
        'verifying_egress',
        'stopping',
      ] as const) {
        const activeProfile = makeProfile({
          name: `Active-${activeStatus}`,
          status: activeStatus,
          mixedPort: 24520,
          dnsPort: 34520,
        });
        await writeStateFixture(dataDir, { profiles: [activeProfile] });

        const textRes = await runCliCommand(['prune', '--yes'], {
          dataDir,
          homeDir: fakeHome,
          tmpDir: isolatedTmpDir,
        });
        expect(textRes.exitCode).toBe(1);
        expect(textRes.stderr).toContain(`Active-${activeStatus}`);
        expect(textRes.stderr).toContain(activeStatus);
        expect(textRes.stderr).not.toContain(fakeHome);
        expect(fs.existsSync(path.join(orphanRuntimeDir, 'artifact.txt'))).toBe(true);

        const jsonRes = await runCliCommand(['prune', '--yes', '--json'], {
          dataDir,
          homeDir: fakeHome,
          tmpDir: isolatedTmpDir,
        });
        expect(jsonRes.exitCode).toBe(1);
        expect(jsonRes.stdout).not.toContain(fakeHome);
        const parsed = JSON.parse(jsonRes.stdout) as PruneReport;
        expect(parsed.ok).toBe(false);
        expect(parsed.prunedCount).toBe(0);
        expect(parsed.error).toContain(`Active-${activeStatus}`);
        expect(fs.existsSync(path.join(orphanRuntimeDir, 'artifact.txt'))).toBe(true);
      }
    });

    it('rejects symlink --data-dir / state.json and never follows symlinks inside runtimes, mihomo, tmpdir, or Partitions', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-prune-symlink-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const userDataDir = path.join(fakeHome, 'Claude-VM');
      const dataDir = path.join(userDataDir, 'claude-vm-data');
      const partitionsDir = path.join(userDataDir, 'Partitions');
      const isolatedTmpDir = path.join(fakeHome, 'tmp');
      const externalProtectedDir = path.join(fakeHome, 'external-protected');
      const externalSecretFile = path.join(externalProtectedDir, 'important.txt');
      await fsp.mkdir(externalProtectedDir, { recursive: true });
      await fsp.mkdir(isolatedTmpDir, { recursive: true });
      await fsp.writeFile(externalSecretFile, 'PROTECTED_OUTSIDE_CONTENT', 'utf8');

      const stoppedProfile = makeProfile({
        id: 'aaaa1111-2222-4333-8444-555566667777',
        name: 'Symlink-Guard-Profile',
        status: 'stopped',
        mixedPort: 24530,
        dnsPort: 34530,
      });
      await writeStateFixture(dataDir, { profiles: [stoppedProfile] });

      if (process.platform !== 'win32') {
        // 1. Symlink --data-dir MUST fail closed with exitCode 1
        const symlinkDataDir = path.join(fakeHome, 'symlink-data-dir');
        await fsp.symlink(dataDir, symlinkDataDir);
        const symDataRes = await runCliCommand(['prune', '--yes', '--data-dir', symlinkDataDir], {
          homeDir: fakeHome,
          tmpDir: isolatedTmpDir,
        });
        expect(symDataRes.exitCode).toBe(1);
        expect(symDataRes.stderr).toMatch(/symbolic link/i);
        expect(symDataRes.stderr).not.toContain(fakeHome);
        expect(symDataRes.stderr).not.toContain(realFakeHome);

        // 2. Symlinks planted inside runtimes/, mihomo/, tmpDir/, and Partitions/ MUST NEVER be followed or delete their targets
        await fsp.mkdir(path.join(dataDir, 'runtimes'), { recursive: true });
        await fsp.mkdir(path.join(dataDir, 'mihomo'), { recursive: true });
        const stoppedPartDir = path.join(partitionsDir, `claudedeck-p-${stoppedProfile.id}`);
        await fsp.mkdir(stoppedPartDir, { recursive: true });

        const symRuntime = path.join(dataDir, 'runtimes', 'orphan-symlink-runtime');
        const symMihomo = path.join(dataDir, 'mihomo', 'evil.yaml');
        const symTmp = path.join(isolatedTmpDir, 'claudedeck-scratch-evil-link');
        const symCache = path.join(stoppedPartDir, 'Cache');
        await fsp.symlink(externalProtectedDir, symRuntime);
        await fsp.symlink(externalSecretFile, symMihomo);
        await fsp.symlink(externalProtectedDir, symTmp);
        await fsp.symlink(externalProtectedDir, symCache);

        const res = await runCliCommand(
          ['prune', '--yes', '--include-browser-cache', '--json'],
          {
            dataDir,
            homeDir: fakeHome,
            tmpDir: isolatedTmpDir,
          },
        );
        expect(res.exitCode).toBe(0);
        expect(res.stdout).not.toContain(fakeHome);
        expect(res.stdout).not.toContain(realFakeHome);

        const report = JSON.parse(res.stdout) as PruneReport;
        expect(report.ok).toBe(true);
        expect(report.prunedCount).toBe(0);
        expect(report.skippedSymlinks?.length).toBe(4);
        expect(await fsp.readFile(externalSecretFile, 'utf8')).toBe('PROTECTED_OUTSIDE_CONTENT');
        expect((await fsp.lstat(symRuntime)).isSymbolicLink()).toBe(true);
        expect((await fsp.lstat(symMihomo)).isSymbolicLink()).toBe(true);
        expect((await fsp.lstat(symTmp)).isSymbolicLink()).toBe(true);
        expect((await fsp.lstat(symCache)).isSymbolicLink()).toBe(true);
      }
    });

    it('preserves live <workDir>/mihomo.pid runtime directories and Electron SingletonLock partitions', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-prune-live-locks-');
      const userDataDir = path.join(fakeHome, 'Library', 'Application Support', 'Claude-VM');
      const dataDir = path.join(userDataDir, 'claude-vm-data');
      const partitionsDir = path.join(userDataDir, 'Partitions');
      const isolatedTmpDir = path.join(fakeHome, 'tmp');
      await fsp.mkdir(isolatedTmpDir, { recursive: true });

      const stoppedProfile = makeProfile({
        id: '12345678-1234-4234-8234-1234567890ab',
        name: 'Stopped-With-Live-Locks',
        status: 'stopped',
        mixedPort: 24540,
        dnsPort: 34540,
      });
      await writeStateFixture(dataDir, { profiles: [stoppedProfile] });

      // 1. Live mihomo workDir inside <dataDir>/mihomo/instance-24540 vs dead instance-24599
      const liveInstanceDir = path.join(dataDir, 'mihomo', 'instance-24540');
      const deadInstanceDir = path.join(dataDir, 'mihomo', 'instance-24599');
      await fsp.mkdir(liveInstanceDir, { recursive: true });
      await fsp.mkdir(deadInstanceDir, { recursive: true });
      await fsp.writeFile(path.join(liveInstanceDir, 'mihomo.pid'), `${process.pid}\n`, 'utf8');
      await fsp.writeFile(path.join(liveInstanceDir, 'config.yaml'), 'live-keep', 'utf8');
      await fsp.writeFile(path.join(deadInstanceDir, 'mihomo.pid'), '999999\n', 'utf8');
      await fsp.writeFile(path.join(deadInstanceDir, 'config.yaml'), 'dead-prune', 'utf8');

      // 2. Electron SingletonLock symlink (`<hostname>-<pid>`) on userDataDir blocks browser-cache deletion on POSIX
      const partCacheDir = path.join(
        partitionsDir,
        `claudedeck-p-${stoppedProfile.id}`,
        'Cache',
      );
      await fsp.mkdir(partCacheDir, { recursive: true });
      await fsp.writeFile(path.join(partCacheDir, 'index'), 'active-electron-cache', 'utf8');

      if (process.platform !== 'win32') {
        const singletonLockPath = path.join(userDataDir, 'SingletonLock');
        await fsp.symlink(`${os.hostname()}-${process.pid}`, singletonLockPath);

        const lockedRes = await runCliCommand(
          ['prune', '--yes', '--include-browser-cache', '--json'],
          {
            dataDir,
            homeDir: fakeHome,
            tmpDir: isolatedTmpDir,
          },
        );
        expect(lockedRes.exitCode).toBe(0);
        const lockedReport = JSON.parse(lockedRes.stdout) as PruneReport;
        expect(lockedReport.ok).toBe(true);
        expect(fs.existsSync(liveInstanceDir)).toBe(true);
        expect(fs.existsSync(deadInstanceDir)).toBe(false);
        expect(fs.existsSync(partCacheDir)).toBe(true);

        // Removing SingletonLock allows stopped browser cache to be pruned while live mihomo.pid stays protected
        await fsp.unlink(singletonLockPath);
      }

      const unlockedRes = await runCliCommand(
        ['prune', '--yes', '--include-browser-cache', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          tmpDir: isolatedTmpDir,
        },
      );
      expect(unlockedRes.exitCode).toBe(0);
      expect(fs.existsSync(deadInstanceDir)).toBe(false);
      expect(fs.existsSync(partCacheDir)).toBe(false);
      expect(fs.existsSync(liveInstanceDir)).toBe(true);
    });
  });

  describe('v0.1.5 CLI translation, non-TUI ask, clean-room shell/exec & parity checks', () => {
    function createMockGoogleTranslatorFetch(callLog: Array<{ url: string; targetLang: string }>) {
      return async (url: string, init?: RequestInit): Promise<Response> => {
        if (url.startsWith('https://translate-pa.googleapis.com/v1/translateHtml')) {
          const parsedBody = JSON.parse(String(init?.body ?? '[]')) as [
            [string[], string, string],
            string,
          ];
          const texts = parsedBody[0]?.[0] ?? [];
          const targetLang = parsedBody[0]?.[2] ?? 'zh-CN';
          callLog.push({ url, targetLang });

          const translated = texts.map((line) => {
            if (targetLang === 'en') {
              return line
                .replace(/请检查文件/g, 'Please inspect file')
                .replace(/并使用参数/g, 'and pass flag')
                .replace(/读取环境变量/g, 'reading env');
            }
            return line
              .replace(/Updated module in/g, '已更新模块位于')
              .replace(/All checks passed with/g, '所有检查均已通过，携带参数');
          });
          return new Response(JSON.stringify([translated, texts.map(() => 'auto')]), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        throw new Error(`Unexpected translation URL in test: ${url}`);
      };
    }

    it('translates rich text via profile dedicated proxy preserving fenced code, inline code, /workspace/projects paths, --flags, $ENV & ANSI, and fails closed when proxy port is down', async () => {
      const dataDir = await makeTempDir('claudedeck-cli-translate-');
      const downPort = await getUnusedLocalPort();

      // Start a real local HTTP proxy + local mock DeepSeek upstream to verify createProfileProxyFetch end-to-end
      let proxyHits = 0;
      const upstreamServer = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
            messages?: Array<{ role: string; content: string }>;
          };
          const userMsg = parsed.messages?.find((m) => m.role === 'user')?.content ?? '[]';
          const items = JSON.parse(userMsg) as Array<{ id: number; text: string }>;
          const out = items.map((item) => ({
            id: item.id,
            translation: item.text.replace(/Refactor authentication in/g, '重构认证逻辑于'),
          }));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              choices: [{ message: { content: JSON.stringify(out) } }],
            }),
          );
        });
      });
      serversToClose.push(upstreamServer);
      const upstreamPort = await listenOnRandomLocalPort(upstreamServer);

      const proxyServer = http.createServer((req, res) => {
        proxyHits += 1;
        const target = new URL(req.url ?? 'http://127.0.0.1');
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const proxyReq = http.request(
            {
              hostname: target.hostname,
              port: Number(target.port),
              path: `${target.pathname}${target.search}`,
              method: req.method,
              headers: req.headers,
            },
            (upRes) => {
              res.writeHead(upRes.statusCode ?? 502, upRes.headers);
              upRes.pipe(res);
            },
          );
          proxyReq.end(Buffer.concat(chunks));
        });
      });
      serversToClose.push(proxyServer);
      const liveMixedPort = await listenOnRandomLocalPort(proxyServer);

      const liveProfile = makeProfile({
        id: '77771111-1111-4111-8111-111111111111',
        name: 'Translate-Live',
        mixedPort: liveMixedPort,
        dnsPort: 34601,
      });
      const downProfile = makeProfile({
        id: '77772222-2222-4222-8222-222222222222',
        name: 'Translate-Down',
        mixedPort: downPort,
        dnsPort: 34602,
        existingProfiles: [liveProfile],
      });
      const unboundProfile = makeProfile({
        id: '77773333-3333-4333-8333-333333333333',
        name: 'Translate-Unbound',
        mixedPort: liveMixedPort + 1,
        dnsPort: 34603,
        proxyTargetId: null,
        existingProfiles: [liveProfile, downProfile],
      });

      await writeStateFixture(dataDir, {
        profiles: [liveProfile, downProfile, unboundProfile],
        translationSettings: {
          engine: 'google',
          deepseekApiHost: `http://127.0.0.1:${upstreamPort}/v1`,
          deepseekModel: 'deepseek-chat',
          ollamaApiHost: 'http://127.0.0.1:11434/v1',
          allowLocalOllama: true,
        },
      });

      // 1. Fail-closed when profile dedicatedMixedPort is unreachable
      const googleCalls: Array<{ url: string; targetLang: string }> = [];
      const downRes = await runCliCommand(
        ['translate', 'Translate-Down', '--json', '--', 'Hello world'],
        {
          dataDir,
          translatorFetchOverride: createMockGoogleTranslatorFetch(googleCalls),
        },
      );
      expect(downRes.exitCode).toBe(1);
      const downReport = JSON.parse(downRes.stdout) as CliTranslateReport;
      expect(downReport.ok).toBe(false);
      expect(downReport.error).toMatch(/Fail-closed.*unreachable/i);
      expect(googleCalls).toHaveLength(0);

      // 2. Fail-closed when profile has no bound proxy
      const unboundRes = await runCliCommand(
        ['translate', 'Translate-Unbound', '--', 'Hello world'],
        {
          dataDir,
          translatorFetchOverride: createMockGoogleTranslatorFetch(googleCalls),
        },
      );
      expect(unboundRes.exitCode).toBe(1);
      expect(unboundRes.stderr).toMatch(/Fail-closed.*no bound proxy/i);

      // 3. Preserves fenced code, inline code, /workspace/projects/..., --flags, $ENV, and ANSI escapes
      const richInput = [
        '\u001b[32m请检查文件\u001b[0m /workspace/projects/demo-app/src/auth.ts 并使用参数 --strict-check 读取环境变量 $CLAUDE_ENV_MODE 以及 `pnpm test`',
        '```ts',
        'export const token = process.env.SECRET_TOKEN;',
        '```',
      ].join('\n');

      const richRes = await runCliCommand(
        ['translate', 'Translate-Live', '--direction', 'input', '--json', '--', richInput],
        {
          dataDir,
          translatorFetchOverride: createMockGoogleTranslatorFetch(googleCalls),
        },
      );
      expect(richRes.exitCode).toBe(0);
      const richReport = JSON.parse(richRes.stdout) as CliTranslateReport;
      expect(richReport.ok).toBe(true);
      expect(richReport.translated).toBe(true);
      expect(richReport.direction).toBe('input');
      expect(richReport.protectedCount).toBeGreaterThanOrEqual(5);
      expect(richReport.text).toContain('Please inspect file');
      expect(richReport.text).toContain('/workspace/projects/demo-app/src/auth.ts');
      expect(richReport.text).toContain('--strict-check');
      expect(richReport.text).toContain('$CLAUDE_ENV_MODE');
      expect(richReport.text).toContain('`pnpm test`');
      expect(richReport.text).toContain('\u001b[32m');
      expect(richReport.text).toContain('export const token = process.env.SECRET_TOKEN;');

      // 4. End-to-end real proxyFetch through 127.0.0.1:<liveMixedPort>
      const e2eProxyRes = await runCliCommand(
        [
          'translate',
          'Translate-Live',
          '--engine',
          'deepseek',
          '--',
          'Refactor authentication in /workspace/projects/api/index.ts with --dry-run',
        ],
        {
          dataDir,
          allowPrivateTestUpstream: true,
          env: { CLAUDE_VM_DEEPSEEK_API_KEY: 'sk-test-deepseek-host-only-secret' },
        },
      );
      expect(e2eProxyRes.exitCode).toBe(0);
      expect(proxyHits).toBeGreaterThan(0);
      expect(e2eProxyRes.stdout).toContain('重构认证逻辑于');
      expect(e2eProxyRes.stdout).toContain('/workspace/projects/api/index.ts');
      expect(e2eProxyRes.stdout).toContain('--dry-run');

      // 5. Loopback Ollama 127.0.0.1:11434 works even when mixedPort is down (while bound proxy is configured)
      const ollamaRes = await runCliCommand(
        ['translate', 'Translate-Down', '--engine', 'ollama', '--', 'Refactor authentication in `main.ts`'],
        {
          dataDir,
          translatorFetchOverride: async (url: string, init?: RequestInit) => {
            expect(url).toBe('http://127.0.0.1:11434/v1/chat/completions');
            const body = JSON.parse(String(init?.body ?? '{}')) as {
              messages: Array<{ role: string; content: string }>;
            };
            const userArr = JSON.parse(
              body.messages.find((m) => m.role === 'user')?.content ?? '[]',
            ) as Array<{ id: number; text: string }>;
            const out = userArr.map((x) => ({
              id: x.id,
              translation: x.text.replace('Refactor authentication in', '本地模型重构认证于'),
            }));
            return new Response(
              JSON.stringify({ choices: [{ message: { content: JSON.stringify(out) } }] }),
              { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
          },
        },
      );
      expect(ollamaRes.exitCode).toBe(0);
      expect(ollamaRes.stdout).toContain('本地模型重构认证于');
      expect(ollamaRes.stdout).toContain('`main.ts`');
    });

    it('runs non-TUI bidirectional claude-vm ask via mocked guest runner without leaking translation keys or host env, and fails closed when proxy port is down', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-ask-home-');
      const dataDir = path.join(fakeHome, 'data');
      const limaRootDir = await makeTempDir('claudedeck-cli-ask-lima-');
      const downPort = await getUnusedLocalPort();

      const tcpListener = net.createServer((sock) => sock.end());
      serversToClose.push(tcpListener);
      const liveMixedPort = await listenOnRandomLocalPort(tcpListener);

      const askProfile = makeProfile({
        id: '88881111-2222-4333-8444-555566667777',
        name: 'Ask-US',
        runtimeMode: 'local-vm',
        mixedPort: liveMixedPort,
        dnsPort: 34610,
      });
      const downAskProfile = makeProfile({
        id: '88889999-2222-4333-8444-555566667777',
        name: 'Ask-Down',
        runtimeMode: 'local-vm',
        mixedPort: downPort,
        dnsPort: 34611,
        existingProfiles: [askProfile],
      });
      await writeStateFixture(dataDir, { profiles: [askProfile, downAskProfile] });

      const googleCalls: Array<{ url: string; targetLang: string }> = [];
      const capturedGuestCalls: GuestClaudeExecRequest[] = [];

      // 1. Fail-closed when proxy port is down: NEVER invokes guest Claude runner even with --engine ollama
      const blockedAsk = await runCliCommand(
        ['ask', 'Ask-Down', '--engine', 'ollama', '--', '请检查文件 `a.ts`'],
        {
          dataDir,
          homeDir: fakeHome,
          limaHomeDir: limaRootDir,
          execGuestClaudeImpl: async (req) => {
            capturedGuestCalls.push(req);
            return { stdout: 'should-never-run', exitCode: 0 };
          },
        },
      );
      expect(blockedAsk.exitCode).toBe(1);
      expect(blockedAsk.stderr).toMatch(/Fail-closed.*unreachable/i);
      expect(capturedGuestCalls).toHaveLength(0);

      // 2. Bidirectional zh -> en -> guest `claude -p -- <prompt>` -> zh-CN with --bilingual & --json
      const promptWithCodeAndFlags = [
        '请检查文件 /workspace/projects/core/src/server.ts 并使用参数 --max-turns',
        '```sh',
        'pnpm --filter @claudedeck/cli test',
        '```',
      ].join('\n');

      const askJsonRes = await runCliCommand(
        ['ask', 'Ask-US', '--bilingual', '--json', '--', promptWithCodeAndFlags],
        {
          dataDir,
          homeDir: fakeHome,
          limaHomeDir: limaRootDir,
          limactlPath: '/opt/homebrew/bin/limactl',
          env: {
            CLAUDE_VM_DEEPSEEK_API_KEY: 'sk-host-translator-secret-NEVER-IN-GUEST',
            ANTHROPIC_API_KEY: 'sk-host-anthropic-secret-NEVER-IN-GUEST',
          },
          translatorFetchOverride: createMockGoogleTranslatorFetch(googleCalls),
          execGuestClaudeImpl: async (req) => {
            capturedGuestCalls.push(req);
            return {
              stdout: [
                'Updated module in /workspace/projects/core/src/server.ts.',
                'All checks passed with --max-turns and $NODE_ENV.',
                '```ts',
                'const ok = true;',
                '```',
              ].join('\n'),
              stderr: '',
              exitCode: 0,
            };
          },
        },
      );

      expect(askJsonRes.exitCode).toBe(0);
      expect(capturedGuestCalls).toHaveLength(1);
      const guestCall = capturedGuestCalls[0]!;

      // Verify exact non-interactive Lima clean-room argv (`shell: false`, `-p -- <effectivePrompt>`)
      expect(guestCall.binary).toBe('/opt/homebrew/bin/limactl');
      expect(guestCall.args.slice(0, 10)).toEqual([
        'shell',
        '--workdir',
        '/',
        'claudedeck-base',
        '--',
        'sudo',
        '-n',
        `/var/lib/claudedeck/${askProfile.id}/bin/claudedeck-code-shell`,
        '-p',
        '--',
      ]);
      expect(guestCall.prompt).toContain('Please inspect file /workspace/projects/core/src/server.ts and pass flag --max-turns');
      expect(guestCall.prompt).toContain('pnpm --filter @claudedeck/cli test');

      // Verify ZERO translation keys or host secrets in Lima/guest env
      expect(guestCall.env.LIMA_HOME).toBe(path.join(limaRootDir, 'lima'));
      const serializedEnv = JSON.stringify(guestCall.env);
      expect(serializedEnv).not.toContain('sk-host-translator-secret-NEVER-IN-GUEST');
      expect(serializedEnv).not.toContain('sk-host-anthropic-secret-NEVER-IN-GUEST');
      expect(serializedEnv).not.toContain('CLAUDE_VM_DEEPSEEK_API_KEY');
      expect(serializedEnv).not.toContain('ANTHROPIC_API_KEY');

      const askReport = JSON.parse(askJsonRes.stdout) as CliAskReport;
      expect(askReport.ok).toBe(true);
      expect(askReport.inputTranslated).toBe(true);
      expect(askReport.outputTranslated).toBe(true);
      expect(askReport.bilingual).toBe(true);
      expect(askReport.translatedOutput).toContain('已更新模块位于 /workspace/projects/core/src/server.ts.');
      expect(askReport.translatedOutput).toContain('--max-turns');
      expect(askReport.translatedOutput).toContain('$NODE_ENV');
      expect(askReport.translatedOutput).toContain('const ok = true;');
      expect(askReport.output).toContain('Updated module in /workspace/projects/core/src/server.ts.');
      expect(askReport.output).toContain('--- [中文译文] ---');
      expect(askReport.output).toContain('已更新模块位于 /workspace/projects/core/src/server.ts.');

      // 3. Verify --no-translate-input and --no-translate-output bypass translation cleanly
      const prevGoogleCount = googleCalls.length;
      const passthroughAsk = await runCliCommand(
        ['ask', 'Ask-US', '--no-translate-input', '--no-translate-output', '--', 'Raw prompt --flag'],
        {
          dataDir,
          homeDir: fakeHome,
          limaHomeDir: limaRootDir,
          translatorFetchOverride: createMockGoogleTranslatorFetch(googleCalls),
          execGuestClaudeImpl: async (req) => {
            expect(req.prompt).toBe('Raw prompt --flag');
            return { stdout: 'Raw English Output\n', exitCode: 0 };
          },
        },
      );
      expect(passthroughAsk.exitCode).toBe(0);
      expect(passthroughAsk.stdout).toBe('Raw English Output\n');
      expect(googleCalls.length).toBe(prevGoogleCount);
    });

    it('verifies proxy reachability fail-closed for claude-vm shell and claude-vm exec using mocked spawnImpl/execFileImpl (never touching real limactl)', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-shell-exec-');
      const dataDir = path.join(fakeHome, 'data');
      const limaRootDir = await makeTempDir('claudedeck-cli-shell-lima-');
      const downPort = await getUnusedLocalPort();

      const tcpListener = net.createServer((sock) => sock.end());
      serversToClose.push(tcpListener);
      const liveMixedPort = await listenOnRandomLocalPort(tcpListener);

      const liveProfile = makeProfile({
        id: '99991111-2222-4333-8444-555566667777',
        name: 'Shell-Live',
        runtimeMode: 'local-vm',
        mixedPort: liveMixedPort,
        dnsPort: 34620,
      });
      const downProfile = makeProfile({
        id: '99992222-2222-4333-8444-555566667777',
        name: 'Shell-Down',
        runtimeMode: 'local-vm',
        mixedPort: downPort,
        dnsPort: 34621,
        existingProfiles: [liveProfile],
      });
      await writeStateFixture(dataDir, { profiles: [liveProfile, downProfile] });

      let spawnCalls = 0;
      const blockedShell = await runCliCommand(['shell', 'Shell-Down'], {
        dataDir,
        homeDir: fakeHome,
        limaHomeDir: limaRootDir,
        spawnImpl: async () => {
          spawnCalls += 1;
          return { exitCode: 0 };
        },
      });
      expect(blockedShell.exitCode).toBe(1);
      expect(blockedShell.stderr).toMatch(/Fail-closed.*unreachable/i);
      expect(spawnCalls).toBe(0);

      let capturedSpawnArgs: readonly string[] = [];
      let capturedSpawnShell: boolean | undefined;
      const okShell = await runCliCommand(['shell', 'Shell-Live', '--', '--continue'], {
        dataDir,
        homeDir: fakeHome,
        limaHomeDir: limaRootDir,
        limactlPath: '/opt/homebrew/bin/limactl',
        spawnImpl: async (_bin, args, opts) => {
          spawnCalls += 1;
          capturedSpawnArgs = args;
          capturedSpawnShell = opts.shell;
          expect(opts.stdio).toBe('inherit');
          expect(opts.env.LIMA_HOME).toBe(path.join(limaRootDir, 'lima'));
          return { exitCode: 0 };
        },
      });
      expect(okShell.exitCode).toBe(0);
      expect(spawnCalls).toBe(1);
      expect(capturedSpawnShell).toBe(false);
      expect(capturedSpawnArgs).toEqual([
        'shell',
        '--workdir',
        '/',
        'claudedeck-base',
        '--',
        'sudo',
        '-n',
        `/var/lib/claudedeck/${liveProfile.id}/bin/claudedeck-code-shell`,
        '--continue',
      ]);

      // `claude-vm exec`: fail-closed when proxy port is down
      let execCalls = 0;
      const blockedExec = await runCliCommand(['exec', 'Shell-Down', '--', 'git', 'status'], {
        dataDir,
        homeDir: fakeHome,
        limaHomeDir: limaRootDir,
        execFileImpl: async () => {
          execCalls += 1;
          return { stdout: '', stderr: '', exitCode: 0 };
        },
      });
      expect(blockedExec.exitCode).toBe(1);
      expect(blockedExec.stderr).toMatch(/Fail-closed.*unreachable/i);
      expect(execCalls).toBe(0);

      // `claude-vm exec --json -- git status --short`: executes with shell: false inside namespace
      const okExecJson = await runCliCommand(
        ['exec', 'Shell-Live', '--json', '--', 'git', 'status', '--short'],
        {
          dataDir,
          homeDir: fakeHome,
          limaHomeDir: limaRootDir,
          limactlPath: '/opt/homebrew/bin/limactl',
          execFileImpl: async (bin, args, opts) => {
            execCalls += 1;
            expect(bin).toBe('/opt/homebrew/bin/limactl');
            expect(opts.shell).toBe(false);
            expect(args).toContain(`cd_prof_${liveProfile.id.replace(/-/g, '').slice(0, 8)}`);
            expect(args).toContain(`/var/lib/claudedeck/${liveProfile.id}/bin/claudedeck-code-shell`);
            expect(args.slice(-4)).toEqual(['--', 'git', 'status', '--short']);
            return { stdout: 'M src/index.ts\n', stderr: '', exitCode: 0 };
          },
        },
      );
      expect(okExecJson.exitCode).toBe(0);
      expect(execCalls).toBe(1);
      const execReport = JSON.parse(okExecJson.stdout) as CliExecReport;
      expect(execReport.ok).toBe(true);
      expect(execReport.command).toEqual(['git', 'status', '--short']);
      expect(execReport.stdout).toBe('M src/index.ts\n');
    });

    it('includes shell-safe claudeCodeLaunchCmd in inspect, passes proxyNodes/proxyChains in audit, and checks Node >=22 + win32 wsl.exe --status in doctor', async () => {
      const tempRoot = await makeTempDir('claudedeck-cli-parity-');
      const dataDir = path.join(tempRoot, 'data');
      const spacedLimaDir = path.join(tempRoot, "Lima Home's Dir", 'lima');
      const spacedLimactl = '/Applications/Claude VM.app/Contents/Resources/bin/limactl';

      const p1 = makeProfile({
        id: 'aaaa7777-1111-4111-8111-111111111111',
        name: 'Parity-1',
        runtimeMode: 'local-vm',
        mixedPort: 24630,
        dnsPort: 34630,
        proxyTargetId: 'node-shared-a',
        email: 'p1@example.com',
      });
      const p2 = makeProfile({
        id: 'bbbb7777-2222-4222-8222-222222222222',
        name: 'Parity-2',
        runtimeMode: 'remote-vps',
        mixedPort: 24631,
        dnsPort: 34631,
        proxyTargetId: 'node-shared-b',
        exitIp: '203.0.113.99',
        email: 'p2@example.com',
        existingProfiles: [p1],
      });

      // Two distinct node IDs pointing to the SAME upstream server:port (203.0.113.77:443)
      await writeStateFixture(dataDir, {
        profiles: [p1, p2],
        proxyNodes: [
          makeSecretBearingProxyNode('node-shared-a', 'Node-A', '203.0.113.77'),
          makeSecretBearingProxyNode('node-shared-b', 'Node-B', '203.0.113.77'),
        ],
      });

      // 1. inspect: shell-safe claudeCodeLaunchCmd for local-vm, null for remote-vps
      const inspectVmRes = await runCliCommand(['inspect', 'Parity-1', '--json'], {
        dataDir,
        limaHomeDir: spacedLimaDir,
        limactlPath: spacedLimactl,
      });
      expect(inspectVmRes.exitCode).toBe(0);
      const inspectVmReport = JSON.parse(inspectVmRes.stdout) as ProfileInspectionReport;
      expect(inspectVmReport.claudeCodeLaunchCmd).toContain('env LIMA_HOME=');
      expect(inspectVmReport.claudeCodeLaunchCmd).toContain("'\\''");
      expect(inspectVmReport.claudeCodeLaunchCmd).toContain(
        `'/var/lib/claudedeck/${p1.id}/bin/claudedeck-code-shell'`,
      );

      const inspectRemoteRes = await runCliCommand(['inspect', 'Parity-2', '--json'], {
        dataDir,
      });
      expect(inspectRemoteRes.exitCode).toBe(0);
      const inspectRemoteReport = JSON.parse(inspectRemoteRes.stdout) as ProfileInspectionReport;
      expect(inspectRemoteReport.claudeCodeLaunchCmd).toBeNull();

      // 2. audit: detects shared upstream server:port across distinct proxy node IDs
      const auditRes = await runCliCommand(['audit', '--json'], { dataDir });
      const auditReport = FleetAuditReportSchema.parse(JSON.parse(auditRes.stdout));
      expect(
        auditReport.findings.some((f) => f.id.startsWith('collision-proxy-upstream-')),
      ).toBe(true);

      // 3. doctor: fails closed when Node < 22 and probes wsl.exe --status cleanly on win32
      const oldNodeRes = await runCliCommand(['doctor', '--json', '--data-dir', dataDir], {
        nodeVersion: '20.18.1',
      });
      expect(oldNodeRes.exitCode).toBe(1);
      const oldNodeReport = JSON.parse(oldNodeRes.stdout) as DoctorReport;
      expect(oldNodeReport.checks.find((c) => c.id === 'node-runtime')?.status).toBe('fail');
      expect(oldNodeReport.checks.find((c) => c.id === 'node-runtime')?.summary).toContain(
        'v22.0.0',
      );

      const fakeSys32 = path.join(tempRoot, 'win-sys32');
      await fsp.mkdir(fakeSys32, { recursive: true });
      const fakeWslExe = path.join(fakeSys32, 'wsl.exe');
      await fsp.writeFile(fakeWslExe, 'MZ-stub', { mode: 0o755 });

      let wslProbed = false;
      const winWslRes = await runCliCommand(['doctor', '--json', '--data-dir', dataDir], {
        platform: 'win32',
        homeDir: 'C:\\Users\\Alice',
        nodeVersion: '22.14.0',
        windowsSystem32Dir: fakeSys32,
        execFileImpl: async (bin, args, opts) => {
          if (bin.endsWith('wsl.exe')) {
            wslProbed = true;
            expect(args).toEqual(['--status']);
            expect(opts.shell).toBe(false);
            // Simulate UTF-16LE NUL-interleaved wsl.exe output
            return {
              stdout: Buffer.from('Default Version: 2\r\n', 'utf16le').toString('latin1'),
              stderr: '',
              exitCode: 0,
            };
          }
          return { stdout: '', stderr: '', exitCode: 0 };
        },
      });
      expect(winWslRes.exitCode).toBe(0);
      expect(wslProbed).toBe(true);
      const winWslReport = JSON.parse(winWslRes.stdout) as DoctorReport;
      const wslCheck = winWslReport.checks.find((c) => c.id === 'wsl-runtime');
      expect(wslCheck?.status).toBe('pass');
      expect(wslCheck?.detail).toContain('Default Version: 2');
      expect(winWslReport.checks.find((c) => c.id === 'node-runtime')?.summary).toContain('>=22');
    });
  });

  describe('operator commands: files, pull, push, snapshot & upgrade-guest', () => {
    function checkLocalPortListening(port: number): Promise<boolean> {
      return new Promise((resolve) => {
        const probe = net.connect({ host: '127.0.0.1', port, timeout: 250 });
        probe.once('connect', () => {
          probe.destroy();
          resolve(true);
        });
        probe.once('timeout', () => {
          probe.destroy();
          resolve(false);
        });
        probe.once('error', () => {
          probe.destroy();
          resolve(false);
        });
      });
    }

    it('exports operator command handlers from index.ts and supports jailed push, files, and pull (with SHA-256 verification and default cwd basename)', async () => {
      expect(typeof handleFilesCommand).toBe('function');
      expect(typeof handlePullCommand).toBe('function');
      expect(typeof handlePushCommand).toBe('function');
      expect(typeof handleSnapshotCommand).toBe('function');
      expect(typeof handleUpgradeGuestCommand).toBe('function');

      const fakeHome = await makeTempDir('claudedeck-cli-files-home-');
      const dataDir = path.join(fakeHome, 'data');
      const hostWorkDir = await makeTempDir('claudedeck-cli-files-work-');
      const pullCwdDir = await makeTempDir('claudedeck-cli-pull-cwd-');

      const profile = makeProfile({
        id: '12121212-3434-4567-89ab-cdef01234567',
        name: 'Files-Operator',
        runtimeMode: 'local-vm',
        mixedPort: 24701,
        dnsPort: 34701,
      });
      await writeStateFixture(dataDir, { profiles: [profile] });

      const samplePayload = 'Confidential architecture notes v1\nLine 2 with UTF-8 ✓\n';
      const expectedSha256 = crypto
        .createHash('sha256')
        .update(Buffer.from(samplePayload, 'utf8'))
        .digest('hex');
      const hostSourceFile = path.join(hostWorkDir, 'arch-notes.txt');
      await fsp.writeFile(hostSourceFile, samplePayload, 'utf8');

      // 1. Push into default `downloads` root by case-insensitive profile name
      const pushDownloadsRes = await runCliCommand(
        ['push', 'files-operator', hostSourceFile, '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(pushDownloadsRes.exitCode).toBe(0);
      const pushDownloadsReport = JSON.parse(pushDownloadsRes.stdout) as CliPushReport;
      expect(pushDownloadsReport.ok).toBe(true);
      expect(pushDownloadsReport.root).toBe('downloads');
      expect(pushDownloadsReport.bytesWritten).toBe(Buffer.byteLength(samplePayload, 'utf8'));
      expect(pushDownloadsReport.guestPath).toBe(
        `${profile.fingerprint.guestUsers.workspaceHome}/Downloads/arch-notes.txt`,
      );

      // 2. Push into `workspace` root with --name override (text mode)
      const pushWorkspaceText = await runCliCommand(
        ['push', '12121212', hostSourceFile, '--root', 'workspace', '--name', 'renamed-notes.md'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(pushWorkspaceText.exitCode).toBe(0);
      expect(pushWorkspaceText.stdout).toContain(
        `${profile.fingerprint.guestUsers.workspaceHome}/workspace/renamed-notes.md`,
      );
      expect(pushWorkspaceText.stdout).toContain(String(Buffer.byteLength(samplePayload, 'utf8')));

      // Seed a nested directory inside Downloads to test --subpath and nested pull default --out basename
      const nestedDir = path.join(
        dataDir,
        'runtimes',
        profile.id,
        'homes',
        'ws',
        'Downloads',
        'reports',
      );
      await fsp.mkdir(nestedDir, { recursive: true });
      const nestedFileContent = 'Quarterly telemetry export 2026\n';
      const nestedSha256 = crypto
        .createHash('sha256')
        .update(Buffer.from(nestedFileContent, 'utf8'))
        .digest('hex');
      await fsp.writeFile(path.join(nestedDir, 'q4-summary.csv'), nestedFileContent, 'utf8');

      // 3. List files in `downloads` (JSON & text) and `--subpath reports`
      const filesRootJson = await runCliCommand(['files', 'Files-Operator', '--json'], {
        dataDir,
        homeDir: fakeHome,
        autoExecLima: false,
      });
      expect(filesRootJson.exitCode).toBe(0);
      expect(filesRootJson.stdout).not.toContain(fakeHome);
      const filesReport = JSON.parse(filesRootJson.stdout) as CliFilesReport;
      expect(filesReport.ok).toBe(true);
      expect(filesReport.root).toBe('downloads');
      expect(filesReport.count).toBe(2);
      expect(filesReport.entries.map((e) => `${e.kind}:${e.relativePath}`)).toEqual([
        'directory:reports',
        'file:arch-notes.txt',
      ]);

      const filesSubpathText = await runCliCommand(
        ['files', '12121212', '--root', 'downloads', '--subpath', 'reports'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(filesSubpathText.exitCode).toBe(0);
      expect(filesSubpathText.stdout).toContain('reports/q4-summary.csv');
      expect(filesSubpathText.stdout).not.toContain(fakeHome);

      // 4. Pull nested guest file without --out: defaults to ./<basename(guestRelativePath)> in cwd!
      const pullDefaultText = await runCliCommand(
        ['pull', 'Files-Operator', 'reports/q4-summary.csv'],
        {
          dataDir,
          homeDir: fakeHome,
          cwd: pullCwdDir,
          autoExecLima: false,
        },
      );
      expect(pullDefaultText.exitCode).toBe(0);
      expect(pullDefaultText.stdout).toContain(
        `Bytes Written: ${Buffer.byteLength(nestedFileContent, 'utf8')}`,
      );
      expect(pullDefaultText.stdout).toContain(`SHA-256:       ${nestedSha256}`);
      const defaultPulledPath = path.join(pullCwdDir, 'q4-summary.csv');
      expect(await fsp.readFile(defaultPulledPath, 'utf8')).toBe(nestedFileContent);
      if (process.platform !== 'win32') {
        expect((await fsp.stat(defaultPulledPath)).mode & 0o777).toBe(0o600);
      }

      // 5. Pull from `workspace` root with explicit --out and --json
      const explicitOutFile = path.join(pullCwdDir, 'exported-arch.md');
      const pullExplicitJson = await runCliCommand(
        [
          'pull',
          profile.id,
          'renamed-notes.md',
          '--root',
          'workspace',
          '--out',
          explicitOutFile,
          '--json',
        ],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(pullExplicitJson.exitCode).toBe(0);
      const pullReport = JSON.parse(pullExplicitJson.stdout) as CliPullReport;
      expect(pullReport.ok).toBe(true);
      expect(pullReport.bytesWritten).toBe(Buffer.byteLength(samplePayload, 'utf8'));
      expect(pullReport.sha256).toBe(expectedSha256);
      expect(await fsp.readFile(explicitOutFile, 'utf8')).toBe(samplePayload);
    });

    it('rejects sensitive host paths (~/.ssh, ~/.gnupg, ~/.claude), directory/symlink overwrites, and guest path traversal on pull & push', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-pull-sec-home-');
      const realFakeHome = await fsp.realpath(fakeHome);
      const dataDir = path.join(fakeHome, 'app-data');
      const safeTempDir = await makeTempDir('claudedeck-cli-pull-sec-safe-');

      const profile = makeProfile({
        id: '34343434-5656-4789-8abc-def012345678',
        name: 'Sec-Pull-Profile',
        runtimeMode: 'local-vm',
        mixedPort: 24702,
        dnsPort: 34702,
      });
      await writeStateFixture(dataDir, { profiles: [profile] });

      // Seed a legitimate file inside guest Downloads
      const guestDownloads = path.join(
        dataDir,
        'runtimes',
        profile.id,
        'homes',
        'ws',
        'Downloads',
      );
      await fsp.mkdir(guestDownloads, { recursive: true });
      await fsp.writeFile(path.join(guestDownloads, 'artifact.bin'), 'guest-data', 'utf8');

      // Seed sensitive host directories & symlink aliases
      const sshDir = path.join(fakeHome, '.ssh');
      const gnupgDir = path.join(fakeHome, '.gnupg');
      const claudeDir = path.join(fakeHome, '.claude');
      await fsp.mkdir(sshDir, { recursive: true });
      await fsp.mkdir(gnupgDir, { recursive: true });
      await fsp.mkdir(claudeDir, { recursive: true });
      await fsp.writeFile(path.join(sshDir, 'id_ed25519'), 'PRIVATE_KEY_DO_NOT_PUSH', 'utf8');
      await fsp.writeFile(
        path.join(claudeDir, '.credentials.json'),
        '{"claudeAiOauth":"HOST_SECRET"}',
        'utf8',
      );

      const existingSubdir = path.join(safeTempDir, 'existing-dir');
      await fsp.mkdir(existingSubdir, { recursive: true });

      const targetRegular = path.join(safeTempDir, 'protected-target.txt');
      await fsp.writeFile(targetRegular, 'original-host-content', 'utf8');
      const existingFileSymlink = path.join(safeTempDir, 'link-to-target.txt');
      const sneakySymlinkToClaude = path.join(safeTempDir, 'sneaky-claude-dir');

      const forbiddenOutTargets = [
        path.join(sshDir, 'authorized_keys'),
        path.join(gnupgDir, 'pubring.kbx'),
        path.join(claudeDir, 'settings.json'),
        path.join(fakeHome, '.claude.json'),
        path.join(dataDir, 'clobber-state.txt'),
        existingSubdir,
      ];

      if (process.platform !== 'win32') {
        await fsp.symlink(targetRegular, existingFileSymlink);
        await fsp.symlink(claudeDir, sneakySymlinkToClaude);
        forbiddenOutTargets.push(
          path.join(sneakySymlinkToClaude, 'injected.json'),
          existingFileSymlink,
        );
      }

      for (const badOut of forbiddenOutTargets) {
        const res = await runCliCommand(
          ['pull', 'Sec-Pull-Profile', 'artifact.bin', '--out', badOut, '--json'],
          {
            dataDir,
            homeDir: fakeHome,
            autoExecLima: false,
          },
        );
        expect(res.exitCode, `expected rejection for --out ${badOut}`).toBe(1);
        expect(res.stdout).not.toContain(fakeHome);
        expect(res.stdout).not.toContain(realFakeHome);
        const parsed = JSON.parse(res.stdout) as CliPullReport;
        expect(parsed.ok).toBe(false);
        expect(parsed.error).toMatch(/Security violation/i);
      }

      // Confirm protected target behind symlink was never modified
      expect(await fsp.readFile(targetRegular, 'utf8')).toBe('original-host-content');

      // Guest relative path traversal (`..`) MUST be rejected
      const traversalPull = await runCliCommand(
        [
          'pull',
          'Sec-Pull-Profile',
          '../.claude/.credentials.json',
          '--out',
          path.join(safeTempDir, 'out.json'),
        ],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(traversalPull.exitCode).toBe(1);
      expect(traversalPull.stderr).toMatch(/Security violation/i);

      // Sensitive host source files (~/.ssh, ~/.claude) MUST also be rejected on push
      for (const badSrc of [
        path.join(sshDir, 'id_ed25519'),
        path.join(claudeDir, '.credentials.json'),
      ]) {
        const pushRes = await runCliCommand(['push', 'Sec-Pull-Profile', badSrc], {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        });
        expect(pushRes.exitCode).toBe(1);
        expect(pushRes.stderr).toMatch(/Security violation/i);
        expect(pushRes.stderr).not.toContain(fakeHome);
        expect(pushRes.stderr).not.toContain(realFakeHome);
      }
    });

    it('supports snapshot create, list, restore, and delete on stopped profiles and blocks active profiles fail-closed', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-snapshot-home-');
      const dataDir = path.join(fakeHome, 'data');

      const stoppedProfile = makeProfile({
        id: '56565656-7878-49ab-8cde-f01234567890',
        name: 'Snap-Stopped',
        status: 'stopped',
        mixedPort: 24710,
        dnsPort: 34710,
      });
      const runningProfile = makeProfile({
        id: '78787878-9a9a-4bcd-8ef0-123456789012',
        name: 'Snap-Running',
        status: 'running',
        mixedPort: 24711,
        dnsPort: 34711,
        existingProfiles: [stoppedProfile],
      });
      await writeStateFixture(dataDir, { profiles: [stoppedProfile, runningProfile] });

      const wsConfigDir = path.join(
        dataDir,
        'runtimes',
        stoppedProfile.id,
        'homes',
        'ws',
        '.claude',
      );
      await fsp.mkdir(wsConfigDir, { recursive: true });
      const settingsFile = path.join(wsConfigDir, 'settings.json');
      await fsp.writeFile(settingsFile, '{"checkpoint":"clean-v1"}\n', 'utf8');

      // 1. Create first checkpoint
      const create1Res = await runCliCommand(
        ['snapshot', 'create', 'Snap-Stopped', '--label', 'Clean Auth v1', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(create1Res.exitCode).toBe(0);
      const create1Report = JSON.parse(create1Res.stdout) as CliSnapshotReport;
      expect(create1Report.ok).toBe(true);
      expect(create1Report.action).toBe('create');
      expect(create1Report.snapshot?.snapshotId).toMatch(/^snap-/);
      expect(create1Report.snapshot?.label).toBe('Clean Auth v1');
      const firstSnapId = create1Report.snapshot!.snapshotId;

      // 2. Mutate live home and create a second checkpoint with explicit --id
      await fsp.writeFile(settingsFile, '{"checkpoint":"mutated-v2"}\n', 'utf8');
      const create2Text = await runCliCommand(
        [
          'snapshot',
          'create',
          '56565656',
          '--id',
          'snap-custom-v2',
          '--label',
          'Mutated v2',
        ],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(create2Text.exitCode).toBe(0);
      expect(create2Text.stdout).toContain('snap-custom-v2');
      expect(create2Text.stdout).toContain('Mutated v2');

      // 3. List snapshots (JSON & text)
      const listJsonRes = await runCliCommand(['snapshot', 'list', 'Snap-Stopped', '--json'], {
        dataDir,
        homeDir: fakeHome,
        autoExecLima: false,
      });
      expect(listJsonRes.exitCode).toBe(0);
      const listReport = JSON.parse(listJsonRes.stdout) as CliSnapshotReport;
      expect(listReport.snapshots).toHaveLength(2);
      expect(listReport.snapshots.map((s) => s.snapshotId)).toEqual(
        expect.arrayContaining([firstSnapId, 'snap-custom-v2']),
      );

      // 4. Restore first snapshot and verify live settings.json rolled back to clean-v1
      const restoreRes = await runCliCommand(
        ['snapshot', 'restore', 'Snap-Stopped', '--id', firstSnapId, '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(restoreRes.exitCode).toBe(0);
      expect(await fsp.readFile(settingsFile, 'utf8')).toBe('{"checkpoint":"clean-v1"}\n');

      // 5. Delete second snapshot
      const deleteRes = await runCliCommand(
        ['snapshot', 'delete', 'Snap-Stopped', '--id', 'snap-custom-v2', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(deleteRes.exitCode).toBe(0);
      const deleteReport = JSON.parse(deleteRes.stdout) as CliSnapshotReport;
      expect(deleteReport.snapshots.map((s) => s.snapshotId)).toEqual([firstSnapId]);

      // 6. Missing --id on restore/delete exits 2; active profile fails closed with exitCode 1
      const missingIdRes = await runCliCommand(['snapshot', 'restore', 'Snap-Stopped'], {
        dataDir,
        homeDir: fakeHome,
        autoExecLima: false,
      });
      expect(missingIdRes.exitCode).toBe(2);

      const activeBlockRes = await runCliCommand(
        ['snapshot', 'create', 'Snap-Running', '--label', 'Should Fail'],
        {
          dataDir,
          homeDir: fakeHome,
          autoExecLima: false,
        },
      );
      expect(activeBlockRes.exitCode).toBe(1);
      expect(activeBlockRes.stderr).toMatch(/Fail-closed.*running/i);
    });

    it('starts temporary Mihomo sidecar for upgrade-guest, verifies egress fail-closed, uses platform proxyUrl (darwin 192.168.5.2 vs linux 127.0.0.1), and stops sidecar in finally', async () => {
      const fakeHome = await makeTempDir('claudedeck-cli-upgrade-guest-home-');
      const dataDir = path.join(fakeHome, 'data');
      const limaRootDir = await makeTempDir('claudedeck-cli-upgrade-lima-');

      // Local upstream HTTP proxy node so MihomoSidecarManager JS fallback bridge binds dedicatedMixedPort
      const upstreamServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
      });
      serversToClose.push(upstreamServer);
      const upstreamPort = await listenOnRandomLocalPort(upstreamServer);

      const mixedPort = await getUnusedLocalPort();
      const dnsPort = await getUnusedLocalPort();
      const unboundMixedPort = await getUnusedLocalPort();

      const proxyProfile = makeProfile({
        id: '90909090-abab-4cde-8f01-234567890abc',
        name: 'Upgrade-Proxy-US',
        runtimeMode: 'local-vm',
        mixedPort,
        dnsPort,
        proxyTargetId: 'node-http-upgrade',
        expectedCountryCode: 'US',
      });
      const unboundProfile = makeProfile({
        id: 'abababab-cdcd-4ef0-8123-4567890abcde',
        name: 'Upgrade-Unbound',
        runtimeMode: 'local-vm',
        mixedPort: unboundMixedPort,
        dnsPort: dnsPort + 1,
        proxyTargetId: null,
        existingProfiles: [proxyProfile],
      });

      const httpProxyNode: ProxyNode = {
        id: 'node-http-upgrade',
        name: 'Local-HTTP-Bridge',
        sourceId: 'src-sub-1',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        tls: false,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: {
          username: 'proxy-user',
          password: 'TOP_SECRET_UPGRADE_PROXY_PASSWORD',
        },
        secretRefId: null,
        latencyMs: 12,
        lastError: null,
        verifiedExitIp: null,
        verifiedCountryCode: null,
        verifiedTimezone: null,
      };

      await writeStateFixture(dataDir, {
        profiles: [proxyProfile, unboundProfile],
        proxyNodes: [httpProxyNode],
      });

      expect(await checkLocalPortListening(mixedPort)).toBe(false);

      // 1. --check-only on darwin: starts sidecar on mixedPort, verifies egress, passes http://192.168.5.2:<mixedPort>, stops sidecar in finally
      const darwinLimaCalls: Array<readonly string[]> = [];
      let sidecarWasLiveDuringVerify = false;

      const checkOnlyRes = await runCliCommand(
        ['upgrade-guest', '--proxy-profile', 'Upgrade-Proxy-US', '--check-only', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          platform: 'darwin',
          limaHomeDir: limaRootDir,
          mihomoBinaryPath: '',
          verifyExitFn: async (opts) => {
            sidecarWasLiveDuringVerify = await checkLocalPortListening(opts.mixedPort);
            // Verify temporary sidecar bound strictly to 127.0.0.1 (NEVER wildcard 0.0.0.0 on LAN interfaces)
            const nonLoopbackIpv4 = Object.values(os.networkInterfaces())
              .flat()
              .find((ni) => ni && ni.family === 'IPv4' && !ni.internal)?.address;
            if (nonLoopbackIpv4) {
              const probeLanSrv = http.createServer();
              await new Promise<void>((resolve, reject) => {
                probeLanSrv.once('error', reject);
                probeLanSrv.listen(opts.mixedPort, nonLoopbackIpv4, () => {
                  probeLanSrv.close(() => resolve());
                });
              });
            }
            return {
              ok: true,
              exitIp: '198.51.100.77',
              countryCode: 'US',
              countryName: 'United States',
              city: 'Seattle',
              asn: 'AS16509',
              timezone: 'America/Los_Angeles',
              alignedLocale: 'en_US.UTF-8',
              alignedBrowserLang: 'en-US',
              latencyMs: 19,
              checkedAt: new Date().toISOString(),
              error: null,
            };
          },
          limaCommandRunner: async (_bin, args) => {
            darwinLimaCalls.push(args);
            if (args[0] === 'list') {
              return {
                stdout: '{"name":"claudedeck-base","status":"Running"}\n',
                stderr: '',
              };
            }
            if (args.includes('/opt/claudedeck/guest/install-claude-guest.sh')) {
              return {
                stdout:
                  '{"claudeDesktopVersion":"0.9.2","claudeCodeInstalledVersion":"1.0.21","claudeCodeLatestVersion":"1.0.25"}\n',
                stderr: '',
              };
            }
            return { stdout: '', stderr: '' };
          },
        },
      );

      expect(checkOnlyRes.exitCode).toBe(0);
      expect(sidecarWasLiveDuringVerify).toBe(true);
      // Sidecar MUST be stopped cleanly in `finally`!
      expect(await checkLocalPortListening(mixedPort)).toBe(false);

      const checkReport = JSON.parse(checkOnlyRes.stdout) as CliUpgradeGuestReport;
      expect(checkReport.ok).toBe(true);
      expect(checkReport.checkOnly).toBe(true);
      expect(checkReport.proxyUrl).toBe(`http://192.168.5.2:${mixedPort}`);
      expect(checkReport.proxyExitIp).toBe('198.51.100.77');
      expect(checkReport.packageInfo).toMatchObject({
        vmStatus: 'running',
        claudeDesktopVersion: '0.9.2',
        claudeCodeInstalledVersion: '1.0.21',
        claudeCodeLatestVersion: '1.0.25',
        updateAvailable: true,
      });
      expect(
        darwinLimaCalls.some(
          (argv) =>
            argv.includes('--check-versions') &&
            argv.includes('--proxy-url') &&
            argv.includes(`http://192.168.5.2:${mixedPort}`),
        ),
      ).toBe(true);

      // 2. Full upgrade on linux with --no-desktop: passes http://127.0.0.1:<mixedPort> + --no-desktop
      const linuxLimaCalls: Array<readonly string[]> = [];
      const upgradeLinuxRes = await runCliCommand(
        ['upgrade-guest', '--proxy-profile', proxyProfile.id, '--no-desktop', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          platform: 'linux',
          limaHomeDir: limaRootDir,
          mihomoBinaryPath: '',
          verifyExitFn: async (opts) => {
            expect(await checkLocalPortListening(opts.mixedPort)).toBe(true);
            return {
              ok: true,
              exitIp: '198.51.100.88',
              countryCode: 'US',
              countryName: 'United States',
              city: 'New York',
              asn: 'AS13335',
              timezone: 'America/New_York',
              alignedLocale: 'en_US.UTF-8',
              alignedBrowserLang: 'en-US',
              latencyMs: 24,
              checkedAt: new Date().toISOString(),
              error: null,
            };
          },
          limaCommandRunner: async (_bin, args) => {
            linuxLimaCalls.push(args);
            if (args[0] === 'list') {
              return {
                stdout: '{"name":"claudedeck-base","status":"Running"}\n',
                stderr: '',
              };
            }
            if (args.includes('--check-versions')) {
              return {
                stdout:
                  '{"claudeDesktopVersion":"0.9.2","claudeCodeInstalledVersion":"1.0.25"}\n',
                stderr: '',
              };
            }
            return { stdout: '', stderr: '' };
          },
        },
      );

      expect(upgradeLinuxRes.exitCode).toBe(0);
      expect(await checkLocalPortListening(mixedPort)).toBe(false);
      const upgradeReport = JSON.parse(upgradeLinuxRes.stdout) as CliUpgradeGuestReport;
      expect(upgradeReport.ok).toBe(true);
      expect(upgradeReport.proxyUrl).toBe(`http://127.0.0.1:${mixedPort}`);
      expect(upgradeReport.upgradeResult).toMatchObject({
        ok: true,
        proxyUrl: `http://127.0.0.1:${mixedPort}`,
        proxyExitIp: '198.51.100.88',
        upgradedClaudeDesktop: false,
        upgradedClaudeCode: true,
        claudeCodeInstalledVersion: '1.0.25',
      });
      expect(
        linuxLimaCalls.some(
          (argv) =>
            argv.includes('--upgrade-claude') &&
            argv.includes(`http://127.0.0.1:${mixedPort}`) &&
            argv.includes('--no-desktop'),
        ),
      ).toBe(true);

      // 3. Fail-closed enforcement: unbound profile & failed egress NEVER invoke Lima guest scripts and ALWAYS stop temporary sidecar
      let blockedLimaInvocations = 0;
      const unboundUpgradeRes = await runCliCommand(
        ['upgrade-guest', '--proxy-profile', 'Upgrade-Unbound', '--check-only'],
        {
          dataDir,
          homeDir: fakeHome,
          limaHomeDir: limaRootDir,
          limaCommandRunner: async () => {
            blockedLimaInvocations += 1;
            return { stdout: '', stderr: '' };
          },
        },
      );
      expect(unboundUpgradeRes.exitCode).toBe(1);
      expect(unboundUpgradeRes.stderr).toMatch(/Fail-closed.*no bound proxy/i);
      expect(blockedLimaInvocations).toBe(0);

      let sidecarStartedBeforeFailClosed = false;
      const failedEgressRes = await runCliCommand(
        ['upgrade-guest', '--proxy-profile', 'Upgrade-Proxy-US', '--json'],
        {
          dataDir,
          homeDir: fakeHome,
          platform: 'darwin',
          limaHomeDir: limaRootDir,
          mihomoBinaryPath: '',
          verifyExitFn: async (opts) => {
            sidecarStartedBeforeFailClosed = await checkLocalPortListening(opts.mixedPort);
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
              error: 'Fail-closed: simulated upstream proxy timeout',
            };
          },
          limaCommandRunner: async () => {
            blockedLimaInvocations += 1;
            return { stdout: '', stderr: '' };
          },
        },
      );
      expect(failedEgressRes.exitCode).toBe(1);
      expect(sidecarStartedBeforeFailClosed).toBe(true);
      expect(await checkLocalPortListening(mixedPort)).toBe(false);
      expect(blockedLimaInvocations).toBe(0);
      expect(failedEgressRes.stdout).not.toContain('TOP_SECRET_UPGRADE_PROXY_PASSWORD');
      const failedReport = JSON.parse(failedEgressRes.stdout) as CliUpgradeGuestReport;
      expect(failedReport.ok).toBe(false);
      expect(failedReport.error).toMatch(/Fail-closed/i);

      if (process.platform !== 'win32') {
        const symlinkLimaDir = path.join(fakeHome, 'symlink-lima-root');
        await fsp.symlink(limaRootDir, symlinkLimaDir);
        const symLimaExec = await runCliCommand(
          ['exec', 'Upgrade-Proxy-US', '--json', '--', 'echo', 'hi'],
          {
            dataDir,
            homeDir: fakeHome,
            limaHomeDir: symlinkLimaDir,
            probeProxyPortFn: async () => true,
            execFileImpl: async () => ({ exitCode: 0, stdout: 'hi\n', stderr: '' }),
          },
        );
        expect(symLimaExec.exitCode).toBe(1);
        const symLimaParsed = JSON.parse(symLimaExec.stdout) as CliExecReport;
        expect(symLimaParsed.ok).toBe(false);
        expect(symLimaParsed.error).toMatch(/symbolic link/i);
      }
    });
  });
});
