import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AccountTelemetrySourceSchema,
  AppUpdateStatusSchema,
  AudioDeviceIdentitySchema,
  CheckAppUpdatesInputSchema,
  CreateProfileInputSchema,
  CustomTranslationChannelSchema,
  DeckStateSchema,
  DomainExitOverrideSchema,
  EgressCheckResultSchema,
  EgressLockModeSchema,
  EgressServiceProbeItemSchema,
  EgressServiceProbeStatusSchema,
  EgressServiceReachabilityMatrixSchema,
  EgressWatchdogStateSchema,
  EmbeddedBrowserDownloadItemSchema,
  EmbeddedBrowserFindStateSchema,
  EmbeddedBrowserLoadErrorSchema,
  EmbeddedBrowserStateSnapshotSchema,
  EmbeddedBrowserTabSchema,
  EnvIsolationError,
  ExportTranslationHistoryInputSchema,
  FleetAuditReportSchema,
  GeoAlignmentError,
  GeoAlignmentStateSchema,
  GuestPackageInfoResultSchema,
  GuestTerminalOutputEventSchema,
  GuestTerminalSessionSnapshotSchema,
  HandoffAccountSessionInputSchema,
  HostClipboardImageResultSchema,
  HostnameSchema,
  IPC_CHANNELS,
  InstallAppUpdateResultSchema,
  InstallLimaInputSchema,
  InstallMihomoInputSchema,
  IpReputationClassSchema,
  IpReputationRiskSchema,
  LimaInstallInfoSchema,
  LimaInstallResultSchema,
  ListGuestFilesInputSchema,
  LocallyAdministeredUnicastMacSchema,
  ManageEgressWatchdogInputSchema,
  ManageEmbeddedBrowserInputSchema,
  ManageGuestTerminalInputSchema,
  ManageProfileSnapshotsInputSchema,
  MAX_AUTO_PARSE_LINES,
  MAX_AUTO_PROXY_LINES,
  MAX_BACKUP_PAYLOAD_BYTES,
  MountSecurityError,
  OpenHostTerminalResultSchema,
  OsPersonaSchema,
  PasteVncImageInputSchema,
  PasteVncImageResultSchema,
  PrepareBaseVmInputSchema,
  PrepareBaseVmResultSchema,
  ProfileSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProvisionRemoteVpsInputSchema,
  ProxyBindingSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  PruneCachesInputSchema,
  PruneCachesResultSchema,
  PullGuestFileInputSchema,
  RuntimeSettingsSchema,
  SCRYPT_N_LEGACY,
  SCRYPT_N_V3,
  SmbiosIdentitySchema,
  StorageCategoryEntrySchema,
  StorageCategoryIdSchema,
  StorageDiagnosticsReportSchema,
  StrictDomainSuffixSchema,
  SubscriptionQuotaInfoSchema,
  TranslateTextInputSchema,
  TranslateTextResultSchema,
  TranslatedStreamBlockSchema,
  TranslationDirectionSchema,
  TranslationSettingsSchema,
  TranslationStateSnapshotSchema,
  TranslationSurfaceSchema,
  TranslationUsageSnapshotSchema,
  UpdateProfileInputSchema,
  UpdateProxySourceInputSchema,
  UpdateTranslationSettingsInputSchema,
  UpgradeGuestPackagesInputSchema,
  WorkbenchNavigationEventSchema,
  WorkbenchViewIdSchema,
  assertZeroHostEnvLeak,
  buildAutoProxyDedupKey,
  buildIsolatedGuestEnv,
  buildIsolatedHostToolEnv,
  computeProfileSubnetSlot,
  decryptProfileBackupEnvelope,
  decryptProfilesBackupAsync,
  encryptProfileBackupEnvelope,
  encryptProfilesBackupAsync,
  getDefaultLocaleForMode,
  inspectProfileBackupEnvelope,
  isAllowedBrowserLangForMode,
  isAllowedPosixLocaleForMode,
  isAllowedScratchSubpath,
  isForbiddenPrivateIp,
  isPrivateOrLocalHostname,
  isSelfReferentialProxyLoopback,
  isValidIanaTimezone,
  isValidIpv6Address,
  parseAutoProxyInput,
  parseAutoProxyLine,
  redactMountErrorDetail,
  replaceLiteralAll,
  resolveAlignedGeoLocale,
  resolveEffectiveDisplayScale,
  resolveJailedProjectPath,
  runFleetIsolationAudit,
  sha256HexPure,
  toGuestMountPath,
  validateAuthorizedMount,
  type ClaudeDeckBridgeApi,
  type CustomTranslationChannel,
  type OpenHostTerminalResult,
  type Profile,
  type ProfileTranslationStreamSnapshot,
  type ProxyChain,
  type ProxyNode,
  type PruneCachesInput,
  type PruneCachesResult,
  type StorageCategoryEntry,
  type StorageCategoryId,
  type StorageDiagnosticsReport,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslatedStreamBlock,
  type TranslationDirection,
  type TranslationSettings,
  type TranslationStateSnapshot,
  type TranslationSurface,
  type TranslationUsageSnapshot,
  type UpdateTranslationSettingsInput,
} from './index.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(d);
  return d;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('@claudedeck/shared security invariants', () => {
  describe('GeoLocale alignment', () => {
    it('validates real IANA timezones and rejects invalid/empty strings', () => {
      expect(isValidIanaTimezone('America/Los_Angeles')).toBe(true);
      expect(isValidIanaTimezone('Europe/London')).toBe(true);
      expect(isValidIanaTimezone('Asia/Tokyo')).toBe(true);
      expect(isValidIanaTimezone('')).toBe(false);
      expect(isValidIanaTimezone('+08:00')).toBe(false);
      expect(isValidIanaTimezone('Mars/Olympus_Mons')).toBe(false);
    });

    it('locks TZ to verified proxy exit timezone and locks Locale to en_US.UTF-8 by default', () => {
      const aligned = resolveAlignedGeoLocale(
        { timezone: 'America/New_York', countryCode: 'JP' },
        'en_US',
      );
      expect(aligned).toEqual({
        tz: 'America/New_York',
        posixLocale: 'en_US.UTF-8',
        browserLang: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
      });
    });

    it('supports country-matched English locales while never producing non-English locales', () => {
      const uk = resolveAlignedGeoLocale(
        { timezone: 'Europe/London', countryCode: 'GB' },
        'auto-english-by-country',
      );
      expect(uk.posixLocale).toBe('en_GB.UTF-8');
      expect(uk.browserLang).toBe('en-GB');

      const cnExit = resolveAlignedGeoLocale(
        { timezone: 'Asia/Tokyo', countryCode: 'CN' },
        'auto-english-by-country',
      );
      expect(cnExit.posixLocale).toBe('en_US.UTF-8');
      expect(cnExit.browserLang).toBe('en-US');
    });

    it('aborts with GeoAlignmentError when proxy exit timezone is missing or invalid', () => {
      expect(() => resolveAlignedGeoLocale({ timezone: null, countryCode: 'US' })).toThrow(
        GeoAlignmentError,
      );
      expect(() => resolveAlignedGeoLocale({ timezone: 'Not/ATimezone' })).toThrow(
        GeoAlignmentError,
      );
    });

    it('canonicalizes lowercase IANA timezone identifiers to exact zoneinfo casing', () => {
      const aligned = resolveAlignedGeoLocale(
        { timezone: 'america/los_angeles', countryCode: 'US' },
        'en_US',
      );
      expect(aligned.tz).toBe('America/Los_Angeles');

      const uk = resolveAlignedGeoLocale(
        { timezone: 'europe/london', countryCode: 'GB' },
        'auto-english-by-country',
      );
      expect(uk.tz).toBe('Europe/London');
    });

    it('emits zh_CN.UTF-8 / zh-CN ONLY via explicit zh_CN localeMode while locking TZ to proxy exit', () => {
      const zhAligned = resolveAlignedGeoLocale(
        { timezone: 'America/Los_Angeles', countryCode: 'US' },
        'zh_CN',
      );
      expect(zhAligned).toEqual({
        tz: 'America/Los_Angeles',
        posixLocale: 'zh_CN.UTF-8',
        browserLang: 'zh-CN',
        acceptLanguage: 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
      });

      expect(getDefaultLocaleForMode('zh_CN')).toEqual({
        posixLocale: 'zh_CN.UTF-8',
        browserLang: 'zh-CN',
        acceptLanguage: 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
      });
      expect(getDefaultLocaleForMode('en_US')).toEqual({
        posixLocale: 'en_US.UTF-8',
        browserLang: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
      });

      expect(isAllowedPosixLocaleForMode('zh_CN.UTF-8', 'zh_CN')).toBe(true);
      expect(isAllowedPosixLocaleForMode('en_US.UTF-8', 'zh_CN')).toBe(false);
      expect(isAllowedPosixLocaleForMode('zh_CN.UTF-8', 'en_US')).toBe(false);
      expect(isAllowedPosixLocaleForMode('zh_CN.UTF-8', 'auto-english-by-country')).toBe(false);
      expect(isAllowedBrowserLangForMode('zh-CN', 'zh_CN')).toBe(true);
      expect(isAllowedBrowserLangForMode('en-US', 'zh_CN')).toBe(false);
      expect(isAllowedBrowserLangForMode('zh-CN', 'en_US')).toBe(false);
    });

    it('enforces GeoAlignmentStateSchema superRefine between localeMode and resolved locale fields', () => {
      expect(
        GeoAlignmentStateSchema.safeParse({
          localeMode: 'zh_CN',
          resolvedLocale: 'zh_CN.UTF-8',
          resolvedBrowserLang: 'zh-CN',
        }).success,
      ).toBe(true);

      expect(
        GeoAlignmentStateSchema.safeParse({
          localeMode: 'en_US',
          resolvedLocale: 'zh_CN.UTF-8',
          resolvedBrowserLang: 'en-US',
        }).success,
      ).toBe(false);

      expect(
        GeoAlignmentStateSchema.safeParse({
          localeMode: 'en_US',
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'zh-CN',
        }).success,
      ).toBe(false);

      expect(
        GeoAlignmentStateSchema.safeParse({
          localeMode: 'zh_CN',
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'zh-CN',
        }).success,
      ).toBe(false);

      expect(
        GeoAlignmentStateSchema.safeParse({
          localeMode: 'zh_CN',
          resolvedLocale: 'zh_CN.UTF-8',
          resolvedBrowserLang: 'en-US',
        }).success,
      ).toBe(false);
    });
  });

  describe('MountGuard strict project-only isolation', () => {
    it('blocks mounting filesystem root, $HOME, parent of $HOME, ~/Library, and ~/.ssh / ~/.claude', () => {
      const fakeHome = makeTempDir('cd-home-');
      fs.mkdirSync(path.join(fakeHome, '.ssh'));
      fs.mkdirSync(path.join(fakeHome, '.claude'));
      fs.mkdirSync(path.join(fakeHome, 'Library'));
      const validProj = path.join(fakeHome, 'code', 'my-app');
      fs.mkdirSync(validProj, { recursive: true });

      expect(() =>
        validateAuthorizedMount({ hostPath: '/', guestAlias: 'root' }, [], { homeDir: fakeHome }),
      ).toThrow(MountSecurityError);

      expect(() =>
        validateAuthorizedMount(
          { hostPath: fakeHome, guestAlias: 'home' },
          [],
          { homeDir: fakeHome },
        ),
      ).toThrow(MountSecurityError);

      expect(() =>
        validateAuthorizedMount(
          { hostPath: path.dirname(fakeHome), guestAlias: 'parent' },
          [],
          { homeDir: fakeHome },
        ),
      ).toThrow(MountSecurityError);

      expect(() =>
        validateAuthorizedMount(
          { hostPath: path.join(fakeHome, '.ssh'), guestAlias: 'ssh' },
          [],
          { homeDir: fakeHome },
        ),
      ).toThrow(MountSecurityError);

      expect(() =>
        validateAuthorizedMount(
          { hostPath: path.join(fakeHome, '.claude'), guestAlias: 'claude' },
          [],
          { homeDir: fakeHome },
        ),
      ).toThrow(MountSecurityError);

      expect(() =>
        validateAuthorizedMount(
          { hostPath: path.join(fakeHome, 'Library'), guestAlias: 'lib' },
          [],
          { homeDir: fakeHome },
        ),
      ).toThrow(MountSecurityError);

      const mount = validateAuthorizedMount(
        { hostPath: validProj, guestAlias: 'my-app', readOnly: false },
        [],
        { homeDir: fakeHome },
      );
      expect(toGuestMountPath(mount.guestAlias)).toBe('/workspace/projects/my-app');
    });

    it('blocks symlink escape outside authorized project root', () => {
      const fakeHome = makeTempDir('cd-home2-');
      const secretDir = path.join(fakeHome, '.ssh');
      fs.mkdirSync(secretDir, { recursive: true });
      const secretFile = path.join(secretDir, 'id_ed25519');
      fs.writeFileSync(secretFile, 'PRIVATE');

      const projDir = path.join(fakeHome, 'projects', 'webapp');
      fs.mkdirSync(projDir, { recursive: true });
      fs.symlinkSync(secretFile, path.join(projDir, 'leak-key'));

      const mount = validateAuthorizedMount(
        { hostPath: projDir, guestAlias: 'webapp' },
        [],
        { homeDir: fakeHome },
      );

      expect(() => resolveJailedProjectPath(mount, '../outside')).toThrow(MountSecurityError);
      expect(() => resolveJailedProjectPath(mount, 'leak-key')).toThrow(MountSecurityError);
      expect(resolveJailedProjectPath(mount, 'src/index.ts')).toContain('webapp/src/index.ts');
    });

    it('blocks dangling symlinks (leaf, intermediate dir, and multi-hop) and sibling user homes, and redacts raw hostPath in errors', () => {
      const fakeHome = makeTempDir('cd-home3-');
      const projDir = path.join(fakeHome, 'projects', 'app');
      fs.mkdirSync(path.join(projDir, 'sub'), { recursive: true });

      // 1. Dangling leaf symlink pointing to non-existent file outside mount
      const nonexistentOutsideFile = path.join(fakeHome, '.ssh', 'authorized_keys_missing');
      fs.symlinkSync(nonexistentOutsideFile, path.join(projDir, 'dangling-leaf'));

      // 2. Dangling intermediate directory symlink pointing outside mount
      const nonexistentOutsideDir = path.join(fakeHome, 'outside-missing-dir');
      fs.symlinkSync(nonexistentOutsideDir, path.join(projDir, 'dangling-dir'));

      // 3. Multi-hop broken symlink chain (hop1 -> sub/hop2 -> ../../outside-missing)
      fs.symlinkSync('../../outside-missing', path.join(projDir, 'sub', 'hop2'));
      fs.symlinkSync('sub/hop2', path.join(projDir, 'hop1'));

      const mount = validateAuthorizedMount(
        { hostPath: projDir, guestAlias: 'app' },
        [],
        { homeDir: fakeHome },
      );

      expect(() => resolveJailedProjectPath(mount, 'dangling-leaf')).toThrow(MountSecurityError);
      expect(() => resolveJailedProjectPath(mount, 'dangling-dir/nested/evil.txt')).toThrow(
        MountSecurityError,
      );
      expect(() => resolveJailedProjectPath(mount, 'hop1/payload.sh')).toThrow(MountSecurityError);

      // Redact raw targetPath when directory does not exist
      const secretMissingPath = path.join(fakeHome, 'secret-user-folder-name', 'missing-proj');
      try {
        validateAuthorizedMount(
          { hostPath: secretMissingPath, guestAlias: 'missing' },
          [],
          { homeDir: fakeHome },
        );
        throw new Error('Expected validateAuthorizedMount to throw');
      } catch (err) {
        expect(err).toBeInstanceOf(MountSecurityError);
        expect((err as Error).message).not.toContain('secret-user-folder-name');
      }

      // Block mounting /root or sibling user home directory under /Users or /home
      const realOsHome = fs.realpathSync(os.homedir());
      const homeParent = path.dirname(realOsHome);
      if (homeParent === '/Users' || homeParent === '/home') {
        const fakeSiblingHome = path.join(homeParent, 'claudedeck_other_sibling_user_test');
        expect(() =>
          validateAuthorizedMount(
            { hostPath: realOsHome, guestAlias: 'other-home' },
            [],
            { homeDir: fakeSiblingHome },
          ),
        ).toThrow(/another user home directory/i);
      }
    });

    it('blocks case-insensitive bypasses on darwin/win32, protects Windows system dirs and sibling homes, and allows valid ..prefixed filenames', () => {
      const fakeHome = makeTempDir('cd-case-home-');
      const libDir = path.join(fakeHome, 'Library', 'Caches');
      const appDataDir = path.join(fakeHome, 'AppData', 'Roaming');
      const appsDir = path.join(fakeHome, 'Applications', 'TestApp');
      const projA = path.join(fakeHome, 'work', 'MyApp');
      const projASub = path.join(projA, 'packages');
      fs.mkdirSync(libDir, { recursive: true });
      fs.mkdirSync(appDataDir, { recursive: true });
      fs.mkdirSync(appsDir, { recursive: true });
      fs.mkdirSync(projASub, { recursive: true });

      // 1. On darwin, lowercased ~/library, ~/appdata, ~/applications and case-variant overlaps are blocked.
      // Simulate case-insensitive APFS stat/realpath when running this unit test on case-sensitive Linux ext4.
      const lowerNested = path.join(fakeHome, 'work', 'myapp', 'packages');
      const needsCaseInsensitiveFsShim = !fs.existsSync(lowerNested);
      const origStatSync = fs.statSync.bind(fs);
      const origRealpathNative = fs.realpathSync.native.bind(fs.realpathSync);
      const caseInsensitiveAliases = new Map<string, string>([
        [path.join(fakeHome, 'library').toLowerCase(), path.join(fakeHome, 'Library')],
        [path.join(fakeHome, 'library', 'caches').toLowerCase(), libDir],
        [path.join(fakeHome, 'appdata').toLowerCase(), path.join(fakeHome, 'AppData')],
        [path.join(fakeHome, 'applications').toLowerCase(), path.join(fakeHome, 'Applications')],
        [lowerNested.toLowerCase(), projASub],
      ]);

      const darwinStatSpy = needsCaseInsensitiveFsShim
        ? vi.spyOn(fs, 'statSync').mockImplementation(((p: fs.PathLike, opts?: fs.StatSyncOptions) => {
            const mapped = caseInsensitiveAliases.get(String(p).toLowerCase());
            return origStatSync(mapped ?? p, opts as never);
          }) as typeof fs.statSync)
        : null;
      const darwinRealpathSpy = needsCaseInsensitiveFsShim
        ? vi.spyOn(fs.realpathSync, 'native').mockImplementation(((p: fs.PathLike) => {
            const raw = String(p);
            const mapped = caseInsensitiveAliases.get(raw.toLowerCase());
            if (mapped) {
              // Return the caller's casing rooted at canonical fakeHome so case-folding inside MountGuard is exercised
              const realFakeHome = origRealpathNative(fakeHome);
              const rel = path.posix.relative(fakeHome.toLowerCase(), raw.toLowerCase());
              const rawSuffix = raw.slice(raw.length - rel.length);
              return path.join(realFakeHome, rawSuffix);
            }
            return origRealpathNative(p);
          }) as typeof fs.realpathSync.native)
        : null;

      let mountA: ReturnType<typeof validateAuthorizedMount>;
      try {
        for (const forbiddenSub of [
          path.join(fakeHome, 'library'),
          path.join(fakeHome, 'library', 'caches'),
          path.join(fakeHome, 'appdata'),
          path.join(fakeHome, 'applications'),
        ]) {
          expect(() =>
            validateAuthorizedMount(
              { hostPath: forbiddenSub, guestAlias: 'case-bypass' },
              [],
              { homeDir: fakeHome, platform: 'darwin' },
            ),
          ).toThrow(/forbidden/i);
        }

        mountA = validateAuthorizedMount(
          { hostPath: projA, guestAlias: 'myapp' },
          [],
          { homeDir: fakeHome, platform: 'darwin' },
        );

        // Case-variant nested overlap must be blocked on darwin
        expect(() =>
          validateAuthorizedMount(
            { hostPath: lowerNested, guestAlias: 'nested' },
            [mountA],
            { homeDir: fakeHome, platform: 'darwin' },
          ),
        ).toThrow(/overlaps/i);
      } finally {
        darwinStatSpy?.mockRestore();
        darwinRealpathSpy?.mockRestore();
      }

      // 2. Valid filenames starting with ".." (e.g. "..env", "..config") MUST NOT falsely fail traversal check
      fs.writeFileSync(path.join(projA, '..env'), 'SECRET=1');
      fs.mkdirSync(path.join(projA, '..config'), { recursive: true });
      expect(resolveJailedProjectPath(mountA, '..env')).toMatch(/MyApp\/\.\.env$/);
      expect(resolveJailedProjectPath(mountA, '..config/app.json')).toMatch(
        /MyApp\/\.\.config\/app\.json$/,
      );
      expect(() => resolveJailedProjectPath(mountA, '..')).toThrow(MountSecurityError);
      expect(() => resolveJailedProjectPath(mountA, '../outside')).toThrow(MountSecurityError);

      // 3. Windows system directories, custom SystemRoot, case-insensitive AppData, and sibling C:\Users\* blocking
      const prevSystemRoot = process.env.SystemRoot;
      process.env.SystemRoot = 'D:\\WinRoot';
      const fakeDirStat = { isDirectory: () => true } as fs.Stats;
      const statSpy = vi.spyOn(fs, 'statSync').mockReturnValue(fakeDirStat);
      const nativeRealpathSpy = vi
        .spyOn(fs.realpathSync, 'native')
        .mockImplementation((p) => String(p));

      try {
        const winHome = 'C:\\Users\\Alice';
        for (const badWinPath of [
          'C:\\Windows',
          'c:\\windows\\System32',
          'C:\\ProgramData\\Microsoft',
          'C:\\Program Files\\App',
          'C:\\Program Files (x86)\\Legacy',
          'd:\\winroot\\System32',
          'C:\\Users\\Bob',
          'c:\\users\\bob\\Projects',
          'C:\\Users\\Alice\\appdata\\Local',
          'c:\\users\\alice\\APPDATA',
          'C:\\Users\\Alice',
          'C:\\Users',
          'C:\\',
        ]) {
          expect(() =>
            validateAuthorizedMount(
              { hostPath: badWinPath, guestAlias: 'win-bad' },
              [],
              { homeDir: winHome, platform: 'win32' },
            ),
          ).toThrow(MountSecurityError);
        }

        const winValid = validateAuthorizedMount(
          { hostPath: 'C:\\Users\\Alice\\Projects\\Demo', guestAlias: 'win-demo' },
          [],
          { homeDir: winHome, platform: 'win32' },
        );
        expect(winValid.hostPath).toBe('C:\\Users\\Alice\\Projects\\Demo');
      } finally {
        statSpy.mockRestore();
        nativeRealpathSpy.mockRestore();
        if (prevSystemRoot === undefined) {
          delete process.env.SystemRoot;
        } else {
          process.env.SystemRoot = prevSystemRoot;
        }
      }
    });
  });

  describe('EnvSanitizer zero host env inheritance', () => {
    it('creates isolated guest env without reading process.env and rejects leaks', () => {
      const prevAnthropicApiKey = process.env.ANTHROPIC_API_KEY;
      process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret';
      try {
        const env = buildIsolatedGuestEnv({
          tz: 'America/Los_Angeles',
          posixLocale: 'en_US.UTF-8',
          workspaceUser: 'alex42',
          workspaceHome: '/home/alex42',
          proxyHost: '10.200.1.1',
          proxyPort: 24101,
        });

        expect(env.ANTHROPIC_API_KEY).toBeUndefined();
        expect(env.TZ).toBe('America/Los_Angeles');
        expect(env.LANG).toBe('en_US.UTF-8');
        expect(env.LC_ALL).toBe('en_US.UTF-8');
        expect(env.HOME).toBe('/home/alex42');
        expect(env.ALL_PROXY).toBe('socks5h://10.200.1.1:24101');

        expect(() =>
          assertZeroHostEnvLeak(env, {
            hostHomeDir: os.homedir(),
            hostUsername: os.userInfo().username,
          }),
        ).not.toThrow();
      } finally {
        if (prevAnthropicApiKey === undefined) {
          delete process.env.ANTHROPIC_API_KEY;
        } else {
          process.env.ANTHROPIC_API_KEY = prevAnthropicApiKey;
        }
      }
    });

    it('rejects non-English locales, host home leaks, and sensitive env overrides', () => {
      expect(() =>
        buildIsolatedGuestEnv({
          tz: 'Asia/Shanghai',
          posixLocale: 'zh_CN.UTF-8',
          workspaceUser: 'alex42',
          workspaceHome: '/home/alex42',
          proxyHost: '127.0.0.1',
          proxyPort: 24101,
        }),
      ).toThrow(EnvIsolationError);

      expect(() =>
        buildIsolatedGuestEnv({
          tz: 'America/Chicago',
          posixLocale: 'en_US.UTF-8',
          workspaceUser: 'alex42',
          workspaceHome: '/home/alex42',
          proxyHost: '127.0.0.1',
          proxyPort: 24101,
          extraSafeVars: { SSH_AUTH_SOCK: '/tmp/agent.sock' },
        }),
      ).toThrow(EnvIsolationError);

      const toolEnv = buildIsolatedHostToolEnv({
        scratchHomeDir: '/tmp/claudedeck-sidecar',
        tz: 'Europe/Berlin',
      });
      expect(toolEnv.HOME).toBe('/tmp/claudedeck-sidecar');
      expect(toolEnv.LANG).toBe('en_US.UTF-8');

      // Block dynamic linker / shell startup / locale overrides
      for (const badKey of [
        'LD_PRELOAD',
        'DYLD_INSERT_LIBRARIES',
        'NODE_OPTIONS',
        'LC_CTYPE',
        'BASH_ENV',
        'ENV',
      ]) {
        expect(() =>
          buildIsolatedGuestEnv({
            tz: 'America/Chicago',
            posixLocale: 'en_US.UTF-8',
            workspaceUser: 'alex42',
            workspaceHome: '/home/alex42',
            proxyHost: '127.0.0.1',
            proxyPort: 24101,
            extraSafeVars: { [badKey]: 'injected' },
          }),
        ).toThrow(EnvIsolationError);

        expect(() =>
          assertZeroHostEnvLeak(
            { [badKey]: 'injected' },
            { hostHomeDir: '/Users/alice' },
          ),
        ).toThrow(EnvIsolationError);
      }

      // Enforce strict en_XX.UTF-8 format on LANG and LC_ALL in assertZeroHostEnvLeak
      expect(() =>
        assertZeroHostEnvLeak(
          { LANG: 'en_GB.UTF-8', LC_ALL: 'en_GB.UTF-8' },
          { hostHomeDir: '/Users/alice' },
        ),
      ).not.toThrow();

      for (const badLocale of ['C', 'POSIX', 'en_US', 'fr_FR.UTF-8', 'de_DE.UTF-8']) {
        expect(() =>
          assertZeroHostEnvLeak(
            { LANG: badLocale },
            { hostHomeDir: '/Users/alice' },
          ),
        ).toThrow(EnvIsolationError);
        expect(() =>
          assertZeroHostEnvLeak(
            { LC_ALL: badLocale },
            { hostHomeDir: '/Users/alice' },
          ),
        ).toThrow(EnvIsolationError);
      }

      // Reject exact $HOME, trailing-slash $HOME, and any $HOME subpath (case-insensitive on darwin/win32)
      for (const leakedVal of [
        '/Users/alice',
        '/Users/alice/',
        '/Users/alice/Library/Application Support/claudedeck',
        '/Users/alice/.ssh/id_ed25519',
      ]) {
        expect(() =>
          assertZeroHostEnvLeak(
            { TMPDIR: leakedVal },
            { hostHomeDir: '/Users/alice' },
          ),
        ).toThrow(EnvIsolationError);
      }

      if (process.platform === 'darwin' || process.platform === 'win32') {
        expect(() =>
          assertZeroHostEnvLeak(
            { TMPDIR: '/users/alice/work/tmp' },
            { hostHomeDir: '/Users/Alice' },
          ),
        ).toThrow(EnvIsolationError);
      }

      // Reject Windows-style $HOME and subpaths case-insensitively (both backslash & forward-slash)
      for (const winLeak of [
        'C:\\Users\\Alice',
        'c:\\users\\alice\\AppData\\Local\\Temp',
        'C:/Users/Alice/Projects/secret',
      ]) {
        expect(() =>
          assertZeroHostEnvLeak(
            { HOME: winLeak },
            { hostHomeDir: 'C:\\Users\\Alice' },
          ),
        ).toThrow(EnvIsolationError);
      }

      // Sibling username prefix (/Users/alice2) and /tmp scratch dirs MUST NOT false-positive
      expect(() =>
        assertZeroHostEnvLeak(
          {
            HOME: '/tmp/claudedeck-mihomo-home/abc123',
            OTHER_DIR: '/Users/alice2/project',
          },
          { hostHomeDir: '/Users/alice' },
        ),
      ).not.toThrow();
    });

    it('allows zh_CN.UTF-8 guest env ONLY when localeMode is explicitly zh_CN and still fails closed otherwise', () => {
      const zhEnv = buildIsolatedGuestEnv({
        tz: 'America/New_York',
        posixLocale: 'zh_CN.UTF-8',
        localeMode: 'zh_CN',
        workspaceUser: 'alex42',
        workspaceHome: '/home/alex42',
        proxyHost: '10.200.1.1',
        proxyPort: 24101,
      });

      expect(zhEnv.TZ).toBe('America/New_York');
      expect(zhEnv.LANG).toBe('zh_CN.UTF-8');
      expect(zhEnv.LC_ALL).toBe('zh_CN.UTF-8');
      expect(zhEnv.LANGUAGE).toBe('zh_CN');

      // Passes assertZeroHostEnvLeak ONLY when localeMode: 'zh_CN' is explicitly passed
      expect(() =>
        assertZeroHostEnvLeak(zhEnv, {
          hostHomeDir: os.homedir(),
          hostUsername: os.userInfo().username,
          localeMode: 'zh_CN',
        }),
      ).not.toThrow();

      // Still fails closed if localeMode is omitted or English
      expect(() =>
        assertZeroHostEnvLeak(zhEnv, {
          hostHomeDir: os.homedir(),
          hostUsername: os.userInfo().username,
        }),
      ).toThrow(EnvIsolationError);

      expect(() =>
        assertZeroHostEnvLeak(zhEnv, {
          hostHomeDir: os.homedir(),
          hostUsername: os.userInfo().username,
          localeMode: 'en_US',
        }),
      ).toThrow(EnvIsolationError);

      // Even under localeMode: 'zh_CN', leaked zh_* values in unrelated env vars remain rejected
      expect(() =>
        assertZeroHostEnvLeak(
          { ...zhEnv, CUSTOM_VAR: 'zh_CN.UTF-8' },
          {
            hostHomeDir: os.homedir(),
            localeMode: 'zh_CN',
          },
        ),
      ).toThrow(EnvIsolationError);

      // buildIsolatedGuestEnv rejects zh_CN.UTF-8 when localeMode is omitted, en_US, or auto-english-by-country
      for (const mode of [undefined, 'en_US', 'auto-english-by-country'] as const) {
        expect(() =>
          buildIsolatedGuestEnv({
            tz: 'America/New_York',
            posixLocale: 'zh_CN.UTF-8',
            localeMode: mode,
            workspaceUser: 'alex42',
            workspaceHome: '/home/alex42',
            proxyHost: '10.200.1.1',
            proxyPort: 24101,
          }),
        ).toThrow(EnvIsolationError);
      }

      // buildIsolatedGuestEnv rejects en_US.UTF-8 when localeMode is explicitly zh_CN
      expect(() =>
        buildIsolatedGuestEnv({
          tz: 'America/New_York',
          posixLocale: 'en_US.UTF-8',
          localeMode: 'zh_CN',
          workspaceUser: 'alex42',
          workspaceHome: '/home/alex42',
          proxyHost: '10.200.1.1',
          proxyPort: 24101,
        }),
      ).toThrow(EnvIsolationError);
    });

    it('builds isolated win32 host tool env with SystemRoot, WINDIR, COMSPEC, PATHEXT, TEMP/TMP, USERPROFILE, and ;-joined PATH while rejecting drive roots', () => {
      for (const badRoot of ['', '   ', '/', 'C:', 'C:\\', 'C:/', 'D:\\', 'e:/']) {
        expect(() =>
          buildIsolatedHostToolEnv({
            scratchHomeDir: badRoot,
            platform: 'win32',
          }),
        ).toThrow(EnvIsolationError);
      }

      const scratchDir = 'C:\\Users\\Alice\\AppData\\Local\\Temp\\claudedeck-scratch-123';
      const winEnv = buildIsolatedHostToolEnv({
        scratchHomeDir: `${scratchDir}\\`,
        tz: 'America/New_York',
        posixLocale: 'en_US.UTF-8',
        extraPathDirs: [`${scratchDir}\\bin`, 'D:\\WinRoot\\System32'],
        platform: 'win32',
        systemRoot: 'D:\\WinRoot',
      });

      expect(winEnv).toEqual({
        HOME: `${scratchDir}\\`,
        USERPROFILE: `${scratchDir}\\`,
        TMPDIR: `${scratchDir}\\tmp`,
        TEMP: `${scratchDir}\\tmp`,
        TMP: `${scratchDir}\\tmp`,
        USER: 'claudedeck',
        LOGNAME: 'claudedeck',
        PATH: [
          `${scratchDir}\\bin`,
          'D:\\WinRoot\\System32',
          'D:\\WinRoot',
          'D:\\WinRoot\\System32\\Wbem',
          'D:\\WinRoot\\System32\\WindowsPowerShell\\v1.0',
          'D:\\WinRoot\\System32\\OpenSSH',
        ].join(';'),
        SystemRoot: 'D:\\WinRoot',
        WINDIR: 'D:\\WinRoot',
        COMSPEC: 'D:\\WinRoot\\System32\\cmd.exe',
        PATHEXT: '.COM;.EXE;.BAT;.CMD',
        LANG: 'en_US.UTF-8',
        LC_ALL: 'en_US.UTF-8',
        TZ: 'America/New_York',
        TERM: 'xterm-256color',
      });

      // Malformed or user-home SystemRoot in host env safely falls back to C:\Windows
      const prevSystemRoot = process.env.SystemRoot;
      const prevWindir = process.env.WINDIR;
      try {
        for (const poisonedRoot of [
          'C:\\Users\\Alice\\FakeWindows',
          'C:\\Windows\\..\\Users\\Alice',
          'C:\\Windows;C:\\Evil',
          'C:\\',
          '/usr/bin',
        ]) {
          process.env.SystemRoot = poisonedRoot;
          delete process.env.WINDIR;
          const fallbackEnv = buildIsolatedHostToolEnv({
            scratchHomeDir: scratchDir,
            platform: 'win32',
          });
          expect(fallbackEnv.SystemRoot).toBe('C:\\Windows');
          expect(fallbackEnv.WINDIR).toBe('C:\\Windows');
          expect(fallbackEnv.COMSPEC).toBe('C:\\Windows\\System32\\cmd.exe');
        }
      } finally {
        if (prevSystemRoot === undefined) {
          delete process.env.SystemRoot;
        } else {
          process.env.SystemRoot = prevSystemRoot;
        }
        if (prevWindir === undefined) {
          delete process.env.WINDIR;
        } else {
          process.env.WINDIR = prevWindir;
        }
      }

      // Non-win32 platforms preserve exact POSIX keys and ':'-joined PATH
      for (const posixPlatform of ['darwin', 'linux'] as const) {
        const posixEnv = buildIsolatedHostToolEnv({
          scratchHomeDir: '/tmp/claudedeck-posix-sidecar',
          platform: posixPlatform,
        });
        expect(posixEnv.USERPROFILE).toBeUndefined();
        expect(posixEnv.COMSPEC).toBeUndefined();
        expect(posixEnv.PATHEXT).toBeUndefined();
        expect(posixEnv.TEMP).toBeUndefined();
        expect(posixEnv.TMP).toBeUndefined();
        expect(posixEnv.PATH).toContain(':');
        expect(posixEnv.PATH).not.toContain(';');
      }
    });

    it('allows dedicated Windows Temp scratch dirs and explicit allowedScratchDirs in assertZeroHostEnvLeak while blocking host home and bare Temp leaks', () => {
      const winHome = 'C:\\Users\\Alice';
      const winScratch = 'C:\\Users\\Alice\\AppData\\Local\\Temp\\claudedeck-scratch-123';

      const winToolEnv = buildIsolatedHostToolEnv({
        scratchHomeDir: winScratch,
        extraPathDirs: [`${winScratch}\\bin`],
        platform: 'win32',
        systemRoot: 'C:\\Windows',
      });

      expect(() =>
        assertZeroHostEnvLeak(winToolEnv, {
          hostHomeDir: winHome,
          hostUsername: 'Alice',
        }),
      ).not.toThrow();

      // Forward-slash / lowercase variants of dedicated Windows Temp child dir also pass
      expect(() =>
        assertZeroHostEnvLeak(
          {
            HOME: 'c:/users/alice/appdata/local/temp/claudedeck-scratch-123',
            TEMP: 'c:\\users\\alice\\appdata\\local\\temp\\claudedeck-scratch-123\\tmp',
            PATH: 'c:/users/alice/appdata/local/temp/claudedeck-scratch-123/bin;C:\\Windows\\System32',
          },
          { hostHomeDir: winHome, hostUsername: 'Alice' },
        ),
      ).not.toThrow();

      // Explicit allowedScratchDirs works on both Windows and POSIX
      expect(() =>
        assertZeroHostEnvLeak(
          {
            HOME: '/Users/alice/Library/Caches/claudedeck-scratch-99',
            TMPDIR: '/Users/alice/Library/Caches/claudedeck-scratch-99/tmp',
            PATH: '/Users/alice/Library/Caches/claudedeck-scratch-99/bin:/usr/local/bin:/usr/bin',
          },
          {
            hostHomeDir: '/Users/alice',
            allowedScratchDirs: ['/Users/alice/Library/Caches/claudedeck-scratch-99'],
          },
        ),
      ).not.toThrow();

      expect(isAllowedScratchSubpath(winScratch, winHome)).toBe(true);
      expect(isAllowedScratchSubpath(`${winScratch}\\tmp`, winHome)).toBe(true);
      expect(isAllowedScratchSubpath(winHome, winHome, [winHome])).toBe(false);
      expect(
        isAllowedScratchSubpath('C:\\Users\\Alice\\AppData\\Local\\Temp', winHome),
      ).toBe(false);

      // Bare host home, .ssh, Documents, AppData\Roaming, bare AppData\Local\Temp, and '..' traversal MUST still throw
      for (const disallowedWinPath of [
        'C:\\Users\\Alice',
        'C:\\Users\\Alice\\',
        'C:\\Users\\Alice\\.ssh',
        'C:\\Users\\Alice\\Documents',
        'C:\\Users\\Alice\\AppData\\Roaming',
        'C:\\Users\\Alice\\AppData\\Local\\Temp',
        'C:\\Users\\Alice\\AppData\\Local\\Temp\\',
        'C:\\Users\\Alice\\AppData\\Local\\Temp\\.',
        `${winScratch}\\..\\..\\..\\..\\.ssh`,
      ]) {
        expect(() =>
          assertZeroHostEnvLeak(
            { HOME: disallowedWinPath },
            { hostHomeDir: winHome, allowedScratchDirs: [winScratch] },
          ),
        ).toThrow(EnvIsolationError);

        expect(() =>
          assertZeroHostEnvLeak(
            { TEMP: disallowedWinPath },
            { hostHomeDir: winHome, allowedScratchDirs: [winScratch] },
          ),
        ).toThrow(EnvIsolationError);
      }

      // Multi-segment PATH (';' or ':') containing BOTH an allowed scratch dir AND a non-scratch hostHome path MUST throw
      for (const leakedPathList of [
        `${winScratch}\\bin;C:\\Users\\Alice\\.local\\bin`,
        `C:\\Windows\\System32;c:\\users\\alice\\Documents\\bin`,
        `C:/Users/Alice/AppData/Local/Temp/claudedeck-scratch-123/bin:C:/Users/Alice/.local/bin`,
      ]) {
        expect(() =>
          assertZeroHostEnvLeak(
            { PATH: leakedPathList },
            { hostHomeDir: winHome, allowedScratchDirs: [winScratch] },
          ),
        ).toThrow(EnvIsolationError);
      }

      expect(() =>
        assertZeroHostEnvLeak(
          {
            PATH: '/Users/alice/Library/Caches/claudedeck-scratch-99/bin:/Users/alice/bin:/usr/bin',
          },
          {
            hostHomeDir: '/Users/alice',
            allowedScratchDirs: ['/Users/alice/Library/Caches/claudedeck-scratch-99'],
          },
        ),
      ).toThrow(EnvIsolationError);
    });
  });

  describe('Hostname and MAC schemas', () => {
    it('enforces non-telltale hostnames and locally-administered unicast MACs', () => {
      expect(HostnameSchema.safeParse('DESKTOP-7Q4N8K2').success).toBe(true);
      expect(HostnameSchema.safeParse('t14g4-3n8q6x').success).toBe(true);
      expect(HostnameSchema.safeParse('claude-cage-01').success).toBe(false);
      expect(HostnameSchema.safeParse('lima-default').success).toBe(false);

      expect(LocallyAdministeredUnicastMacSchema.safeParse('02:4a:9c:11:22:33').success).toBe(true);
      expect(LocallyAdministeredUnicastMacSchema.safeParse('fe:12:34:56:78:9a').success).toBe(true);
      // Multicast bit set (03 & 0x03 === 0x03) -> invalid
      expect(LocallyAdministeredUnicastMacSchema.safeParse('03:12:34:56:78:9a').success).toBe(
        false,
      );
      // Globally unique OUI (00 & 0x03 === 0x00) -> invalid
      expect(LocallyAdministeredUnicastMacSchema.safeParse('00:12:34:56:78:9a').success).toBe(
        false,
      );
    });

    it('rejects shell metacharacters in SMBIOS and AudioDevice identity schemas', () => {
      expect(
        SmbiosIdentitySchema.safeParse({
          vendor: 'ASRock',
          productModel: 'B650M-HDV/M.2',
          systemSerial: 'ABCD1234EFGH',
          boardSerial: 'IJKL5678MNOP',
          chassisSerial: 'QRST9012UVWX',
        }).success,
      ).toBe(true);

      for (const payload of [
        '$(touch /tmp/pwn)',
        '`id`',
        'Dell; rm -rf /',
        'Lenovo "ThinkPad"',
        "HP 'EliteBook'",
        'Line1\nLine2',
        'X',
      ]) {
        expect(
          SmbiosIdentitySchema.safeParse({
            vendor: payload,
            productModel: 'ThinkPad T14 Gen 4',
            systemSerial: 'ABCD1234EFGH',
            boardSerial: 'IJKL5678MNOP',
            chassisSerial: 'QRST9012UVWX',
          }).success,
        ).toBe(false);

        expect(
          SmbiosIdentitySchema.safeParse({
            vendor: 'Lenovo',
            productModel: payload,
            systemSerial: 'ABCD1234EFGH',
            boardSerial: 'IJKL5678MNOP',
            chassisSerial: 'QRST9012UVWX',
          }).success,
        ).toBe(false);

        expect(
          AudioDeviceIdentitySchema.safeParse({
            vendor: payload,
            model: 'Scarlett 2i2 4th Gen',
            sinkName: 'usb_focusrite_1234',
            description: 'Focusrite Scarlett 2i2 USB Audio',
          }).success,
        ).toBe(false);

        expect(
          AudioDeviceIdentitySchema.safeParse({
            vendor: 'Focusrite',
            model: payload,
            sinkName: 'usb_focusrite_1234',
            description: 'Focusrite Scarlett 2i2 USB Audio',
          }).success,
        ).toBe(false);

        if (payload.length >= 3) {
          expect(
            AudioDeviceIdentitySchema.safeParse({
              vendor: 'Focusrite',
              model: 'Scarlett 2i2 4th Gen',
              sinkName: 'usb_focusrite_1234',
              description: payload,
            }).success,
          ).toBe(false);
        }
      }
    });
  });

  describe('Canonical network-guard helpers', () => {
    it('blocks private IPv4, CGNAT, FakeIP, IPv6 ULA/link-local, IPv4-mapped IPv6, and trailing-dot local hostnames', () => {
      expect(isForbiddenPrivateIp('127.0.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('10.200.1.1')).toBe(true);
      expect(isForbiddenPrivateIp('100.64.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('169.254.169.254')).toBe(true);
      expect(isForbiddenPrivateIp('198.18.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('::1')).toBe(true);
      expect(isForbiddenPrivateIp('fc00::1')).toBe(true);
      expect(isForbiddenPrivateIp('fe80::1')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:127.0.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:7f00:1')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:0:127.0.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:0:169.254.169.254')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:0:8.8.8.8')).toBe(false);
      expect(isForbiddenPrivateIp('64:ff9b:1::1')).toBe(true);
      expect(isForbiddenPrivateIp('64:ff9b:1::8.8.8.8')).toBe(true);
      expect(isForbiddenPrivateIp('2002:7f00:0001::1')).toBe(true);
      expect(isForbiddenPrivateIp('2002:a9fe:a9fe::1')).toBe(true);
      expect(isForbiddenPrivateIp('2002:0a00:0001::1')).toBe(true);
      expect(isForbiddenPrivateIp('2002:0808:0808::1')).toBe(false);
      expect(isForbiddenPrivateIp('8.8.8.8')).toBe(false);
      expect(isForbiddenPrivateIp('2606:4700:4700::1111')).toBe(false);

      expect(isPrivateOrLocalHostname('localhost.')).toBe(true);
      expect(isPrivateOrLocalHostname('metadata.google.internal.')).toBe(true);
      expect(isPrivateOrLocalHostname('printer.local.')).toBe(true);
      expect(isPrivateOrLocalHostname('2130706433')).toBe(true);
      expect(isPrivateOrLocalHostname('0x7f.0.0.1')).toBe(true);
      expect(isPrivateOrLocalHostname('0xa9.0xfe.0xa9.0xfe')).toBe(true);
      expect(isPrivateOrLocalHostname('0177.0.0.1')).toBe(true);
      expect(isPrivateOrLocalHostname('127.1')).toBe(true);
      expect(isPrivateOrLocalHostname('cafe.de')).toBe(false);
      expect(isPrivateOrLocalHostname('claude.ai')).toBe(false);
    });

    it('detects self-referential proxy loopback ports (including expanded/mapped IPv6 and obfuscated IPv4) and computes deterministic subnet slots', () => {
      expect(isSelfReferentialProxyLoopback('127.0.0.1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('localhost.', 24100)).toBe(true);
      expect(isSelfReferentialProxyLoopback('[::1]', 34100)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0:0:0:0:0:0:0:1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('::', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0:0:0:0:0:0:0:0', 24100)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0.0.0.0', 9090)).toBe(true);
      expect(isSelfReferentialProxyLoopback('::ffff:127.0.0.1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('::ffff:7f00:1', 24100)).toBe(true);
      expect(isSelfReferentialProxyLoopback('::ffff:0:127.0.0.1', 34100)).toBe(true);
      expect(isSelfReferentialProxyLoopback('127.1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('2130706433', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0x7f000001', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0177.0.0.1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('0x7f.0.0.1', 7890)).toBe(true);
      expect(isSelfReferentialProxyLoopback('127.0.0.1', 10808)).toBe(false);
      expect(isSelfReferentialProxyLoopback('134744072', 7890)).toBe(false); // 8.8.8.8
      expect(isSelfReferentialProxyLoopback('::ffff:8.8.8.8', 7890)).toBe(false);
      expect(isSelfReferentialProxyLoopback('proxy.example.com', 7890)).toBe(false);

      expect(computeProfileSubnetSlot(24100)).toBe(1);
      expect(computeProfileSubnetSlot(24100.9)).toBe(1);
      expect(computeProfileSubnetSlot(24101)).toBe(2);
      expect(computeProfileSubnetSlot(24349)).toBe(250);
      expect(computeProfileSubnetSlot(24350)).toBe(1);
      expect(computeProfileSubnetSlot(24099)).toBe(250);
    });
  });

  describe('Canonical runFleetIsolationAudit & DeckStateSchema', () => {
    function makeAuditProfile(seed: number, overrides: {
      name?: string;
      status?: Profile['status'];
      mixedPort?: number;
      dnsPort?: number;
      proxyTargetId?: string | null;
      expectedCountryCode?: string | null;
      resolvedCountryCode?: string | null;
      resolvedTimezone?: string | null;
      localeMode?: Profile['geo']['localeMode'];
      resolvedLocale?: string;
      resolvedBrowserLang?: string;
      authorizedMounts?: Profile['authorizedMounts'];
    } = {}): Profile {
      const nowIso = new Date().toISOString();
      const hex2 = (n: number) => (n & 0xff).toString(16).padStart(2, '0');
      const alphaChar = String.fromCharCode('a'.charCodeAt(0) + (seed % 16));
      const localeMode = overrides.localeMode ?? 'en_US';
      const defaultLocale = getDefaultLocaleForMode(localeMode);
      const base = ProfileSchema.parse({
        id: crypto.randomUUID(),
        name: overrides.name ?? `Profile-${seed}`,
        group: 'Default',
        tags: ['audit'],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'local-container',
        fingerprint: {
          hostname: `ws-node-${seed}a`,
          machineId: hex2(seed).repeat(16),
          hardwareUuid: crypto.randomUUID(),
          macAddress: `02:4a:9c:10:${hex2(seed)}:01`,
          gatewayMacAddress: `02:4a:9c:10:${hex2(seed)}:02`,
          smbios: {
            vendor: 'Lenovo',
            productModel: 'ThinkPad T14 Gen 4',
            systemSerial: `SYS${String(seed).padStart(7, '0')}AA`,
            boardSerial: `BRD${String(seed).padStart(7, '0')}BB`,
            chassisSerial: `CHS${String(seed).padStart(7, '0')}CC`,
          },
          guestUsers: {
            workspaceUser: `devuser${seed}`,
            workspaceHome: `/home/devuser${seed}`,
            browserUser: `webuser${seed}`,
            browserHome: `/home/webuser${seed}`,
          },
          audioDevice: {
            vendor: 'Focusrite',
            model: 'Scarlett 2i2',
            sinkName: `usb_audio_sink_${seed}`,
            description: 'Focusrite Scarlett 2i2 USB Audio',
          },
          display: {
            screenWidth: 1920,
            screenHeight: 1080,
            windowWidth: 1440,
            windowHeight: 900,
            pixelRatio: 1,
          },
          browserPolicy: {
            webgl: 'native',
            canvas: 'native',
            graphicsBackend: 'auto',
            extensionName: `DeckPolicy${seed}`,
            extensionId: alphaChar.repeat(32),
          },
          createdAt: nowIso,
          rotatedAt: nowIso,
        },
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode,
          resolvedExitIp: `198.51.100.${10 + seed}`,
          resolvedCountryCode:
            overrides.resolvedCountryCode !== undefined ? overrides.resolvedCountryCode : 'US',
          resolvedCity: 'San Jose',
          resolvedAsn: 'AS13335',
          resolvedTimezone:
            overrides.resolvedTimezone !== undefined
              ? overrides.resolvedTimezone
              : 'America/Los_Angeles',
          resolvedLocale: defaultLocale.posixLocale,
          resolvedBrowserLang: defaultLocale.browserLang,
          lastVerifiedAt: nowIso,
        },
        proxy: {
          mode: 'node',
          targetId: overrides.proxyTargetId !== undefined ? overrides.proxyTargetId : `node-${seed}`,
          expectedCountryCode:
            overrides.expectedCountryCode !== undefined ? overrides.expectedCountryCode : 'US',
          dedicatedMixedPort: overrides.mixedPort ?? 24100 + seed,
          dedicatedDnsPort: overrides.dnsPort ?? 34100 + seed,
        },
        authorizedMounts: overrides.authorizedMounts ?? [],
        remoteVps: null,
        claudeAccount: {},
        status: overrides.status ?? 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      if (overrides.resolvedLocale !== undefined) {
        base.geo.resolvedLocale = overrides.resolvedLocale;
      }
      if (overrides.resolvedBrowserLang !== undefined) {
        base.geo.resolvedBrowserLang = overrides.resolvedBrowserLang;
      }
      return base;
    }

    it('scores an empty fleet and a clean isolated fleet at 100% with zero findings', () => {
      const emptyReport = runFleetIsolationAudit([]);
      expect(() => FleetAuditReportSchema.parse(emptyReport)).not.toThrow();
      expect(emptyReport.totalProfiles).toBe(0);
      expect(emptyReport.totalChecks).toBe(0);
      expect(emptyReport.passedChecks).toBe(0);
      expect(emptyReport.scorePercent).toBe(100);
      expect(emptyReport.findings).toEqual([]);

      const fakeHome = makeTempDir('cd-audit-clean-');
      const projA = path.join(fakeHome, 'work', 'repo-a');
      const projB = path.join(fakeHome, 'work', 'repo-b');
      fs.mkdirSync(projA, { recursive: true });
      fs.mkdirSync(projB, { recursive: true });

      const p1 = makeAuditProfile(1, {
        authorizedMounts: [{ id: 'm1', hostPath: projA, guestAlias: 'repo-a', readOnly: false }],
      });
      const p2 = makeAuditProfile(2, {
        resolvedCountryCode: 'GB',
        expectedCountryCode: 'GB',
        resolvedTimezone: 'Europe/London',
        resolvedLocale: 'en_GB.UTF-8',
        authorizedMounts: [{ id: 'm2', hostPath: projB, guestAlias: 'repo-b', readOnly: true }],
      });

      const cleanReport = runFleetIsolationAudit([p1, p2], { homeDir: fakeHome });
      expect(cleanReport.totalProfiles).toBe(2);
      expect(cleanReport.scorePercent).toBe(100);
      expect(cleanReport.passedChecks).toBe(cleanReport.totalChecks);
      expect(cleanReport.findings).toEqual([]);
    });

    it('detects duplicate hostname, MAC, machineId, hardwareUuid, serials, guest users, ports, and /30 subnet collisions', () => {
      const p1 = makeAuditProfile(1, { name: 'Alpha', mixedPort: 24100, dnsPort: 34100 });
      const p2 = makeAuditProfile(2, {
        name: 'Beta',
        // Distinct mixedPort that maps to the identical /30 subnet slot 1
        mixedPort: 24350,
        dnsPort: 34100,
      });
      p2.fingerprint = {
        ...p1.fingerprint,
        hostname: p1.fingerprint.hostname.toUpperCase(),
        macAddress: p1.fingerprint.gatewayMacAddress,
        gatewayMacAddress: p1.fingerprint.macAddress,
      };
      const p3 = makeAuditProfile(3, { name: 'Gamma', mixedPort: 24100, dnsPort: 34103 });

      const report = runFleetIsolationAudit([p1, p2, p3]);
      expect(report.scorePercent).toBeLessThan(100);

      const findingIds = report.findings.map((f) => f.id);
      expect(findingIds.some((id) => id.startsWith('collision-hostname'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-mac'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-machine-id'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-hardware-uuid'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-smbios-serial'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-guest-user'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-audio-sink'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-extension-id'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-mixed-port'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-dns-port'))).toBe(true);
      expect(findingIds.some((id) => id.startsWith('collision-subnet-slot'))).toBe(true);
      expect(report.findings.every((f) => f.severity === 'critical')).toBe(true);
    });

    it('detects cross-collisions between dedicatedMixedPort and dedicatedDnsPort (both self and cross-profile)', () => {
      // Self-collision: same profile uses identical port for mixed and DNS
      const selfCollide = makeAuditProfile(10, {
        name: 'Self-Collide',
        mixedPort: 24210,
        dnsPort: 24210,
      });
      const selfReport = runFleetIsolationAudit([selfCollide]);
      expect(selfReport.scorePercent).toBeLessThan(100);
      const selfFinding = selfReport.findings.find((f) =>
        f.id.startsWith('collision-mixed-dns-port'),
      );
      expect(selfFinding).toBeDefined();
      expect(selfFinding?.severity).toBe('critical');
      expect(selfFinding?.category).toBe('network-collision');
      expect(selfFinding?.profileIds).toEqual([selfCollide.id]);
      expect(selfFinding?.summary).toContain('24210');
      expect(selfFinding?.summary).toContain('proxy.dedicatedMixedPort');
      expect(selfFinding?.summary).toContain('proxy.dedicatedDnsPort');

      // Cross-profile collision: Profile A mixed port collides with Profile B DNS port
      const pA = makeAuditProfile(11, {
        name: 'Cross-A',
        mixedPort: 24211,
        dnsPort: 34211,
      });
      const pB = makeAuditProfile(12, {
        name: 'Cross-B',
        mixedPort: 24212,
        dnsPort: 24211,
      });
      const crossReport = runFleetIsolationAudit([pA, pB]);
      expect(crossReport.scorePercent).toBeLessThan(100);
      const crossFinding = crossReport.findings.find((f) =>
        f.id.startsWith('collision-mixed-dns-port'),
      );
      expect(crossFinding).toBeDefined();
      expect(crossFinding?.severity).toBe('critical');
      expect(crossFinding?.category).toBe('network-collision');
      expect(crossFinding?.profileIds).toEqual([pA.id, pB.id]);
      expect(crossFinding?.summary).toContain('24211');
      expect(crossFinding?.summary).toContain('Cross-A (proxy.dedicatedMixedPort)');
      expect(crossFinding?.summary).toContain('Cross-B (proxy.dedicatedDnsPort)');
    });

    it('redacts forbidden mount hostPath and homeDir to /workspace/projects/<alias> with zero raw path leaks', () => {
      const fakeHome = makeTempDir('cd-audit-secret-home-');
      const realFakeHome = fs.realpathSync(fakeHome);
      const sshDir = path.join(fakeHome, '.ssh');
      fs.mkdirSync(sshDir, { recursive: true });
      const missingSecretPath = path.join(fakeHome, 'private-vault-folder', 'nonexistent');

      const profile = makeAuditProfile(1, {
        name: 'Mount-Leaker',
        authorizedMounts: [
          { id: 'bad-ssh', hostPath: sshDir, guestAlias: 'ssh-creds', readOnly: true },
          { id: 'bad-home', hostPath: fakeHome, guestAlias: 'home-root', readOnly: true },
          { id: 'bad-missing', hostPath: missingSecretPath, guestAlias: 'missing-proj', readOnly: false },
        ],
      });

      const report = runFleetIsolationAudit([profile], { homeDir: fakeHome });
      const mountFindings = report.findings.filter((f) => f.category === 'mount-isolation');
      expect(mountFindings).toHaveLength(3);

      for (const finding of mountFindings) {
        expect(finding.severity).toBe('critical');
        expect(finding.summary).not.toContain(fakeHome);
        expect(finding.summary).not.toContain(realFakeHome);
        expect(finding.summary).not.toContain(sshDir);
        expect(finding.summary).not.toContain('private-vault-folder');
      }
      expect(mountFindings[0]!.summary).toContain('/workspace/projects/ssh-creds');
      expect(mountFindings[1]!.summary).toContain('/workspace/projects/home-root');
      expect(mountFindings[2]!.summary).toContain('/workspace/projects/missing-proj');
    });

    it('redacts Windows and macOS paths case-insensitively and across slash variants without regex injection', () => {
      // Direct helper checks: Windows case + slash variants + regex metacharacters + '$' replacement safety
      const winSpecialNeedle = 'C:\\Users\\Alice (Corp)\\[Secret+Vault].v1$prod';
      const winMixedError =
        'Access denied at c:/users/alice (corp)/[secret+vault].v1$prod\\keys and c:\\users\\alice (corp)\\[secret+vault].v1$prod';
      const redactedDirect = replaceLiteralAll(
        winMixedError,
        winSpecialNeedle,
        '/workspace/projects/safe$&alias',
      );
      expect(redactedDirect).toBe(
        'Access denied at /workspace/projects/safe$&alias\\keys and /workspace/projects/safe$&alias',
      );
      expect(redactedDirect.toLowerCase()).not.toContain('alice');
      expect(redactedDirect.toLowerCase()).not.toContain('secret+vault');

      // Root needles must never corrupt strings
      expect(replaceLiteralAll('/workspace/projects/app', '/', '/REDACTED')).toBe(
        '/workspace/projects/app',
      );
      expect(replaceLiteralAll('C:\\Users\\Alice', 'C:\\', '/REDACTED')).toBe('C:\\Users\\Alice');

      // redactMountErrorDetail across mixed-case Windows and macOS paths
      const winDetail = redactMountErrorDetail(
        'Failed to canonicalize c:/users/alice/Private (Repo)/[Key+1] under c:\\users\\alice',
        'C:\\Users\\Alice\\Private (Repo)\\[Key+1]',
        '/workspace/projects/win-repo',
        'C:\\Users\\Alice',
      );
      expect(winDetail).toBe(
        'Failed to canonicalize /workspace/projects/win-repo under /workspace/projects/win-repo',
      );
      expect(winDetail.toLowerCase()).not.toContain('alice');

      const macDetail = redactMountErrorDetail(
        'Permission error reading /users/alice.dev/(work)+[vault]$1/.ssh in /USERS/ALICE.DEV',
        '/Users/Alice.Dev/(Work)+[Vault]$1/.ssh',
        '/workspace/projects/mac-vault',
        '/Users/Alice.Dev',
      );
      expect(macDetail).toBe(
        'Permission error reading /workspace/projects/mac-vault in /workspace/projects/mac-vault',
      );
      expect(macDetail.toLowerCase()).not.toContain('alice.dev');

      // End-to-end runFleetIsolationAudit with case-variant Windows and macOS error messages
      const statSpy = vi.spyOn(fs, 'statSync').mockImplementation((targetPath) => {
        const p = String(targetPath);
        if (p.toLowerCase().includes('alice')) {
          throw new Error(`EACCES: permission denied, stat '${p.toLowerCase().replace(/\\/g, '/')}'`);
        }
        throw new Error('ENOENT');
      });

      try {
        const winProfile = makeAuditProfile(31, {
          name: 'Win-Case-Leaker',
          authorizedMounts: [
            {
              id: 'win-m1',
              hostPath: 'C:\\Users\\Alice (Corp)\\Secret[Vault]+1',
              guestAlias: 'win-vault',
              readOnly: true,
            },
          ],
        });
        const winReport = runFleetIsolationAudit([winProfile], {
          homeDir: 'C:\\Users\\Alice (Corp)',
          platform: 'win32',
        });
        const winMountFinding = winReport.findings.find((f) => f.category === 'mount-isolation');
        expect(winMountFinding).toBeDefined();
        expect(winMountFinding!.summary).toContain('/workspace/projects/win-vault');
        expect(winMountFinding!.summary.toLowerCase()).not.toContain('alice');
        expect(winMountFinding!.summary.toLowerCase()).not.toContain('secret[vault]');

        const macProfile = makeAuditProfile(32, {
          name: 'Mac-Case-Leaker',
          authorizedMounts: [
            {
              id: 'mac-m1',
              hostPath: '/Users/Alice.Admin/Private(Vault)+2',
              guestAlias: 'mac-vault',
              readOnly: true,
            },
          ],
        });
        const macReport = runFleetIsolationAudit([macProfile], {
          homeDir: '/Users/Alice.Admin',
          platform: 'darwin',
        });
        const macMountFinding = macReport.findings.find((f) => f.category === 'mount-isolation');
        expect(macMountFinding).toBeDefined();
        expect(macMountFinding!.summary).toContain('/workspace/projects/mac-vault');
        expect(macMountFinding!.summary.toLowerCase()).not.toContain('alice.admin');
        expect(macMountFinding!.summary.toLowerCase()).not.toContain('private(vault)');
      } finally {
        statSpy.mockRestore();
      }
    });

    it('flags non-English locale, missing/invalid TZ, country mismatch, and unbound proxy with severity matching run state', () => {
      const stoppedBad = makeAuditProfile(1, {
        name: 'Stopped-Misaligned',
        status: 'stopped',
        proxyTargetId: null,
        resolvedTimezone: null,
        resolvedLocale: 'zh_CN.UTF-8',
        expectedCountryCode: 'US',
        resolvedCountryCode: 'DE',
      });
      const runningBad = makeAuditProfile(2, {
        name: 'Running-BadTz',
        status: 'running',
        resolvedTimezone: '+08:00',
        resolvedLocale: 'fr_FR.UTF-8',
        expectedCountryCode: 'GB',
        resolvedCountryCode: 'JP',
      });

      const report = runFleetIsolationAudit([stoppedBad, runningBad]);

      const unbound = report.findings.find((f) => f.id === `proxy-unbound-${stoppedBad.id}`);
      expect(unbound?.severity).toBe('warning');

      const stoppedGeo = report.findings.find((f) => f.id === `geo-alignment-${stoppedBad.id}`);
      expect(stoppedGeo?.severity).toBe('warning');
      expect(stoppedGeo?.summary).toContain('missing verified IANA timezone');
      expect(stoppedGeo?.summary).toContain('zh_CN.UTF-8');

      const stoppedCountry = report.findings.find(
        (f) => f.id === `geo-country-mismatch-${stoppedBad.id}`,
      );
      expect(stoppedCountry?.severity).toBe('warning');

      const runningGeo = report.findings.find((f) => f.id === `geo-alignment-${runningBad.id}`);
      expect(runningGeo?.severity).toBe('critical');
      expect(runningGeo?.summary).toContain('invalid IANA timezone "+08:00"');
      expect(runningGeo?.summary).toContain('fr_FR.UTF-8');

      const runningCountry = report.findings.find(
        (f) => f.id === `geo-country-mismatch-${runningBad.id}`,
      );
      expect(runningCountry?.severity).toBe('critical');
    });

    it('passes explicit zh_CN opt-in profiles in runFleetIsolationAudit while still flagging leaked zh_CN on en_US profiles', () => {
      const explicitZh = makeAuditProfile(21, {
        name: 'Explicit-ZH',
        localeMode: 'zh_CN',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'zh-CN',
        resolvedTimezone: 'America/Los_Angeles',
        expectedCountryCode: 'US',
        resolvedCountryCode: 'US',
      });
      const cleanZhReport = runFleetIsolationAudit([explicitZh]);
      expect(cleanZhReport.scorePercent).toBe(100);
      expect(cleanZhReport.findings).toEqual([]);

      const leakedZhOnEnglish = makeAuditProfile(22, {
        name: 'Leaked-ZH-On-EN',
        status: 'running',
        localeMode: 'en_US',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedTimezone: 'America/New_York',
      });
      const mismatchedEnOnZh = makeAuditProfile(23, {
        name: 'Mismatched-EN-On-ZH',
        status: 'stopped',
        localeMode: 'zh_CN',
        resolvedLocale: 'en_US.UTF-8',
        resolvedTimezone: 'America/New_York',
      });
      const mixedReport = runFleetIsolationAudit([explicitZh, leakedZhOnEnglish, mismatchedEnOnZh]);

      expect(mixedReport.findings.some((f) => f.id === `geo-alignment-${explicitZh.id}`)).toBe(
        false,
      );

      const leakedFinding = mixedReport.findings.find(
        (f) => f.id === `geo-alignment-${leakedZhOnEnglish.id}`,
      );
      expect(leakedFinding?.severity).toBe('critical');
      expect(leakedFinding?.summary).toContain('zh_CN.UTF-8');

      const mismatchFinding = mixedReport.findings.find(
        (f) => f.id === `geo-alignment-${mismatchedEnOnZh.id}`,
      );
      expect(mismatchFinding?.severity).toBe('warning');
      expect(mismatchFinding?.summary).toContain('en_US.UTF-8');
    });

    it('validates canonical state.json payloads with DeckStateSchema', () => {
      const profile = makeAuditProfile(1);
      const valid = DeckStateSchema.safeParse({
        version: 1,
        profiles: [profile],
        proxySources: [],
        proxyNodes: [],
        proxyChains: [],
      });
      expect(valid.success).toBe(true);

      const wrongVersion = DeckStateSchema.safeParse({ version: 2, profiles: [] });
      expect(wrongVersion.success).toBe(false);

      const badProfile = DeckStateSchema.safeParse({
        version: 1,
        profiles: [{ id: 'not-a-uuid', name: '' }],
      });
      expect(badProfile.success).toBe(false);
    });

    it('detects collision-exit-ip (warning vs critical), collision-proxy-target, collision-account-email, and collision-audio-serial', () => {
      // 1. collision-exit-ip: warning when < 2 colliding profiles are running or autoDispatch
      const exitStopA = makeAuditProfile(41, { name: 'Exit-Stop-A', status: 'stopped' });
      const exitRunB = makeAuditProfile(42, { name: 'Exit-Run-B', status: 'running' });
      exitStopA.geo.resolvedExitIp = '203.0.113.55';
      exitRunB.geo.resolvedExitIp = '203.0.113.55';

      const exitWarnReport = runFleetIsolationAudit([exitStopA, exitRunB]);
      const exitWarnFinding = exitWarnReport.findings.find((f) =>
        f.id.startsWith('collision-exit-ip'),
      );
      expect(exitWarnFinding).toBeDefined();
      expect(exitWarnFinding?.severity).toBe('warning');
      expect(exitWarnFinding?.profileIds).toEqual([exitStopA.id, exitRunB.id]);

      // collision-exit-ip: critical when >= 2 colliding profiles are running or have claudeAccount.autoDispatch === true
      exitStopA.claudeAccount.autoDispatch = true;
      const exitCritReport = runFleetIsolationAudit([exitStopA, exitRunB]);
      const exitCritFinding = exitCritReport.findings.find((f) =>
        f.id.startsWith('collision-exit-ip'),
      );
      expect(exitCritFinding).toBeDefined();
      expect(exitCritFinding?.severity).toBe('critical');

      // Also critical when both stopped but both have autoDispatch === true
      const exitAutoC = makeAuditProfile(43, { name: 'Exit-Auto-C', status: 'stopped' });
      const exitAutoD = makeAuditProfile(44, { name: 'Exit-Auto-D', status: 'stopped' });
      exitAutoC.geo.resolvedExitIp = '203.0.113.99';
      exitAutoD.geo.resolvedExitIp = '203.0.113.99';
      exitAutoC.claudeAccount.autoDispatch = true;
      exitAutoD.claudeAccount.autoDispatch = true;
      const exitBothAutoReport = runFleetIsolationAudit([exitAutoC, exitAutoD]);
      expect(
        exitBothAutoReport.findings.find((f) => f.id.startsWith('collision-exit-ip'))?.severity,
      ).toBe('critical');

      // 2. collision-proxy-target: warning on shared mode:targetId, ignores distinct modes or unbound
      const proxyA = makeAuditProfile(45, { name: 'Proxy-A', proxyTargetId: 'shared-node-1' });
      const proxyB = makeAuditProfile(46, { name: 'Proxy-B', proxyTargetId: 'shared-node-1' });
      const proxyDiffMode = makeAuditProfile(47, {
        name: 'Proxy-Chain-SameId',
        proxyTargetId: 'shared-node-1',
      });
      proxyDiffMode.proxy.mode = 'chain';

      const proxyReport = runFleetIsolationAudit([proxyA, proxyB, proxyDiffMode]);
      const proxyFinding = proxyReport.findings.find((f) =>
        f.id.startsWith('collision-proxy-target'),
      );
      expect(proxyFinding).toBeDefined();
      expect(proxyFinding?.severity).toBe('warning');
      expect(proxyFinding?.profileIds).toEqual([proxyA.id, proxyB.id]);

      // 3. collision-account-email: critical on case-insensitively trimmed email match
      const emailA = makeAuditProfile(48, { name: 'Email-A' });
      const emailB = makeAuditProfile(49, { name: 'Email-B' });
      emailA.claudeAccount.email = 'Ops.Team@Example.COM';
      emailB.claudeAccount.email = '  ops.team@example.com  ';

      const emailReport = runFleetIsolationAudit([emailA, emailB]);
      const emailFinding = emailReport.findings.find((f) =>
        f.id.startsWith('collision-account-email'),
      );
      expect(emailFinding).toBeDefined();
      expect(emailFinding?.severity).toBe('critical');
      expect(emailFinding?.profileIds).toEqual([emailA.id, emailB.id]);

      // 4. collision-audio-serial: critical on shared 4-char _xxxx USB audio serial suffix even across distinct audio models
      const audioA = makeAuditProfile(50, { name: 'Audio-Focusrite' });
      const audioB = makeAuditProfile(51, { name: 'Audio-Yamaha' });
      audioA.fingerprint.audioDevice.sinkName = 'usb_focusrite_scarlett_2i2_4g_k9m2';
      audioB.fingerprint.audioDevice.sinkName = 'usb_yamaha_ag03mk2_k9m2';

      const audioReport = runFleetIsolationAudit([audioA, audioB]);
      expect(audioReport.findings.some((f) => f.id.startsWith('collision-audio-sink'))).toBe(false);
      const audioSerialFinding = audioReport.findings.find((f) =>
        f.id.startsWith('collision-audio-serial'),
      );
      expect(audioSerialFinding).toBeDefined();
      expect(audioSerialFinding?.severity).toBe('critical');
      expect(audioSerialFinding?.profileIds).toEqual([audioA.id, audioB.id]);
      expect(audioSerialFinding?.summary).toContain('_k9m2');
    });
  });

  describe('Canonical .cdeck backup crypto (backup-crypto.ts)', () => {
    function makeBackupProfile(
      seed: number,
      overrides: Partial<{
        name: string;
        localeMode: Profile['geo']['localeMode'];
        status: Profile['status'];
        lastError: string | null;
        authorizedMounts: Profile['authorizedMounts'];
        remoteVps: Profile['remoteVps'];
      }> = {},
    ): Profile {
      const nowIso = new Date().toISOString();
      const hex2 = (n: number) => (n & 0xff).toString(16).padStart(2, '0');
      const alphaChar = String.fromCharCode('a'.charCodeAt(0) + (seed % 16));
      return ProfileSchema.parse({
        id: crypto.randomUUID(),
        name: overrides.name ?? `Backup-Profile-${seed}`,
        group: 'Backups',
        tags: ['cdeck'],
        notes: 'Backup round-trip fixture',
        accentColor: '#6366f1',
        runtimeMode: 'local-container',
        fingerprint: {
          hostname: `bk-node-${seed}a`,
          machineId: hex2(seed + 10).repeat(16),
          hardwareUuid: crypto.randomUUID(),
          macAddress: `02:5b:9c:20:${hex2(seed)}:01`,
          gatewayMacAddress: `02:5b:9c:20:${hex2(seed)}:02`,
          smbios: {
            vendor: 'Lenovo',
            productModel: 'ThinkPad T14 Gen 4',
            systemSerial: `BKS${String(seed).padStart(7, '0')}AA`,
            boardSerial: `BKB${String(seed).padStart(7, '0')}BB`,
            chassisSerial: `BKC${String(seed).padStart(7, '0')}CC`,
          },
          guestUsers: {
            workspaceUser: `bkuser${seed}`,
            workspaceHome: `/home/bkuser${seed}`,
            browserUser: `bkweb${seed}`,
            browserHome: `/home/bkweb${seed}`,
          },
          audioDevice: {
            vendor: 'Focusrite',
            model: 'Scarlett 2i2',
            sinkName: `usb_bk_sink_${seed}`,
            description: 'Focusrite Scarlett 2i2 USB Audio',
          },
          display: {
            screenWidth: 1920,
            screenHeight: 1080,
            windowWidth: 1440,
            windowHeight: 900,
            pixelRatio: 1,
          },
          browserPolicy: {
            webgl: 'native',
            canvas: 'native',
            graphicsBackend: 'auto',
            extensionName: `BkPolicy${seed}`,
            extensionId: alphaChar.repeat(32),
          },
          createdAt: nowIso,
          rotatedAt: nowIso,
        },
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode: overrides.localeMode ?? 'auto-english-by-country',
          resolvedExitIp: '198.51.100.88',
          resolvedCountryCode: 'GB',
          resolvedCity: 'London',
          resolvedAsn: 'AS13335',
          resolvedTimezone: 'Europe/London',
          resolvedLocale: overrides.localeMode === 'zh_CN' ? 'zh_CN.UTF-8' : 'en_GB.UTF-8',
          resolvedBrowserLang: overrides.localeMode === 'zh_CN' ? 'zh-CN' : 'en-GB',
          lastVerifiedAt: nowIso,
        },
        proxy: {
          mode: 'node',
          targetId: `node-uk-${seed}`,
          expectedCountryCode: 'GB',
          dedicatedMixedPort: 24200 + seed,
          dedicatedDnsPort: 34200 + seed,
        },
        authorizedMounts: overrides.authorizedMounts ?? [
          {
            id: 'mount-secret-1',
            hostPath: '/Users/alice/private-work/secret-repo',
            guestAlias: 'secret-repo',
            readOnly: false,
          },
        ],
        remoteVps:
          overrides.remoteVps !== undefined
            ? overrides.remoteVps
            : {
                endpointUrl: 'wss://vps.example.com:8443',
                pinnedCertSha256: 'AA:'.repeat(31) + 'BB',
                credentialSecretId: 'vault-secret-remote-vps-token-999',
              },
        claudeAccount: {
          email: 'backup@example.com',
          plan: 'Max',
          desktopAuthorized: true,
          codeAuthorized: true,
          autoDispatch: true,
          priority: 10,
          fiveHourUsagePercent: 12,
          sevenDayUsagePercent: 20,
          quotaResetAt: null,
          activeSessionCount: 1,
        },
        status: overrides.status ?? 'running',
        lastError: overrides.lastError !== undefined ? overrides.lastError : 'stale runtime error',
        createdAt: nowIso,
        updatedAt: nowIso,
      });
    }

    it('round-trips v3 (N=131072) encrypted backup, inspects header without decrypting, and strips stale geo/mounts/secrets', () => {
      const p1 = makeBackupProfile(1, { name: 'Vault-Clean-1' });
      const p2 = makeBackupProfile(2, {
        name: 'Vault-Clean-2',
        localeMode: 'en_US',
        authorizedMounts: [],
        remoteVps: null,
      });
      const passphrase = 'correct-horse-battery-staple-v3';

      const encrypted = encryptProfileBackupEnvelope([p1, p2], passphrase);
      expect(encrypted.version).toBe(3);
      expect(encrypted.count).toBe(2);
      expect(encrypted.payload).not.toContain('/Users/alice/private-work/secret-repo');
      expect(encrypted.payload).not.toContain('vault-secret-remote-vps-token-999');
      expect(encrypted.payload).not.toContain(passphrase);

      const inspected = inspectProfileBackupEnvelope(encrypted.payload);
      expect(inspected).toEqual({
        format: 'claudedeck-backup',
        version: 3,
        kdf: 'scrypt',
        scryptN: SCRYPT_N_V3,
        cipher: 'aes-256-gcm',
        byteLength: Buffer.byteLength(encrypted.payload, 'utf8'),
      });

      const decrypted = decryptProfileBackupEnvelope(encrypted.payload, passphrase);
      expect(decrypted.version).toBe(3);
      expect(Number.isFinite(Date.parse(decrypted.exportedAt))).toBe(true);
      expect(decrypted.profiles).toHaveLength(2);

      const restored1 = decrypted.profiles[0]!;
      expect(restored1.id).toBe(p1.id);
      expect(restored1.name).toBe('Vault-Clean-1');
      // Stale geo cleared while preserving localeMode
      expect(restored1.geo).toEqual({
        timezoneMode: 'auto-from-proxy',
        localeMode: 'auto-english-by-country',
        resolvedExitIp: null,
        resolvedCountryCode: null,
        resolvedCity: null,
        resolvedAsn: null,
        resolvedTimezone: null,
        resolvedLocale: 'en_US.UTF-8',
        resolvedBrowserLang: 'en-US',
        lastVerifiedAt: null,
      });
      // Host mounts, remote VPS secret refs, and transient status/error stripped
      expect(restored1.authorizedMounts).toEqual([]);
      expect(restored1.remoteVps).toBeNull();
      expect(restored1.status).toBe('stopped');
      expect(restored1.lastError).toBeNull();
    });

    it('rejects wrong passphrase, tampered ciphertext/tag/AAD, malformed base64, invalid passphrase lengths, and >16MiB payloads', () => {
      const p1 = makeBackupProfile(3, { name: 'Tamper-Guard' });
      const passphrase = 'super-secure-passphrase-2026';
      const encrypted = encryptProfileBackupEnvelope([p1], passphrase);

      // Passphrase bounds
      expect(() => encryptProfileBackupEnvelope([p1], 'short')).toThrow(/8 and 256/i);
      expect(() => encryptProfileBackupEnvelope([p1], 'a'.repeat(257))).toThrow(/8 and 256/i);
      expect(() => encryptProfileBackupEnvelope([], passphrase)).toThrow(/At least one profile/i);

      // Wrong passphrase
      const badPass = 'wrong-passphrase-do-not-echo';
      try {
        decryptProfileBackupEnvelope(encrypted.payload, badPass);
        throw new Error('Expected decryptProfileBackupEnvelope to throw');
      } catch (err) {
        expect((err as Error).message).toMatch(/decrypt|passphrase|tampered/i);
        expect((err as Error).message).not.toContain(badPass);
      }

      // Tampered ciphertext
      const tamperedCt = JSON.parse(encrypted.payload) as Record<string, unknown>;
      const ctBuf = Buffer.from(String(tamperedCt.ciphertext), 'base64');
      ctBuf[0] = ctBuf[0]! ^ 0xff;
      tamperedCt.ciphertext = ctBuf.toString('base64');
      expect(() =>
        decryptProfileBackupEnvelope(JSON.stringify(tamperedCt), passphrase),
      ).toThrow(/decrypt|passphrase|tampered/i);

      // Tampered auth tag
      const tamperedTag = JSON.parse(encrypted.payload) as Record<string, unknown>;
      const tagBuf = Buffer.from(String(tamperedTag.tag), 'base64');
      tagBuf[0] = tagBuf[0]! ^ 0x01;
      tamperedTag.tag = tagBuf.toString('base64');
      expect(() =>
        decryptProfileBackupEnvelope(JSON.stringify(tamperedTag), passphrase),
      ).toThrow(/decrypt|passphrase|tampered/i);

      // Tampered AAD via version downgrade v3 -> v2 (KDF mismatch) and v3 -> v1 (AAD mismatch)
      const downgradeV2 = JSON.parse(encrypted.payload) as Record<string, unknown>;
      downgradeV2.version = 2;
      expect(() => inspectProfileBackupEnvelope(JSON.stringify(downgradeV2))).toThrow(/KDF/i);

      const downgradeV1 = JSON.parse(encrypted.payload) as Record<string, unknown>;
      downgradeV1.version = 1;
      downgradeV1.kdfParams = { N: SCRYPT_N_LEGACY, r: 8, p: 1 };
      expect(() =>
        decryptProfileBackupEnvelope(JSON.stringify(downgradeV1), passphrase),
      ).toThrow(/decrypt|passphrase|tampered/i);

      // Tampered header salt / iv fails canonical AAD verification
      const tamperedSalt = JSON.parse(encrypted.payload) as Record<string, unknown>;
      const saltBuf = Buffer.from(String(tamperedSalt.salt), 'base64');
      saltBuf[0] = saltBuf[0]! ^ 0x80;
      tamperedSalt.salt = saltBuf.toString('base64');
      expect(() =>
        decryptProfileBackupEnvelope(JSON.stringify(tamperedSalt), passphrase),
      ).toThrow(/decrypt|passphrase|tampered/i);

      const tamperedIv = JSON.parse(encrypted.payload) as Record<string, unknown>;
      const ivBuf = Buffer.from(String(tamperedIv.iv), 'base64');
      ivBuf[0] = ivBuf[0]! ^ 0x40;
      tamperedIv.iv = ivBuf.toString('base64');
      expect(() =>
        decryptProfileBackupEnvelope(JSON.stringify(tamperedIv), passphrase),
      ).toThrow(/decrypt|passphrase|tampered/i);

      // Malformed non-canonical base64
      const badB64 = JSON.parse(encrypted.payload) as Record<string, unknown>;
      badB64.iv = 'not!valid!base64';
      expect(() => inspectProfileBackupEnvelope(JSON.stringify(badB64))).toThrow(/malformed "iv"/i);

      // Oversized >16MiB payload
      const oversized = 'x'.repeat(MAX_BACKUP_PAYLOAD_BYTES + 1);
      expect(() => inspectProfileBackupEnvelope(oversized)).toThrow(/maximum allowed size/i);
      expect(() => decryptProfileBackupEnvelope(oversized, passphrase)).toThrow(
        /maximum allowed size/i,
      );
    });

    it('decrypts legacy v1 (static AAD) and v2 (canonical AAD) envelopes with N=16384 and prevents prototype pollution', () => {
      const p1 = makeBackupProfile(4, { name: 'Legacy-Profile', authorizedMounts: [], remoteVps: null });
      const exportedAt = '2026-01-15T12:00:00.000Z';

      // Build v1 legacy envelope byte-for-byte
      const v1Salt = crypto.randomBytes(32);
      const v1Iv = crypto.randomBytes(12);
      const v1Key = crypto.scryptSync('legacy-v1-secret', v1Salt, 32, {
        N: SCRYPT_N_LEGACY,
        r: 8,
        p: 1,
      });
      const v1Cipher = crypto.createCipheriv('aes-256-gcm', v1Key, v1Iv);
      v1Cipher.setAAD(Buffer.from('claudedeck-backup-v1', 'utf8'));
      const v1Plaintext = JSON.stringify({
        version: 1,
        exportedAt,
        profiles: [p1],
      });
      const v1Ct = Buffer.concat([v1Cipher.update(v1Plaintext, 'utf8'), v1Cipher.final()]);
      const v1Tag = v1Cipher.getAuthTag();
      const v1Envelope = JSON.stringify({
        format: 'claudedeck-backup',
        version: 1,
        kdf: 'scrypt',
        kdfParams: { N: SCRYPT_N_LEGACY, r: 8, p: 1 },
        cipher: 'aes-256-gcm',
        salt: v1Salt.toString('base64'),
        iv: v1Iv.toString('base64'),
        tag: v1Tag.toString('base64'),
        ciphertext: v1Ct.toString('base64'),
      });

      const inspectedV1 = inspectProfileBackupEnvelope(v1Envelope);
      expect(inspectedV1.version).toBe(1);
      expect(inspectedV1.scryptN).toBe(SCRYPT_N_LEGACY);

      const decryptedV1 = decryptProfileBackupEnvelope(v1Envelope, 'legacy-v1-secret');
      expect(decryptedV1.version).toBe(1);
      expect(decryptedV1.exportedAt).toBe(exportedAt);
      expect(decryptedV1.profiles).toHaveLength(1);
      expect(decryptedV1.profiles[0]!.name).toBe('Legacy-Profile');

      // Build v2 legacy envelope byte-for-byte with canonical header AAD + embedded __proto__ attempt
      const v2Salt = crypto.randomBytes(32);
      const v2Iv = crypto.randomBytes(12);
      const v2SaltB64 = v2Salt.toString('base64');
      const v2IvB64 = v2Iv.toString('base64');
      const v2Key = crypto.scryptSync('legacy-v2-secret', v2Salt, 32, {
        N: SCRYPT_N_LEGACY,
        r: 8,
        p: 1,
      });
      const v2Aad = Buffer.from(
        JSON.stringify({
          format: 'claudedeck-backup',
          version: 2,
          kdf: 'scrypt',
          kdfParams: { N: SCRYPT_N_LEGACY, r: 8, p: 1 },
          cipher: 'aes-256-gcm',
          salt: v2SaltB64,
          iv: v2IvB64,
        }),
        'utf8',
      );
      const v2Cipher = crypto.createCipheriv('aes-256-gcm', v2Key, v2Iv);
      v2Cipher.setAAD(v2Aad);
      const v2Plaintext = `{"__proto__":{"polluted":true},"version":2,"exportedAt":${JSON.stringify(exportedAt)},"profiles":[${JSON.stringify(p1)}]}`;
      const v2Ct = Buffer.concat([v2Cipher.update(v2Plaintext, 'utf8'), v2Cipher.final()]);
      const v2Tag = v2Cipher.getAuthTag();
      const v2Envelope = `{"__proto__":{"envelopePolluted":true},"format":"claudedeck-backup","version":2,"kdf":"scrypt","kdfParams":{"N":16384,"r":8,"p":1},"cipher":"aes-256-gcm","salt":${JSON.stringify(v2SaltB64)},"iv":${JSON.stringify(v2IvB64)},"tag":${JSON.stringify(v2Tag.toString('base64'))},"ciphertext":${JSON.stringify(v2Ct.toString('base64'))}}`;

      const inspectedV2 = inspectProfileBackupEnvelope(v2Envelope);
      expect(inspectedV2.version).toBe(2);
      expect(inspectedV2.scryptN).toBe(SCRYPT_N_LEGACY);

      const decryptedV2 = decryptProfileBackupEnvelope(v2Envelope, 'legacy-v2-secret');
      expect(decryptedV2.version).toBe(2);
      expect(decryptedV2.exportedAt).toBe(exportedAt);
      expect(decryptedV2.profiles).toHaveLength(1);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(({} as Record<string, unknown>).envelopePolluted).toBeUndefined();
    });

    it('supports non-blocking encryptProfilesBackupAsync and decryptProfilesBackupAsync with sync cross-compatibility', async () => {
      const p1 = makeBackupProfile(5, { name: 'Async-Vault-1' });
      const p2 = makeBackupProfile(6, { name: 'Async-Vault-2', localeMode: 'zh_CN' });
      p2.geo.resolvedLocale = 'zh_CN.UTF-8';
      p2.geo.resolvedBrowserLang = 'zh-CN';
      const passphrase = 'async-scrypt-passphrase-2026';

      let timerTicks = 0;
      const ticker = setInterval(() => {
        timerTicks += 1;
      }, 5);

      let asyncEncrypted: Awaited<ReturnType<typeof encryptProfilesBackupAsync>>;
      let asyncDecrypted: Awaited<ReturnType<typeof decryptProfilesBackupAsync>>;
      try {
        asyncEncrypted = await encryptProfilesBackupAsync([p1, p2], passphrase);
        asyncDecrypted = await decryptProfilesBackupAsync(asyncEncrypted.payload, passphrase);
      } finally {
        clearInterval(ticker);
      }

      expect(timerTicks).toBeGreaterThanOrEqual(1);
      expect(asyncEncrypted.version).toBe(3);
      expect(asyncEncrypted.count).toBe(2);
      expect(asyncDecrypted.profiles).toHaveLength(2);
      expect(asyncDecrypted.profiles[0]!.name).toBe('Async-Vault-1');
      expect(asyncDecrypted.profiles[0]!.authorizedMounts).toEqual([]);
      expect(asyncDecrypted.profiles[0]!.remoteVps).toBeNull();
      expect(asyncDecrypted.profiles[1]!.geo.resolvedLocale).toBe('zh_CN.UTF-8');

      // Cross-compatibility: sync decrypts async envelope & async decrypts sync envelope
      const syncFromAsync = decryptProfileBackupEnvelope(asyncEncrypted.payload, passphrase);
      expect(syncFromAsync.profiles.map((p) => p.name)).toEqual(['Async-Vault-1', 'Async-Vault-2']);

      const syncEncrypted = encryptProfileBackupEnvelope([p1], passphrase);
      const asyncFromSync = await decryptProfilesBackupAsync(syncEncrypted.payload, passphrase);
      expect(asyncFromSync.profiles).toHaveLength(1);
      expect(asyncFromSync.profiles[0]!.name).toBe('Async-Vault-1');

      await expect(
        decryptProfilesBackupAsync(asyncEncrypted.payload, 'wrong-async-passphrase'),
      ).rejects.toThrow(/decrypt|passphrase|tampered/i);
      await expect(encryptProfilesBackupAsync([p1], 'short')).rejects.toThrow(/8 and 256/i);
    });
  });

  describe('Auto-proxy line & batch parser (parseAutoProxyLine / parseAutoProxyInput)', () => {
    it('parses Webshare ip:port:user:pass, colon-in-password, {remark}, user:pass@ip:port, bracketed IPv6, and [refreshUrl]', () => {
      const webshare = parseAutoProxyLine('198.51.100.10:6224:u1:p1');
      expect(webshare.status).toBe('valid');
      expect(webshare.protocol).toBe('socks5');
      expect(webshare.tls).toBe(false);
      expect(webshare.server).toBe('198.51.100.10');
      expect(webshare.port).toBe(6224);
      expect(webshare.username).toBe('u1');
      expect(webshare.password).toBe('p1');
      expect(webshare.normalizedUri).toBe('socks5://u1:p1@198.51.100.10:6224#198.51.100.10%3A6224');

      const colonPass = parseAutoProxyLine('198.51.100.10:6224:u1:p:a:s:s');
      expect(colonPass.status).toBe('valid');
      expect(colonPass.username).toBe('u1');
      expect(colonPass.password).toBe('p:a:s:s');
      expect(colonPass.normalizedUri).toBe(
        'socks5://u1:p%3Aa%3As%3As@198.51.100.10:6224#198.51.100.10%3A6224',
      );

      const withRemark = parseAutoProxyLine('198.51.100.10:8000{US-Note}');
      expect(withRemark.status).toBe('valid');
      expect(withRemark.server).toBe('198.51.100.10');
      expect(withRemark.port).toBe(8000);
      expect(withRemark.remark).toBe('US-Note');
      expect(withRemark.username).toBeUndefined();
      expect(withRemark.normalizedUri).toBe('socks5://198.51.100.10:8000#US-Note');

      const atSyntax = parseAutoProxyLine('user:pass@198.51.100.10:8000');
      expect(atSyntax.status).toBe('valid');
      expect(atSyntax.server).toBe('198.51.100.10');
      expect(atSyntax.port).toBe(8000);
      expect(atSyntax.username).toBe('user');
      expect(atSyntax.password).toBe('pass');

      const ipv6Line = parseAutoProxyLine('[2001:db8::1]:8000:u:p');
      expect(ipv6Line.status).toBe('valid');
      expect(ipv6Line.server).toBe('2001:db8::1');
      expect(ipv6Line.port).toBe(8000);
      expect(ipv6Line.username).toBe('u');
      expect(ipv6Line.password).toBe('p');
      expect(ipv6Line.normalizedUri).toBe('socks5://u:p@[2001:db8::1]:8000#2001%3Adb8%3A%3A1%3A8000');

      const withRefreshAndNote = parseAutoProxyLine(
        'socks5://198.51.100.10:8000[https://refresh.example/1]{Note}',
      );
      expect(withRefreshAndNote.status).toBe('valid');
      expect(withRefreshAndNote.protocol).toBe('socks5');
      expect(withRefreshAndNote.tls).toBe(false);
      expect(withRefreshAndNote.server).toBe('198.51.100.10');
      expect(withRefreshAndNote.port).toBe(8000);
      expect(withRefreshAndNote.refreshUrl).toBe('https://refresh.example/1');
      expect(withRefreshAndNote.remark).toBe('Note');
      expect(withRefreshAndNote.normalizedUri).toBe('socks5://198.51.100.10:8000#Note');
    });

    it('applies defaultProtocol across socks5, http, https (tls=true), and ssh, and distinguishes https proxy vs subscription URL', () => {
      const asSocks5 = parseAutoProxyLine('203.0.113.10:8080:u1:p1', 'socks5');
      expect(asSocks5).toMatchObject({ status: 'valid', protocol: 'socks5', tls: false });

      const asHttp = parseAutoProxyLine('203.0.113.10:8080:u1:p1', 'http');
      expect(asHttp).toMatchObject({ status: 'valid', protocol: 'http', tls: false });
      expect(asHttp.normalizedUri).toMatch(/^http:\/\//);

      const asHttps = parseAutoProxyLine('203.0.113.10:8443:u1:p1', 'https');
      expect(asHttps).toMatchObject({ status: 'valid', protocol: 'http', tls: true });
      expect(asHttps.normalizedUri).toMatch(/^https:\/\//);

      const asSsh = parseAutoProxyLine('203.0.113.10:22:ops:pw', 'ssh');
      expect(asSsh).toMatchObject({ status: 'valid', protocol: 'ssh', tls: false });
      expect(asSsh.normalizedUri).toMatch(/^ssh:\/\//);

      // Explicit https:// proxy line (host:port, no path) vs https:// subscription URL (has path)
      const explicitHttpsProxy = parseAutoProxyInput('https://u1:p1@203.0.113.20:8443');
      expect(explicitHttpsProxy.detectedKind).toBe('proxy-lines');
      expect(explicitHttpsProxy.recommendedImportKind).toBe('uri-list');
      expect(explicitHttpsProxy.validLines).toHaveLength(1);
      expect(explicitHttpsProxy.validLines[0]).toMatchObject({
        protocol: 'http',
        tls: true,
        server: '203.0.113.20',
        port: 8443,
        username: 'u1',
        password: 'p1',
      });

      const bareHttpsProxy = parseAutoProxyInput('https://203.0.113.21:8443');
      expect(bareHttpsProxy.detectedKind).toBe('proxy-lines');
      expect(bareHttpsProxy.validLines).toHaveLength(1);
      expect(bareHttpsProxy.validLines[0]).toMatchObject({ protocol: 'http', tls: true });

      const subUrl = parseAutoProxyInput('https://sub.example.com/api/sub');
      expect(subUrl.detectedKind).toBe('subscription-url');
      expect(subUrl.recommendedImportKind).toBe('subscription-url');
      expect(subUrl.normalizedContent).toBe('https://sub.example.com/api/sub');

      const subLineRejected = parseAutoProxyLine('https://sub.example.com/api/sub');
      expect(subLineRejected.status).toBe('invalid');
    });

    it('detects Clash YAML, Surge .conf, empty/comment-only input, rejects loopback/invalid lines, deduplicates, and truncates at 2000 lines', () => {
      expect(MAX_AUTO_PARSE_LINES).toBe(2000);
      expect(MAX_AUTO_PROXY_LINES).toBe(2000);

      const yamlSummary = parseAutoProxyInput('proxies:\n  - name: Node1\n    type: socks5\n    server: 198.51.100.1\n    port: 1080');
      expect(yamlSummary.detectedKind).toBe('clash-yaml');
      expect(yamlSummary.recommendedImportKind).toBe('yaml-import');

      const surgeSummary = parseAutoProxyInput('[General]\nloglevel = notify\n[Proxy]\nUS = socks5, 198.51.100.1, 1080');
      expect(surgeSummary.detectedKind).toBe('surge-conf');
      expect(surgeSummary.recommendedImportKind).toBe('surge-import');

      expect(parseAutoProxyInput('   \n# comment\n// comment\n; comment\n').detectedKind).toBe(
        'empty',
      );

      // Loopback rejection + bilingual reasonEn
      for (const badLine of [
        '127.0.0.1:7890:u:p',
        '[::1]:24100:u:p',
        'socks5://localhost:34100',
        '198.51.100.10:8000:onlyuser',
        '198.51.100.10:70000:u:p',
        'ftp://198.51.100.10:21',
        '',
        '198.51.100.10:8000\u0007',
      ]) {
        const res = parseAutoProxyLine(badLine);
        expect(res.status).toBe('invalid');
        expect(res.reason).toBeTruthy();
        expect(res.reasonEn).toBeTruthy();
      }

      // Deduplication (both existingDedupKeys and intra-batch)
      const existingKey = buildAutoProxyDedupKey({
        protocol: 'socks5',
        tls: false,
        server: '198.51.100.10',
        port: 6224,
        username: 'u1',
        password: 'p1',
      });
      const dedupRes = parseAutoProxyInput(
        [
          '198.51.100.10:6224:u1:p1', // matches existingDedupKeys
          '198.51.100.11:6224:u2:p2', // new valid
          '198.51.100.11:6224:u2:p2{DifferentRemark}', // intra-batch duplicate
          '198.51.100.11:6224:u3:p3', // same host:port, different username -> valid
          '127.0.0.1:7890:u:p', // invalid loopback
        ].join('\n'),
        {
          defaultProtocol: 'socks5',
          deduplicate: true,
          existingDedupKeys: new Set([existingKey]),
        },
      );
      expect(dedupRes.detectedKind).toBe('proxy-lines');
      expect(dedupRes.validLines).toHaveLength(2);
      expect(dedupRes.duplicateLines).toHaveLength(2);
      expect(dedupRes.duplicateLines[0]!.reasonEn).toMatch(/duplicate/i);
      expect(dedupRes.invalidLines).toHaveLength(1);
      expect(dedupRes.invalidLines[0]!.reasonEn).toMatch(/loopback/i);
      expect(dedupRes.allLines).toHaveLength(5);

      // When deduplicate is false, duplicates are kept as valid
      const noDedup = parseAutoProxyInput(
        ['198.51.100.10:6224:u1:p1', '198.51.100.10:6224:u1:p1'].join('\n'),
        { deduplicate: false },
      );
      expect(noDedup.validLines).toHaveLength(2);
      expect(noDedup.duplicateLines).toHaveLength(0);

      // 2000-line truncation enforcement (MAX_AUTO_PARSE_LINES)
      const totalLines = MAX_AUTO_PARSE_LINES + 25;
      const bulkLines = Array.from({ length: totalLines }, (_, idx) => {
        const port = 10000 + idx;
        return `198.51.100.${(idx % 200) + 1}:${port}:u${idx}:p${idx}`;
      }).join('\n');
      const truncated = parseAutoProxyInput(bulkLines, { defaultProtocol: 'socks5' });
      expect(truncated.detectedKind).toBe('proxy-lines');
      expect(truncated.totalNonEmptyLines).toBe(totalLines);
      expect(truncated.validLines).toHaveLength(MAX_AUTO_PARSE_LINES);
      expect(truncated.truncatedCount).toBe(25);
    });

    it('preserves #, {}, and @ inside scheme-less passwords, enforces strict RFC 4291 IPv6 validation, and hashes secret fields in dedupKey', () => {
      // 1. Pure-TS SHA-256 parity with node:crypto
      for (const sample of [
        '',
        'abc',
        'My#Secret@Pass:99{ok}',
        '中文UTF8密钥🔐'.repeat(20),
      ]) {
        expect(sha256HexPure(sample)).toBe(
          crypto.createHash('sha256').update(sample, 'utf8').digest('hex'),
        );
      }

      // 2. `#` in scheme-less password vs whitespace `#remark` vs scheme `#remark`
      const hashInPass = parseAutoProxyLine('198.51.100.1:8000:user:My#Secret');
      expect(hashInPass).toMatchObject({
        status: 'valid',
        server: '198.51.100.1',
        port: 8000,
        username: 'user',
        password: 'My#Secret',
      });
      expect(hashInPass.remark).toBeUndefined();
      expect(hashInPass.normalizedUri).not.toContain('#Secret');

      const hashInPassWithWsNote = parseAutoProxyLine(
        '198.51.100.1:8000:user:My#Secret #US-Node',
      );
      expect(hashInPassWithWsNote).toMatchObject({
        status: 'valid',
        server: '198.51.100.1',
        port: 8000,
        username: 'user',
        password: 'My#Secret',
        remark: 'US-Node',
      });

      const schemeHashNote = parseAutoProxyLine('socks5://user:pass@1.2.3.4:1080#US-Node');
      expect(schemeHashNote).toMatchObject({
        status: 'valid',
        server: '1.2.3.4',
        port: 1080,
        username: 'user',
        password: 'pass',
        remark: 'US-Node',
      });

      const braceInPass = parseAutoProxyLine('198.51.100.1:8000:user:{BraceSecret}');
      expect(braceInPass).toMatchObject({
        status: 'valid',
        username: 'user',
        password: '{BraceSecret}',
      });
      expect(braceInPass.remark).toBeUndefined();

      // 3. `@` in scheme-less `host:port:user:p@ss` and `user:p@ss@host:port`
      const atInPass1 = parseAutoProxyLine('198.51.100.1:8000:myuser:p@ssw0rd');
      expect(atInPass1).toMatchObject({
        status: 'valid',
        server: '198.51.100.1',
        port: 8000,
        username: 'myuser',
        password: 'p@ssw0rd',
      });

      const atInPass2 = parseAutoProxyLine('198.51.100.1:8000:myuser:p@ss:99');
      expect(atInPass2).toMatchObject({
        status: 'valid',
        server: '198.51.100.1',
        port: 8000,
        username: 'myuser',
        password: 'p@ss:99',
      });

      const atUserHost = parseAutoProxyLine('myuser:p@ss@198.51.100.1:8000');
      expect(atUserHost).toMatchObject({
        status: 'valid',
        server: '198.51.100.1',
        port: 8000,
        username: 'myuser',
        password: 'p@ss',
      });

      // 4. Strict RFC 4291 IPv6 validation (rejects [:::] and malformed IPv6)
      expect(isValidIpv6Address('2001:db8::1')).toBe(true);
      expect(isValidIpv6Address('::ffff:198.51.100.1')).toBe(true);
      expect(isValidIpv6Address(':::')).toBe(false);
      expect(isValidIpv6Address('2001:db8:::1')).toBe(false);
      expect(isValidIpv6Address('2001:db8::1::2')).toBe(false);
      expect(isValidIpv6Address('1:2:3:4:5:6:7:8:9')).toBe(false);
      expect(isValidIpv6Address('fe80::1%en0')).toBe(false);

      expect(parseAutoProxyLine('[:::]:8000:u:p').status).toBe('invalid');
      expect(parseAutoProxyLine('[2001:db8::1::2]:8000:u:p').status).toBe('invalid');
      expect(parseAutoProxyLine('999.999.999.999:8000:u:p').status).toBe('invalid');
      expect(parseAutoProxyLine('[::ffff:198.51.100.1]:8000:u:p').status).toBe('valid');

      // 5. Multi-session dedupKey distinctness & secret redaction + ProxyNodeSchema.dedupKey
      const sess1 = parseAutoProxyLine('gate.proxy.example:8000:session1:superSecretPw1');
      const sess2 = parseAutoProxyLine('gate.proxy.example:8000:session2:superSecretPw1');
      const rotPw = parseAutoProxyLine('gate.proxy.example:8000:session1:superSecretPw2');
      const dupSess1 = parseAutoProxyLine('gate.proxy.example:8000:session1:superSecretPw1{Copy}');
      expect(sess1.dedupKey).toBeTruthy();
      expect(sess1.dedupKey).toBe(dupSess1.dedupKey);
      expect(sess1.dedupKey).not.toBe(sess2.dedupKey);
      expect(sess1.dedupKey).not.toBe(rotPw.dedupKey);
      expect(sess1.dedupKey).not.toContain('superSecretPw1');
      expect(rotPw.dedupKey).not.toContain('superSecretPw2');

      const vlessUuid1 = '11111111-2222-4333-8444-aaaaaaaaaaaa';
      const vlessUuid2 = '11111111-2222-4333-8444-bbbbbbbbbbbb';
      const vless1 = parseAutoProxyLine(
        `vless://${vlessUuid1}@198.51.100.50:443?security=tls&sni=a.example.com&type=ws&path=%2Fv1#N1`,
      );
      const vless2 = parseAutoProxyLine(
        `vless://${vlessUuid2}@198.51.100.50:443?security=tls&sni=a.example.com&type=ws&path=%2Fv1#N2`,
      );
      const vlessDiffPath = parseAutoProxyLine(
        `vless://${vlessUuid1}@198.51.100.50:443?security=tls&sni=a.example.com&type=ws&path=%2Fv2#N3`,
      );
      const vlessDiffSni = parseAutoProxyLine(
        `vless://${vlessUuid1}@198.51.100.50:443?security=tls&sni=b.example.com&type=ws&path=%2Fv1#N4`,
      );
      expect(vless1.dedupKey).not.toBe(vless2.dedupKey);
      expect(vless1.dedupKey).not.toBe(vlessDiffPath.dedupKey);
      expect(vless1.dedupKey).not.toBe(vlessDiffSni.dedupKey);
      expect(vless1.dedupKey).not.toContain(vlessUuid1);

      const parsedNode = ProxyNodeSchema.parse({
        id: 'node-dedup-1',
        name: 'Dedup Node',
        sourceId: 'src-1',
        protocol: 'socks5',
        server: '198.51.100.1',
        port: 1080,
        outboundConfig: {},
        dedupKey: sess1.dedupKey,
      });
      expect(parsedNode.dedupKey).toBe(sess1.dedupKey);
    });

    it('decodes vmess://<base64>?remarks=US:01 with colons in query parameters instead of skipping Base64 JSON decoding', () => {
      const vmessUuid = '22222222-3333-4444-8555-cccccccccccc';
      const vmessPayloadWithPs = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: 'US-West-Primary',
          add: '198.51.100.77',
          port: '8443',
          id: vmessUuid,
          aid: '0',
          net: 'ws',
          type: 'none',
          host: 'cdn.example.com',
          path: '/ws-tunnel',
          tls: 'tls',
          sni: 'sni.example.com',
        }),
        'utf8',
      ).toString('base64');

      const parsedWithQueryColon = parseAutoProxyLine(
        `vmess://${vmessPayloadWithPs}?remarks=US:01&obfs=websocket`,
      );
      expect(parsedWithQueryColon.status).toBe('valid');
      expect(parsedWithQueryColon.protocol).toBe('vmess');
      expect(parsedWithQueryColon.server).toBe('198.51.100.77');
      expect(parsedWithQueryColon.port).toBe(8443);
      expect(parsedWithQueryColon.tls).toBe(true);
      expect(parsedWithQueryColon.remark).toBe('US-West-Primary');
      expect(parsedWithQueryColon.dedupKey).toBeTruthy();
      expect(parsedWithQueryColon.dedupKey).not.toContain('vmess|raw|');
      expect(parsedWithQueryColon.dedupKey).not.toContain('vmess|encoded|');
      expect(parsedWithQueryColon.dedupKey).not.toContain(vmessUuid);

      // Falls back to ?remarks=US:01 when JSON ps is empty and #fragment is absent
      const vmessPayloadNoPs = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: '',
          add: '198.51.100.78',
          port: 443,
          id: vmessUuid,
          tls: 'tls',
        }),
        'utf8',
      ).toString('base64');
      const parsedQueryRemark = parseAutoProxyLine(`vmess://${vmessPayloadNoPs}?remarks=US:01`);
      expect(parsedQueryRemark.status).toBe('valid');
      expect(parsedQueryRemark.server).toBe('198.51.100.78');
      expect(parsedQueryRemark.port).toBe(443);
      expect(parsedQueryRemark.remark).toBe('US:01');

      // Loopback guard still rejects self-referential port inside vmess://<b64>?remarks=Local:7890
      const loopbackVmess = Buffer.from(
        JSON.stringify({
          v: '2',
          add: '127.0.0.1',
          port: 7890,
          id: vmessUuid,
        }),
        'utf8',
      ).toString('base64');
      expect(parseAutoProxyLine(`vmess://${loopbackVmess}?remarks=Local:7890`).status).toBe(
        'invalid',
      );
    });
  });

  describe('Storage diagnostics & prune IPC schemas and display scale helpers', () => {
    it('validates StorageDiagnosticsReportSchema, PruneCachesInputSchema defaults, and PruneCachesResultSchema', () => {
      expect(IPC_CHANNELS.STORAGE_DIAGNOSTICS).toBe('claudedeck:storage:diagnostics');
      expect(IPC_CHANNELS.STORAGE_PRUNE_CACHES).toBe('claudedeck:storage:prune-caches');

      const allCategoryIds: StorageCategoryId[] = [
        'app-bundle',
        'user-data',
        'electron-cache',
        'mihomo-cache',
        'lima-cache',
        'vm-disk',
      ];
      for (const id of allCategoryIds) {
        expect(StorageCategoryIdSchema.parse(id)).toBe(id);
      }
      expect(StorageCategoryIdSchema.safeParse('unknown-cache').success).toBe(false);

      const categoryEntry: StorageCategoryEntry = StorageCategoryEntrySchema.parse({
        id: 'vm-disk',
        label: 'Lima VM Sparse Disk',
        available: true,
        allocatedBytes: 2_147_483_648,
        logicalBytes: 21_474_836_480,
        reclaimableBytes: 536_870_912,
        prunable: true,
        statusNote: 'Sparse qcow2/raw difference detected',
      });
      expect(categoryEntry.prunable).toBe(true);

      const report: StorageDiagnosticsReport = StorageDiagnosticsReportSchema.parse({
        collectedAt: new Date().toISOString(),
        platform: 'darwin',
        arch: 'arm64',
        vmStatus: 'running',
        guestRootUsedBytes: 1_500_000_000,
        guestRootTotalBytes: 20_000_000_000,
        totalAllocatedBytes: 3_000_000_000,
        totalLogicalBytes: 22_000_000_000,
        totalReclaimableBytes: 800_000_000,
        categories: [categoryEntry],
      });
      expect(report.categories).toHaveLength(1);

      // Negative byte values must fail closed
      expect(
        StorageCategoryEntrySchema.safeParse({
          ...categoryEntry,
          allocatedBytes: -1,
        }).success,
      ).toBe(false);

      const defaultPruneInput: PruneCachesInput = PruneCachesInputSchema.parse({});
      expect(defaultPruneInput).toEqual({
        limaDownloadCache: true,
        guestVmCaches: true,
        electronHttpCache: true,
        mihomoAndScratchCache: true,
      });

      const selectivePruneInput = PruneCachesInputSchema.parse({
        guestVmCaches: false,
        electronHttpCache: false,
      });
      expect(selectivePruneInput.limaDownloadCache).toBe(true);
      expect(selectivePruneInput.guestVmCaches).toBe(false);
      expect(selectivePruneInput.electronHttpCache).toBe(false);
      expect(selectivePruneInput.mihomoAndScratchCache).toBe(true);

      const pruneResult: PruneCachesResult = PruneCachesResultSchema.parse({
        prunedAt: new Date().toISOString(),
        reclaimedAllocatedBytes: 512_000_000,
        reclaimedLogicalBytes: 512_000_000,
        steps: [
          {
            id: 'lima-cache',
            status: 'pruned',
            reclaimedBytes: 512_000_000,
            detail: 'Removed cached cloud image tarballs',
          },
          {
            id: 'guest-vm',
            status: 'skipped',
            reclaimedBytes: 0,
            detail: 'VM stopped',
          },
        ],
        diagnostics: report,
      });
      expect(pruneResult.steps).toHaveLength(2);

      // Bridge API contract type check
      type BridgeStorageCheck = Pick<
        ClaudeDeckBridgeApi,
        'getStorageDiagnostics' | 'pruneCaches'
      >;
      const typeCheckFn = (api: BridgeStorageCheck) => api;
      expect(typeof typeCheckFn).toBe('function');
    });

    it('resolves effective display scale accurately and allows nullable display reset on UpdateProfileInputSchema', () => {
      // Custom-configured display honors explicit pixelRatio even when screenWidth >= 2000
      expect(
        resolveEffectiveDisplayScale({
          screenWidth: 2560,
          pixelRatio: 1,
          customConfigured: true,
        }),
      ).toBe(1);
      expect(
        resolveEffectiveDisplayScale({
          screenWidth: 3840,
          pixelRatio: 1,
          customConfigured: true,
        }),
      ).toBe(1);
      expect(
        resolveEffectiveDisplayScale({
          screenWidth: 1920,
          pixelRatio: 2,
          customConfigured: true,
        }),
      ).toBe(2);

      // Automatic / legacy preset display upgrades >= 2000px width or pixelRatio >= 2 to 2x
      expect(resolveEffectiveDisplayScale({ screenWidth: 1920, pixelRatio: 1 })).toBe(1);
      expect(resolveEffectiveDisplayScale({ screenWidth: 1920, pixelRatio: 2 })).toBe(2);
      expect(resolveEffectiveDisplayScale({ screenWidth: 2560, pixelRatio: 1 })).toBe(2);
      expect(
        resolveEffectiveDisplayScale({
          screenWidth: 2000,
          pixelRatio: 1,
          customConfigured: false,
        }),
      ).toBe(2);

      const profileId = crypto.randomUUID();
      expect(
        UpdateProfileInputSchema.parse({
          id: profileId,
          display: null,
        }).display,
      ).toBeNull();
      expect(
        UpdateProfileInputSchema.parse({
          id: profileId,
        }).display,
      ).toBeUndefined();
      expect(
        UpdateProfileInputSchema.parse({
          id: profileId,
          display: { screenWidth: 2560, screenHeight: 1440, pixelRatio: 1 },
        }).display,
      ).toEqual({ screenWidth: 2560, screenHeight: 1440, pixelRatio: 1 });
    });
  });

  describe('v0.1.5 Translation & Host-Terminal schemas, IPC contracts, and security hardening', () => {
    it('exposes all 73 unique IPC_CHANNELS and validates translation, host-terminal, VNC drop, and Lima onboarding schemas', () => {
      const channelKeys = Object.keys(IPC_CHANNELS);
      const channelValues = Object.values(IPC_CHANNELS);
      expect(channelKeys).toHaveLength(73);
      expect(new Set(channelValues).size).toBe(73);

      expect(IPC_CHANNELS.RUNTIME_OPEN_HOST_TERMINAL).toBe(
        'claudedeck:runtime:open-host-terminal',
      );
      expect(IPC_CHANNELS.RUNTIME_DROP_VNC_FILES).toBe('claudedeck:runtime:drop-vnc-files');
      expect(IPC_CHANNELS.RUNTIME_LIMA_INSTALL_INFO).toBe('claudedeck:runtime:lima-install-info');
      expect(IPC_CHANNELS.RUNTIME_INSTALL_LIMA).toBe('claudedeck:runtime:install-lima');
      expect(IPC_CHANNELS.RUNTIME_PREPARE_BASE_VM).toBe('claudedeck:runtime:prepare-base-vm');
      expect(IPC_CHANNELS.TRANSLATION_GET_STATE).toBe('claudedeck:translation:get-state');
      expect(IPC_CHANNELS.TRANSLATION_UPDATE_SETTINGS).toBe(
        'claudedeck:translation:update-settings',
      );
      expect(IPC_CHANNELS.TRANSLATION_TRANSLATE_TEXT).toBe(
        'claudedeck:translation:translate-text',
      );
      expect(IPC_CHANNELS.TRANSLATION_GET_STREAM).toBe('claudedeck:translation:get-stream');
      expect(IPC_CHANNELS.TRANSLATION_CLEAR_STREAM).toBe('claudedeck:translation:clear-stream');
      expect(IPC_CHANNELS.TRANSLATION_CONTROL_VNC).toBe('claudedeck:translation:control-vnc');

      const surfaces: TranslationSurface[] = ['vnc', 'isolated-web', 'claude-code', 'manual'];
      for (const s of surfaces) {
        expect(TranslationSurfaceSchema.parse(s)).toBe(s);
      }
      expect(TranslationSurfaceSchema.safeParse('unknown-surface').success).toBe(false);

      const directions: TranslationDirection[] = ['input', 'output'];
      for (const d of directions) {
        expect(TranslationDirectionSchema.parse(d)).toBe(d);
      }
      expect(TranslationDirectionSchema.safeParse('bidirectional').success).toBe(false);

      const customChannel: CustomTranslationChannel = CustomTranslationChannelSchema.parse({
        id: 'custom-llm-1',
        name: 'Custom OpenAI-Compatible Endpoint',
        apiHost: 'https://llm.example.com/v1',
        model: 'gpt-4o-mini',
      });
      expect(customChannel.hasApiKey).toBe(false);
      expect(
        CustomTranslationChannelSchema.safeParse({
          id: 'bad-url',
          name: 'Bad Host',
          apiHost: 'not-a-valid-url',
          model: 'm1',
        }).success,
      ).toBe(false);

      const defaultSettings: TranslationSettings = TranslationSettingsSchema.parse({});
      expect(defaultSettings).toEqual({
        enabled: true,
        inputEnabled: true,
        outputEnabled: true,
        engine: 'google',
        autoSendAfterTranslate: false,
        isolatedSidePanelOpen: true,
        allowLocalOllama: true,
        deepseekApiHost: 'https://api.deepseek.com',
        deepseekModel: 'deepseek-chat',
        deepseekCustomPrompt: '',
        ollamaApiHost: 'http://127.0.0.1:11434/v1',
        ollamaModel: 'qwen2.5:7b',
        deeplApiHost: '',
        azureRegion: '',
        azureMonthlyCharLimit: 1_800_000,
        dailyUsageEnabled: true,
        dailyCharLimit: 200_000,
        dailyTokenLimit: 100_000,
        glossaryText: '',
        customChannels: [],
        externalCorePath: null,
      });

      expect(
        TranslationSettingsSchema.safeParse({ azureMonthlyCharLimit: 999 }).success,
      ).toBe(false);
      expect(
        TranslationSettingsSchema.safeParse({
          customChannels: Array.from({ length: 17 }, (_, idx) => ({
            id: `ch-${idx}`,
            name: `Channel ${idx}`,
            apiHost: 'https://api.example.com/v1',
            model: 'm1',
          })),
        }).success,
      ).toBe(false);

      // Partial update preserves undefined for omitted keys while accepting secret fields
      const emptyPatch: UpdateTranslationSettingsInput =
        UpdateTranslationSettingsInputSchema.parse({});
      expect(emptyPatch).toEqual({});

      const richPatch: UpdateTranslationSettingsInput = UpdateTranslationSettingsInputSchema.parse({
        engine: 'deepseek',
        autoSendAfterTranslate: true,
        deepseekApiKey: 'sk-test-redacted',
        deeplApiKey: null,
        customChannelApiKeys: {
          'custom-llm-1': 'sk-custom-key',
          'custom-llm-2': null,
        },
      });
      expect(richPatch.engine).toBe('deepseek');
      expect(richPatch.enabled).toBeUndefined();
      expect(richPatch.deepseekApiKey).toBe('sk-test-redacted');
      expect(richPatch.deeplApiKey).toBeNull();
      expect(richPatch.customChannelApiKeys?.['custom-llm-2']).toBeNull();

      const nowIso = new Date().toISOString();
      const usage: TranslationUsageSnapshot = TranslationUsageSnapshotSchema.parse({
        dailyAi: { date: '2026-12-06', characters: 4200, tokens: 1350 },
        monthlyAzure: { month: '2026-12', characters: 25_000 },
      });
      expect(
        TranslationUsageSnapshotSchema.safeParse({
          dailyAi: { date: '2026-12-06', characters: -1, tokens: 0 },
          monthlyAzure: { month: '2026-12', characters: 0 },
        }).success,
      ).toBe(false);

      const stateSnapshot: TranslationStateSnapshot = TranslationStateSnapshotSchema.parse({
        settings: { ...defaultSettings, customChannels: [customChannel] },
        secretPresence: {
          hasDeepseekApiKey: true,
          hasDeeplApiKey: false,
          hasAzureApiKey: false,
          hasOllamaApiKey: false,
        },
        coreInfo: {
          source: 'bundled-fallback',
          displayPath: 'builtin://translation-core',
          loadedAt: nowIso,
        },
        usage,
      });
      expect(stateSnapshot.coreInfo.source).toBe('bundled-fallback');

      const profileId = crypto.randomUUID();
      const translateInput: TranslateTextInput = TranslateTextInputSchema.parse({
        profileId,
        text: '你好，请检查类型定义',
        direction: 'input',
      });
      expect(translateInput.surface).toBe('manual');
      expect(
        TranslateTextInputSchema.safeParse({
          profileId,
          text: 'x'.repeat(64 * 1024 + 1),
          direction: 'input',
        }).success,
      ).toBe(false);

      const translateResult: TranslateTextResult = TranslateTextResultSchema.parse({
        text: 'Hello, please check the type definitions',
        originalText: '你好，请检查类型定义',
        translated: true,
        skipped: false,
        protectedCount: 2,
        engine: 'google',
        direction: 'input',
      });
      expect(translateResult.warnings).toEqual([]);

      const block: TranslatedStreamBlock = TranslatedStreamBlockSchema.parse({
        id: 'blk-1',
        profileId,
        surface: 'claude-code',
        direction: 'output',
        originalText: 'Build succeeded with zero warnings.',
        translatedText: '构建成功，零警告。',
        engine: 'deepseek',
        status: 'done',
        updatedAt: nowIso,
      });
      expect(block.error).toBeNull();

      const streamSnapshot: ProfileTranslationStreamSnapshot =
        ProfileTranslationStreamSnapshotSchema.parse({
          profileId,
          blocks: [block],
          updatedAt: nowIso,
        });
      expect(streamSnapshot.blocks).toHaveLength(1);

      const termRes: OpenHostTerminalResult = OpenHostTerminalResultSchema.parse({
        profileId,
        launched: true,
        launcherPath: '/tmp/claudedeck-launchers/open-shell.command',
        commandPreview: 'limactl shell claudedeck-vm -- su - devuser1',
      });
      expect(termRes.launched).toBe(true);

      type BridgeV015Contract = Pick<
        ClaudeDeckBridgeApi,
        | 'openHostTerminal'
        | 'getTranslationState'
        | 'updateTranslationSettings'
        | 'translateText'
        | 'getProfileTranslationStream'
        | 'clearProfileTranslationStream'
      >;
      const verifyBridgeContract = (api: BridgeV015Contract): BridgeV015Contract => api;
      expect(typeof verifyBridgeContract).toBe('function');
    });

    it('enforces 198.18.0.0/15 FakeIP/benchmark blocking and rejects loopback VNC ports 5900..6500 while preserving 41000..60999', () => {
      // Full 198.18.0.0/15 range (198.18.* and 198.19.*) + IPv6 mapped / NAT64 / 6to4 / obfuscated forms
      expect(isForbiddenPrivateIp('198.17.255.255')).toBe(false);
      expect(isForbiddenPrivateIp('198.18.0.0')).toBe(true);
      expect(isForbiddenPrivateIp('198.18.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('198.18.255.255')).toBe(true);
      expect(isForbiddenPrivateIp('198.19.0.0')).toBe(true);
      expect(isForbiddenPrivateIp('198.19.128.42')).toBe(true);
      expect(isForbiddenPrivateIp('198.19.255.255')).toBe(true);
      expect(isForbiddenPrivateIp('198.20.0.0')).toBe(false);

      expect(isForbiddenPrivateIp('::ffff:198.18.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('::ffff:198.19.255.254')).toBe(true);
      expect(isForbiddenPrivateIp('64:ff9b::198.19.0.1')).toBe(true);
      expect(isForbiddenPrivateIp('2002:c612:0001::1')).toBe(true);
      expect(isForbiddenPrivateIp('2002:c613:ffff::1')).toBe(true);
      expect(isForbiddenPrivateIp('0xc6120001')).toBe(true);
      expect(isForbiddenPrivateIp('198.19.1')).toBe(true);
      expect(isPrivateOrLocalHostname('198.19.10.20')).toBe(true);

      // Loopback VNC port range 5900..6500 blocked across IPv4/IPv6/localhost
      for (const vncPort of [5900, 5901, 6080, 6224, 6500]) {
        expect(isSelfReferentialProxyLoopback('127.0.0.1', vncPort)).toBe(true);
        expect(isSelfReferentialProxyLoopback('localhost', vncPort)).toBe(true);
        expect(isSelfReferentialProxyLoopback('[::1]', vncPort)).toBe(true);
        expect(isSelfReferentialProxyLoopback('0.0.0.0', vncPort)).toBe(true);
        expect(isSelfReferentialProxyLoopback('::ffff:127.0.0.1', vncPort)).toBe(true);
      }
      expect(parseAutoProxyLine('127.0.0.1:5900:u:p').status).toBe('invalid');
      expect(parseAutoProxyLine('[::1]:6500:u:p').status).toBe('invalid');

      // Adjacent ports and ephemeral mock proxy ports 41000..60999 remain allowed on loopback
      expect(isSelfReferentialProxyLoopback('127.0.0.1', 5899)).toBe(false);
      expect(isSelfReferentialProxyLoopback('127.0.0.1', 6501)).toBe(false);
      for (const ephemeralPort of [41000, 49152, 55123, 60999]) {
        expect(isSelfReferentialProxyLoopback('127.0.0.1', ephemeralPort)).toBe(false);
        expect(isSelfReferentialProxyLoopback('localhost', ephemeralPort)).toBe(false);
        expect(isSelfReferentialProxyLoopback('[::1]', ephemeralPort)).toBe(false);
      }

      // Non-loopback remote proxies on port 5900..6500 remain allowed
      expect(isSelfReferentialProxyLoopback('198.51.100.10', 5900)).toBe(false);
      expect(isSelfReferentialProxyLoopback('proxy.example.com', 6500)).toBe(false);
    });

    it('detects hidden upstream server:port correlation across distinct proxyTargetIds and flags missing/deleted nodes or chains', () => {
      const nowIso = new Date().toISOString();
      const makeAuditSimpleProfile = (
        seed: number,
        proxyMode: 'node' | 'chain',
        targetId: string,
      ): Profile =>
        ProfileSchema.parse({
          id: crypto.randomUUID(),
          name: `Upstream-Profile-${seed}`,
          group: 'Default',
          tags: [],
          notes: '',
          accentColor: '#6366f1',
          runtimeMode: 'local-container',
          fingerprint: {
            hostname: `up-node-${seed}x`,
            machineId: ((seed + 30) & 0xff).toString(16).padStart(2, '0').repeat(16),
            hardwareUuid: crypto.randomUUID(),
            macAddress: `02:7c:9c:30:${((seed + 1) & 0xff).toString(16).padStart(2, '0')}:01`,
            gatewayMacAddress: `02:7c:9c:30:${((seed + 1) & 0xff).toString(16).padStart(2, '0')}:02`,
            smbios: {
              vendor: 'Lenovo',
              productModel: 'ThinkPad T14 Gen 4',
              systemSerial: `UPS${String(seed).padStart(7, '0')}AA`,
              boardSerial: `UPB${String(seed).padStart(7, '0')}BB`,
              chassisSerial: `UPC${String(seed).padStart(7, '0')}CC`,
            },
            guestUsers: {
              workspaceUser: `updev${seed}`,
              workspaceHome: `/home/updev${seed}`,
              browserUser: `upweb${seed}`,
              browserHome: `/home/upweb${seed}`,
            },
            audioDevice: {
              vendor: 'Focusrite',
              model: 'Scarlett 2i2',
              sinkName: `usb_up_sink_${String(seed).padStart(4, '0')}`,
              description: 'Focusrite Scarlett 2i2 USB Audio',
            },
            display: {
              screenWidth: 1920,
              screenHeight: 1080,
              windowWidth: 1440,
              windowHeight: 900,
              pixelRatio: 1,
            },
            browserPolicy: {
              webgl: 'native',
              canvas: 'native',
              graphicsBackend: 'auto',
              extensionName: `UpExt${seed}`,
              extensionId: String.fromCharCode('a'.charCodeAt(0) + (seed % 16)).repeat(32),
            },
            createdAt: nowIso,
            rotatedAt: nowIso,
          },
          geo: {
            timezoneMode: 'auto-from-proxy',
            localeMode: 'en_US',
            resolvedExitIp: `198.51.100.${100 + seed}`,
            resolvedCountryCode: 'US',
            resolvedCity: 'Seattle',
            resolvedAsn: 'AS13335',
            resolvedTimezone: 'America/Los_Angeles',
            resolvedLocale: 'en_US.UTF-8',
            resolvedBrowserLang: 'en-US',
            lastVerifiedAt: nowIso,
          },
          proxy: {
            mode: proxyMode,
            targetId,
            expectedCountryCode: 'US',
            dedicatedMixedPort: 24500 + seed,
            dedicatedDnsPort: 34500 + seed,
          },
          authorizedMounts: [],
          remoteVps: null,
          claudeAccount: {},
          status: 'stopped',
          lastError: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

      const makeNode = (id: string, server: string, port: number): ProxyNode =>
        ProxyNodeSchema.parse({
          id,
          name: id,
          sourceId: 'src-audit',
          protocol: 'socks5',
          server,
          port,
          outboundConfig: {},
        });

      const nodeRelay = makeNode('node-relay', '198.51.100.1', 1080);
      const nodeExitA = makeNode('node-exit-a', 'Edge.Proxy.Example.', 8443);
      const nodeExitADup = makeNode('node-exit-a-dup', 'edge.proxy.example', 8443);
      const nodeExitV6Short = makeNode('node-v6-short', '[2001:db8::9]', 443);
      const nodeExitV6Full = makeNode('node-v6-full', '2001:0db8:0:0:0:0:0:9', 443);
      const nodeClean = makeNode('node-clean', '203.0.113.77', 443);

      const chainViaDupExit: ProxyChain = ProxyChainSchema.parse({
        id: 'chain-via-dup',
        name: 'Relay -> Dup Exit',
        hopNodeIds: ['node-relay', 'node-exit-a-dup'],
      });
      const chainClean: ProxyChain = ProxyChainSchema.parse({
        id: 'chain-clean',
        name: 'Relay -> Clean Exit',
        hopNodeIds: ['node-relay', 'node-clean'],
      });
      const chainBrokenHop: ProxyChain = ProxyChainSchema.parse({
        id: 'chain-broken-hop',
        name: 'Broken Hop Chain',
        hopNodeIds: ['node-relay', 'deleted-hop-node'],
      });

      // 1. Clean fleet with proxyNodes + proxyChains scores 100%
      const cleanP1 = makeAuditSimpleProfile(1, 'node', 'node-exit-a');
      const cleanP2 = makeAuditSimpleProfile(2, 'chain', 'chain-clean');
      const cleanAudit = runFleetIsolationAudit([cleanP1, cleanP2], {
        proxyNodes: [nodeRelay, nodeExitA, nodeClean],
        proxyChains: [chainClean],
      });
      expect(cleanAudit.scorePercent).toBe(100);
      expect(cleanAudit.findings).toEqual([]);

      // 2. Hidden upstream correlation across node vs chain and expanded vs compressed IPv6
      const corrNodeP = makeAuditSimpleProfile(3, 'node', 'node-exit-a');
      const corrChainP = makeAuditSimpleProfile(4, 'chain', 'chain-via-dup');
      const corrV6A = makeAuditSimpleProfile(5, 'node', 'node-v6-short');
      const corrV6B = makeAuditSimpleProfile(6, 'node', 'node-v6-full');

      const corrAudit = runFleetIsolationAudit([corrNodeP, corrChainP, corrV6A, corrV6B], {
        proxyNodes: [nodeRelay, nodeExitA, nodeExitADup, nodeExitV6Short, nodeExitV6Full],
        proxyChains: [chainViaDupExit],
      });
      const upstreamFindings = corrAudit.findings.filter((f) =>
        f.id.startsWith('collision-proxy-upstream-'),
      );
      expect(upstreamFindings).toHaveLength(2);
      expect(upstreamFindings.every((f) => f.severity === 'warning')).toBe(true);
      expect(upstreamFindings.every((f) => f.category === 'proxy-binding')).toBe(true);
      expect(upstreamFindings[0]!.profileIds).toEqual([corrNodeP.id, corrChainP.id]);
      expect(upstreamFindings[0]!.summary).toContain('edge.proxy.example:8443');
      expect(upstreamFindings[1]!.profileIds).toEqual([corrV6A.id, corrV6B.id]);

      // 3. Missing/deleted node, missing/deleted chain, and chain with missing hop node
      const missingNodeP = makeAuditSimpleProfile(7, 'node', 'deleted-node-99');
      const missingChainP = makeAuditSimpleProfile(8, 'chain', 'deleted-chain-99');
      const brokenHopChainP = makeAuditSimpleProfile(9, 'chain', 'chain-broken-hop');

      const danglingAudit = runFleetIsolationAudit(
        [missingNodeP, missingChainP, brokenHopChainP],
        {
          proxyNodes: [nodeRelay],
          proxyChains: [chainBrokenHop],
        },
      );
      expect(
        danglingAudit.findings.find((f) => f.id === `proxy-missing-target-${missingNodeP.id}`),
      ).toMatchObject({
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: [missingNodeP.id],
      });
      expect(
        danglingAudit.findings.find((f) => f.id === `proxy-missing-target-${missingChainP.id}`),
      ).toMatchObject({
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: [missingChainP.id],
      });
      const brokenHopFinding = danglingAudit.findings.find(
        (f) => f.id === `proxy-missing-target-${brokenHopChainP.id}`,
      );
      expect(brokenHopFinding).toMatchObject({
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: [brokenHopChainP.id],
      });
      expect(brokenHopFinding?.summary).toContain('deleted-hop-node');
    });

    it('redacts Windows device prefixes, UNC paths, mixed slashes, %20 spaces, and ~/ variants without corrupting sibling prefixes', () => {
      // Extended-length \\?\ Windows path + mixed forward/backslash + %20 encoded spaces
      const extWinDetail = redactMountErrorDetail(
        "EACCES: stat '\\\\?\\c:\\users\\alice corp\\secret_repo\\keys' and file:///C:/Users/Alice%20Corp/Secret_Repo in c:/users/alice corp/",
        'C:/Users/Alice Corp/Secret_Repo',
        '/workspace/projects/corp-repo',
        'C:\\Users\\Alice Corp\\',
      );
      expect(extWinDetail).toBe(
        "EACCES: stat '/workspace/projects/corp-repo\\keys' and file:///workspace/projects/corp-repo in /workspace/projects/corp-repo/",
      );
      expect(extWinDetail.toLowerCase()).not.toContain('alice');
      expect(extWinDetail.toLowerCase()).not.toContain('secret_repo');

      // Windows UNC path redaction across \\ and //
      const uncDetail = redactMountErrorDetail(
        'Denied at \\\\corp-fs\\homes\\alice.ops\\vault and //CORP-FS/HOMES/ALICE.OPS',
        '\\\\corp-fs\\homes\\Alice.Ops\\Vault',
        '/workspace/projects/unc-vault',
        '\\\\corp-fs\\homes\\Alice.Ops',
      );
      expect(uncDetail).toBe(
        'Denied at /workspace/projects/unc-vault and /workspace/projects/unc-vault',
      );
      expect(uncDetail.toLowerCase()).not.toContain('corp-fs');
      expect(uncDetail.toLowerCase()).not.toContain('alice.ops');

      // Tilde ~/ mountHostPath + mixed-slash POSIX error message
      const tildeDetail = redactMountErrorDetail(
        'Cannot open \\home\\alice_dev/private_notes\\.env under /HOME/ALICE_DEV',
        '~/private_notes',
        '/workspace/projects/notes',
        '/home/Alice_Dev',
      );
      expect(tildeDetail).toBe(
        'Cannot open /workspace/projects/notes\\.env under /workspace/projects/notes',
      );
      expect(tildeDetail.toLowerCase()).not.toContain('alice_dev');
      expect(tildeDetail.toLowerCase()).not.toContain('private_notes');

      // Short homeDir prefix must NOT corrupt longer sibling username (C:\Users\Al vs C:\Users\Alice)
      const boundaryDetail = redactMountErrorDetail(
        'Blocked C:\\Users\\Al\\secret while keeping C:\\Users\\Alice\\other intact',
        'C:\\Users\\Al\\secret',
        '/workspace/projects/al-proj',
        'C:\\Users\\Al',
      );
      expect(boundaryDetail).toContain('/workspace/projects/al-proj');
      expect(boundaryDetail).toContain('C:\\Users\\Alice\\other');
      expect(boundaryDetail).not.toContain('al-projice');
    });

    it('validates Lima onboarding schemas and usePinnedOfficialRelease option', () => {
      expect(
        InstallMihomoInputSchema.parse({ usePinnedOfficialRelease: true }),
      ).toEqual({ usePinnedOfficialRelease: true });

      const limaInfo = LimaInstallInfoSchema.parse({
        installed: false,
        binaryPath: null,
        managedInstallSupported: true,
        platform: 'darwin',
        arch: 'arm64',
        pinnedVersion: 'v2.3.0',
        recommendedAssetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
        recommendedReleaseUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
        targetInstallDir: '/tmp/claude-vm/lima',
        brewCommand: 'brew install lima',
        baseVmName: 'claudedeck-base',
        baseVmStatus: 'not-created',
      });
      expect(limaInfo.baseVmStatus).toBe('not-created');

      expect(InstallLimaInputSchema.parse({ usePinnedOfficialRelease: true })).toEqual({
        usePinnedOfficialRelease: true,
      });
      expect(InstallLimaInputSchema.safeParse({ expectedSha256: 'bad' }).success).toBe(false);

      const limaRes = LimaInstallResultSchema.parse({
        installed: true,
        binaryPath: '/tmp/claude-vm/lima/bin/limactl',
        installRootDir: '/tmp/claude-vm/lima',
        version: 'v2.3.0',
        sha256: 'b'.repeat(64),
        bytesWritten: 34_628_480,
        installedAt: new Date().toISOString(),
      });
      expect(limaRes.installed).toBe(true);

      expect(PrepareBaseVmInputSchema.parse({})).toEqual({ installGuestPackages: true });
      const vmRes = PrepareBaseVmResultSchema.parse({
        ready: true,
        vmName: 'claudedeck-base',
        vmStatus: 'running',
        guestPackagesReady: true,
        preparedAt: new Date().toISOString(),
        detail: 'Debian 13 base VM ready.',
      });
      expect(vmRes.ready).toBe(true);
    });

    it('validates v0.2.0 / v0.3.0 73-channel IPC lockstep and evolution schemas across all tracks + embedded browser & guest PTY', () => {
      const channelValues = Object.values(IPC_CHANNELS);
      expect(channelValues).toHaveLength(73);
      expect(new Set(channelValues).size).toBe(73);

      expect(EgressLockModeSchema.parse('strict-asn-tz')).toBe('strict-asn-tz');
      expect(OsPersonaSchema.parse('linux')).toBe('linux');
      expect(AccountTelemetrySourceSchema.parse('cdp-headers')).toBe('cdp-headers');

      const quota = SubscriptionQuotaInfoSchema.parse({
        uploadBytes: 1024,
        downloadBytes: 2048,
        totalBytes: 10_000_000,
        expireAt: '2027-01-01T00:00:00.000Z',
      });
      expect(quota.totalBytes).toBe(10_000_000);

      const src = ProxySourceSchema.parse({
        id: 'src-1',
        name: 'Airport Sub',
        kind: 'subscription-url',
        nodeCount: 12,
        updatedAt: new Date().toISOString(),
      });
      expect(src.autoRefreshMinutes).toBe(0);
      expect(src.subscriptionQuota).toBeNull();

      expect(
        UpdateProxySourceInputSchema.parse({
          sourceId: 'src-1',
          autoRefreshMinutes: 360,
        }),
      ).toEqual({ sourceId: 'src-1', autoRefreshMinutes: 360 });

      const handoff = HandoffAccountSessionInputSchema.parse({
        sourceProfileId: '11111111-1111-4111-8111-111111111111',
      });
      expect(handoff.copyAuthorizedMounts).toBe(true);
      expect(handoff.launchTargetSurface).toBe('isolated-web');

      const listFiles = ListGuestFilesInputSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
      });
      expect(listFiles.root).toBe('downloads');

      const pullFile = PullGuestFileInputSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        relativePath: 'report.pdf',
      });
      expect(pullFile.revealInFolder).toBe(true);

      const pkgInfo = GuestPackageInfoResultSchema.parse({
        vmStatus: 'running',
        claudeDesktopInstalledVersion: '0.9.1',
        claudeCodeInstalledVersion: '1.0.24',
        claudeCodeLatestVersion: '1.0.25',
        proxyRouted: true,
        checkedAt: new Date().toISOString(),
      });
      expect(pkgInfo.proxyRouted).toBe(true);

      expect(
        UpgradeGuestPackagesInputSchema.parse({
          proxyProfileId: '11111111-1111-4111-8111-111111111111',
        }).upgradeClaudeCode,
      ).toBe(true);

      const snapCreate = ManageProfileSnapshotsInputSchema.parse({
        action: 'create',
        profileId: '11111111-1111-4111-8111-111111111111',
      });
      expect(snapCreate.action).toBe('create');

      const vpsProbe = ProvisionRemoteVpsInputSchema.parse({
        action: 'probe-host-key',
        host: '203.0.113.10',
      });
      expect(vpsProbe.sshPort).toBe(22);

      const exportHist = ExportTranslationHistoryInputSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
      });
      expect(exportHist.format).toBe('markdown');

      expect(CheckAppUpdatesInputSchema.parse({}).forceRefresh).toBe(false);
      const appStatus = AppUpdateStatusSchema.parse({
        currentVersion: '0.1.7',
        latestVersion: '0.2.0',
        updateAvailable: true,
        platform: 'darwin',
        arch: 'arm64',
        assetName: 'Claude-VM-0.2.0-macOS-arm64.dmg',
        assetDownloadUrl:
          'https://github.com/miaoyofun/claude-vm/releases/download/v0.2.0/Claude-VM-0.2.0-macOS-arm64.dmg',
        expectedSha256: 'a'.repeat(64),
        releaseNotes: 'v0.2.0 release',
        releaseHtmlUrl: 'https://github.com/miaoyofun/claude-vm/releases/tag/v0.2.0',
        canAutoInstall: true,
        checkedAt: new Date().toISOString(),
      });
      expect(appStatus.updateAvailable).toBe(true);

      const installUpdate = InstallAppUpdateResultSchema.parse({
        ok: true,
        installedVersion: '0.2.0',
        assetName: 'Claude-VM-0.2.0-macOS-arm64.dmg',
        sha256: 'a'.repeat(64),
        bytesDownloaded: 100_000_000,
        installMethod: 'macos-dmg-app-swap',
        relaunchScheduled: false,
        detail: 'Updated /Applications/Claude-VM.app',
        installedAt: new Date().toISOString(),
      });
      expect(installUpdate.ok).toBe(true);

      expect(ManageEgressWatchdogInputSchema.parse({}).action).toBe('status');
      const wdState = EgressWatchdogStateSchema.parse({
        running: true,
        monitoredProfileIds: ['11111111-1111-4111-8111-111111111111'],
        lastSweepAt: new Date().toISOString(),
        totalSweeps: 4,
        totalSeveredCount: 0,
        alerts: [],
      });
      expect(wdState.running).toBe(true);

      expect(WorkbenchViewIdSchema.parse('browser')).toBe('browser');
      const openTab = ManageEmbeddedBrowserInputSchema.parse({
        action: 'open-tab',
        profileId: '11111111-1111-4111-8111-111111111111',
        url: 'https://claude.ai/login',
        fromGuestRedirect: true,
        redirectSource: 'claude-desktop',
      });
      expect(openTab.action).toBe('open-tab');

      const browserSnap = EmbeddedBrowserStateSnapshotSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        partition: 'persist:claudedeck-p-11111111-1111-4111-8111-111111111111',
        proxyPort: 24100,
        appliedTz: 'America/Los_Angeles',
        appliedLocale: 'en-US',
        cdpOverridesApplied: true,
        activeTabId: 'tab-1',
        unreadRedirectCount: 1,
        viewportVisible: true,
        tabs: [
          {
            tabId: 'tab-1',
            url: 'https://claude.ai/login',
            title: 'Sign in to Claude',
            isLoading: false,
            canGoBack: false,
            canGoForward: false,
            unreadRedirect: true,
            redirectSource: 'claude-desktop',
            createdAt: new Date().toISOString(),
          },
        ],
      });
      expect(browserSnap.unreadRedirectCount).toBe(1);

      const navEv = WorkbenchNavigationEventSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        targetView: 'claude-desktop',
        reason: 'oauth-callback-complete',
        source: 'claude-protocol',
        timestamp: new Date().toISOString(),
      });
      expect(navEv.targetView).toBe('claude-desktop');

      const termOpen = ManageGuestTerminalInputSchema.parse({
        action: 'open',
        profileId: '11111111-1111-4111-8111-111111111111',
      });
      expect(termOpen.action).toBe('open');
      if (termOpen.action === 'open') {
        expect(termOpen.cols).toBe(100);
        expect(termOpen.rows).toBe(28);
      }

      const termSnap = GuestTerminalSessionSnapshotSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        sessionId: 'pty-1',
        running: true,
        cols: 100,
        rows: 28,
        workspaceUser: 'dev_ws',
      });
      expect(termSnap.running).toBe(true);

      const termOut = GuestTerminalOutputEventSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        sessionId: 'pty-1',
        kind: 'data',
        data: 'claude> ',
      });
      expect(termOut.kind).toBe('data');
    });
  });

  describe('v0.3.0 Phase 1 schemas, 73-channel IPC contracts & advisory fleet audit', () => {
    function makeV030Profile(seed: number, overrides?: {
      partitionEpoch?: number;
      ispOrg?: string | null;
      ipClass?: 'residential-isp' | 'mobile' | 'business' | 'datacenter-hosting' | 'proxy-vpn' | 'unknown';
      reputationRisk?: 'low' | 'medium' | 'high';
      serviceMatrix?: {
        checkedAt: string;
        claudeWeb: { status: 'ok' | 'challenged' | 'tls-blocked' | 'http-blocked' | 'timeout' | 'skipped'; httpStatus?: number | null; latencyMs?: number | null; detail?: string | null };
        anthropicApi: { status: 'ok' | 'challenged' | 'tls-blocked' | 'http-blocked' | 'timeout' | 'skipped'; httpStatus?: number | null; latencyMs?: number | null; detail?: string | null };
        googleOauth: { status: 'ok' | 'challenged' | 'tls-blocked' | 'http-blocked' | 'timeout' | 'skipped'; httpStatus?: number | null; latencyMs?: number | null; detail?: string | null };
        stripeCheckout: { status: 'ok' | 'challenged' | 'tls-blocked' | 'http-blocked' | 'timeout' | 'skipped'; httpStatus?: number | null; latencyMs?: number | null; detail?: string | null };
        cloudflareTurnstile: { status: 'ok' | 'challenged' | 'tls-blocked' | 'http-blocked' | 'timeout' | 'skipped'; httpStatus?: number | null; latencyMs?: number | null; detail?: string | null };
      } | null;
      domainExitOverrides?: Array<{
        id: string;
        label: string;
        domainSuffixes: string[];
        targetMode: 'node' | 'chain';
        targetId: string;
        enabled?: boolean;
      }>;
    }): Profile {
      const nowIso = new Date().toISOString();
      const hex2 = (n: number) => (n & 0xff).toString(16).padStart(2, '0');
      const alphaChar = String.fromCharCode('a'.charCodeAt(0) + (seed % 16));
      return ProfileSchema.parse({
        id: crypto.randomUUID(),
        name: `V030-Profile-${seed}`,
        group: 'Default',
        tags: ['v030'],
        notes: '',
        accentColor: '#6366f1',
        runtimeMode: 'local-vm',
        ...(overrides?.partitionEpoch !== undefined
          ? { partitionEpoch: overrides.partitionEpoch }
          : {}),
        fingerprint: {
          hostname: `v3-node-${seed}a`,
          machineId: hex2(seed + 70).repeat(16),
          hardwareUuid: crypto.randomUUID(),
          macAddress: `02:8d:9c:40:${hex2(seed)}:01`,
          gatewayMacAddress: `02:8d:9c:40:${hex2(seed)}:02`,
          smbios: {
            vendor: 'Lenovo',
            productModel: 'ThinkPad T14 Gen 4',
            systemSerial: `V3S${String(seed).padStart(7, '0')}AA`,
            boardSerial: `V3B${String(seed).padStart(7, '0')}BB`,
            chassisSerial: `V3C${String(seed).padStart(7, '0')}CC`,
          },
          guestUsers: {
            workspaceUser: `v3dev${seed}`,
            workspaceHome: `/home/v3dev${seed}`,
            browserUser: `v3web${seed}`,
            browserHome: `/home/v3web${seed}`,
          },
          audioDevice: {
            vendor: 'Focusrite',
            model: 'Scarlett 2i2',
            sinkName: `usb_v3_sink_${String(seed).padStart(4, '0')}`,
            description: 'Focusrite Scarlett 2i2 USB Audio',
          },
          display: {
            screenWidth: 1920,
            screenHeight: 1080,
            windowWidth: 1440,
            windowHeight: 900,
            pixelRatio: 1,
          },
          browserPolicy: {
            webgl: 'native',
            canvas: 'native',
            graphicsBackend: 'auto',
            extensionName: `V3Policy${seed}`,
            extensionId: alphaChar.repeat(32),
          },
          createdAt: nowIso,
          rotatedAt: nowIso,
        },
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode: 'en_US',
          resolvedExitIp: `203.0.113.${20 + seed}`,
          resolvedCountryCode: 'US',
          resolvedCity: 'San Jose',
          resolvedAsn: 'AS14061',
          resolvedTimezone: 'America/Los_Angeles',
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'en-US',
          lastVerifiedAt: nowIso,
          ...(overrides?.ispOrg !== undefined ? { ispOrg: overrides.ispOrg } : {}),
          ...(overrides?.ipClass !== undefined ? { ipClass: overrides.ipClass } : {}),
          ...(overrides?.reputationRisk !== undefined
            ? { reputationRisk: overrides.reputationRisk }
            : {}),
          ...(overrides?.serviceMatrix !== undefined
            ? { serviceMatrix: overrides.serviceMatrix }
            : {}),
        },
        proxy: {
          mode: 'node',
          targetId: `node-v3-${seed}`,
          expectedCountryCode: 'US',
          ...(overrides?.domainExitOverrides !== undefined
            ? { domainExitOverrides: overrides.domainExitOverrides }
            : {}),
          dedicatedMixedPort: 24700 + seed,
          dedicatedDnsPort: 34700 + seed,
        },
        authorizedMounts: [],
        remoteVps: null,
        claudeAccount: {},
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });
    }

    it('defaults partitionEpoch to 0 and baseVmKeepWarmMinutes to 20 for backward-compatible state.json parsing', () => {
      const legacyProfile = makeV030Profile(1);
      expect(legacyProfile.partitionEpoch).toBe(0);
      expect(legacyProfile.proxy.domainExitOverrides).toEqual([]);

      const rotatedProfile = makeV030Profile(2, { partitionEpoch: 4 });
      expect(rotatedProfile.partitionEpoch).toBe(4);

      expect(
        ProfileSchema.safeParse({ ...legacyProfile, partitionEpoch: -1 }).success,
      ).toBe(false);
      expect(
        ProfileSchema.safeParse({ ...legacyProfile, partitionEpoch: 1.5 }).success,
      ).toBe(false);

      // RuntimeSettingsSchema & DeckStateSchema keep-warm defaults
      expect(RuntimeSettingsSchema.parse({})).toEqual({ baseVmKeepWarmMinutes: 20 });
      expect(RuntimeSettingsSchema.parse({ baseVmKeepWarmMinutes: 0 })).toEqual({
        baseVmKeepWarmMinutes: 0,
      });
      expect(RuntimeSettingsSchema.parse({ baseVmKeepWarmMinutes: 120 })).toEqual({
        baseVmKeepWarmMinutes: 120,
      });
      expect(RuntimeSettingsSchema.safeParse({ baseVmKeepWarmMinutes: -1 }).success).toBe(false);
      expect(RuntimeSettingsSchema.safeParse({ baseVmKeepWarmMinutes: 121 }).success).toBe(false);
      expect(RuntimeSettingsSchema.safeParse({ baseVmKeepWarmMinutes: 10.5 }).success).toBe(false);

      const legacyDeckState = DeckStateSchema.parse({
        version: 1,
        profiles: [legacyProfile],
        proxySources: [],
        proxyNodes: [],
        proxyChains: [],
      });
      expect(legacyDeckState.runtimeSettings).toEqual({ baseVmKeepWarmMinutes: 20 });

      const customDeckState = DeckStateSchema.parse({
        version: 1,
        profiles: [],
        runtimeSettings: { baseVmKeepWarmMinutes: 45 },
      });
      expect(customDeckState.runtimeSettings.baseVmKeepWarmMinutes).toBe(45);
    });

    it('validates A1 egress reputation, service reachability matrix, StrictDomainSuffixSchema, and DomainExitOverrideSchema', () => {
      for (const cls of [
        'residential-isp',
        'mobile',
        'business',
        'datacenter-hosting',
        'proxy-vpn',
        'unknown',
      ] as const) {
        expect(IpReputationClassSchema.parse(cls)).toBe(cls);
      }
      expect(IpReputationClassSchema.safeParse('tor').success).toBe(false);

      for (const risk of ['low', 'medium', 'high'] as const) {
        expect(IpReputationRiskSchema.parse(risk)).toBe(risk);
      }
      expect(IpReputationRiskSchema.safeParse('critical').success).toBe(false);

      for (const st of [
        'ok',
        'challenged',
        'tls-blocked',
        'http-blocked',
        'timeout',
        'skipped',
      ] as const) {
        expect(EgressServiceProbeStatusSchema.parse(st)).toBe(st);
      }
      expect(EgressServiceProbeStatusSchema.safeParse('unknown').success).toBe(false);

      const defaultProbe = EgressServiceProbeItemSchema.parse({ status: 'ok' });
      expect(defaultProbe).toEqual({
        status: 'ok',
        httpStatus: null,
        latencyMs: null,
        detail: null,
      });
      expect(
        EgressServiceProbeItemSchema.safeParse({ status: 'ok', httpStatus: 99 }).success,
      ).toBe(false);
      expect(
        EgressServiceProbeItemSchema.safeParse({ status: 'ok', httpStatus: 600 }).success,
      ).toBe(false);
      expect(
        EgressServiceProbeItemSchema.safeParse({ status: 'ok', latencyMs: -1 }).success,
      ).toBe(false);

      const matrix = EgressServiceReachabilityMatrixSchema.parse({
        checkedAt: '2026-12-08T06:00:00.000Z',
        claudeWeb: { status: 'ok', httpStatus: 200, latencyMs: 140 },
        anthropicApi: { status: 'ok', httpStatus: 200, latencyMs: 95 },
        googleOauth: { status: 'ok', httpStatus: 200, latencyMs: 110 },
        stripeCheckout: {
          status: 'tls-blocked',
          httpStatus: null,
          latencyMs: 320,
          detail: 'TLS handshake reset by peer',
        },
        cloudflareTurnstile: { status: 'challenged', httpStatus: 403, latencyMs: 185 },
      });
      expect(matrix.stripeCheckout.status).toBe('tls-blocked');
      expect(matrix.claudeWeb.detail).toBeNull();

      // Optional A1 fields on EgressCheckResultSchema, GeoAlignmentStateSchema, and ProxyNodeSchema
      const nowIso = new Date().toISOString();
      const egressRes = EgressCheckResultSchema.parse({
        ok: true,
        exitIp: '203.0.113.42',
        countryCode: 'US',
        countryName: 'United States',
        city: 'San Jose',
        asn: 'AS7922',
        timezone: 'America/Los_Angeles',
        alignedLocale: 'en_US.UTF-8',
        alignedBrowserLang: 'en-US',
        latencyMs: 120,
        checkedAt: nowIso,
        error: null,
        ispOrg: 'Comcast Cable Communications',
        ipClass: 'residential-isp',
        reputationRisk: 'low',
        serviceMatrix: matrix,
      });
      expect(egressRes.ipClass).toBe('residential-isp');
      expect(egressRes.serviceMatrix?.stripeCheckout.status).toBe('tls-blocked');

      const geoWithMatrix = GeoAlignmentStateSchema.parse({
        ispOrg: 'DigitalOcean, LLC',
        ipClass: 'datacenter-hosting',
        reputationRisk: 'high',
        serviceMatrix: matrix,
      });
      expect(geoWithMatrix.reputationRisk).toBe('high');

      const nodeWithMatrix = ProxyNodeSchema.parse({
        id: 'node-a1',
        name: 'US Residential',
        sourceId: 'src-1',
        protocol: 'socks5',
        server: '198.51.100.20',
        port: 1080,
        outboundConfig: {},
        ispOrg: 'AT&T Services',
        ipClass: 'residential-isp',
        reputationRisk: 'low',
        serviceMatrix: matrix,
      });
      expect(nodeWithMatrix.ispOrg).toBe('AT&T Services');

      // StrictDomainSuffixSchema valid normalizations
      expect(StrictDomainSuffixSchema.parse('stripe.com')).toBe('stripe.com');
      expect(StrictDomainSuffixSchema.parse('JS.Stripe.COM')).toBe('js.stripe.com');
      expect(StrictDomainSuffixSchema.parse('stripe.network')).toBe('stripe.network');
      expect(StrictDomainSuffixSchema.parse('sub-1.checkout.co.uk')).toBe('sub-1.checkout.co.uk');
      expect(StrictDomainSuffixSchema.parse('xn--nxasmq6b.com')).toBe('xn--nxasmq6b.com');

      // StrictDomainSuffixSchema rejections
      for (const badDomain of [
        '*.stripe.com',
        'https://stripe.com',
        'http://stripe.com',
        'stripe.com/pay',
        'stripe.com:443',
        '1.1.1.1',
        '127.0.0.1',
        '192.168.1.1',
        '::1',
        '[::1]',
        'localhost',
        'api.localhost',
        'printer.local',
        'metadata.google.internal',
        'host.localdomain',
        'home.arpa',
        ' stripe.com',
        'stripe.com ',
        'stripe .com',
        '.stripe.com',
        'stripe.com.',
        'a..stripe.com',
        '-bad.com',
        'bad-.com',
        'bad_label.com',
        'ab',
        `${'a'.repeat(125)}.com`,
      ]) {
        expect(StrictDomainSuffixSchema.safeParse(badDomain).success).toBe(false);
      }

      const override = DomainExitOverrideSchema.parse({
        id: 'ov-stripe',
        label: 'Stripe Checkout Clean Exit',
        domainSuffixes: ['Stripe.COM', 'JS.Stripe.Com', 'stripe.network'],
        targetMode: 'node',
        targetId: 'node-res-us-1',
      });
      expect(override.enabled).toBe(true);
      expect(override.domainSuffixes).toEqual(['stripe.com', 'js.stripe.com', 'stripe.network']);

      expect(
        DomainExitOverrideSchema.safeParse({
          id: 'ov-empty',
          label: 'Empty',
          domainSuffixes: [],
          targetMode: 'node',
          targetId: 'node-1',
        }).success,
      ).toBe(false);

      // ProxyBinding, CreateProfileInput, UpdateProfileInput domainExitOverrides bounds (max 8)
      const nineOverrides = Array.from({ length: 9 }, (_, i) => ({
        id: `ov-${i}`,
        label: `Rule ${i}`,
        domainSuffixes: [`s${i}.example.com`],
        targetMode: 'node' as const,
        targetId: `node-${i}`,
      }));

      expect(
        ProxyBindingSchema.parse({
          dedicatedMixedPort: 24100,
          dedicatedDnsPort: 34100,
          domainExitOverrides: [override],
        }).domainExitOverrides,
      ).toHaveLength(1);
      expect(
        ProxyBindingSchema.safeParse({
          dedicatedMixedPort: 24100,
          dedicatedDnsPort: 34100,
          domainExitOverrides: nineOverrides,
        }).success,
      ).toBe(false);

      const createInput = CreateProfileInputSchema.parse({
        name: 'With Domain Override',
        domainExitOverrides: [override],
      });
      expect(createInput.domainExitOverrides).toHaveLength(1);

      const updateInput = UpdateProfileInputSchema.parse({
        id: crypto.randomUUID(),
        domainExitOverrides: [override],
      });
      expect(updateInput.domainExitOverrides).toHaveLength(1);
      expect(
        UpdateProfileInputSchema.safeParse({
          id: crypto.randomUUID(),
          domainExitOverrides: nineOverrides,
        }).success,
      ).toBe(false);
    });

    it('validates B1 clipboard/VNC image IPC contracts, B2 embedded browser extensions, and Ed25519 updater signature fields', () => {
      expect(IPC_CHANNELS.CLIPBOARD_READ_IMAGE_PNG).toBe('claudedeck:clipboard:read-image-png');
      expect(IPC_CHANNELS.RUNTIME_PASTE_VNC_IMAGE).toBe('claudedeck:runtime:paste-vnc-image');

      const clipEmpty = HostClipboardImageResultSchema.parse({
        hasImage: false,
        pngBase64: null,
        width: 0,
        height: 0,
        byteLength: 0,
      });
      expect(clipEmpty.hasImage).toBe(false);

      const pasteIn = PasteVncImageInputSchema.parse({
        profileId: '11111111-1111-4111-8111-111111111111',
        pngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
        width: 1,
        height: 1,
      });
      expect(pasteIn.width).toBe(1);
      expect(
        PasteVncImageInputSchema.safeParse({
          profileId: '',
          pngBase64: 'abc',
        }).success,
      ).toBe(false);
      expect(
        PasteVncImageInputSchema.safeParse({
          profileId: 'p1',
          pngBase64: 'abc',
          width: 20000,
        }).success,
      ).toBe(false);

      const pasteRes = PasteVncImageResultSchema.parse({
        ok: true,
        method: 'xclip-image',
        width: 1280,
        height: 720,
        detail: 'Injected PNG into guest X11 clipboard and triggered Ctrl+V',
      });
      expect(pasteRes.method).toBe('xclip-image');
      expect(
        PasteVncImageResultSchema.safeParse({ ...pasteRes, method: 'raw-vnc' }).success,
      ).toBe(false);

      // B2 embedded browser loadError, zoomFactor, downloads, findState, and new actions
      const loadError = EmbeddedBrowserLoadErrorSchema.parse({
        errorCode: -130,
        errorDescription: 'ERR_PROXY_CONNECTION_FAILED',
        failedUrl: 'https://claude.ai/login',
        category: 'proxy-blocked',
        occurredAt: '2026-12-08T06:00:00.000Z',
      });
      expect(loadError.category).toBe('proxy-blocked');

      const nowIso = new Date().toISOString();
      const tabDefaults = EmbeddedBrowserTabSchema.parse({
        tabId: 'tab-1',
        url: 'https://claude.ai',
        title: 'Claude',
        isLoading: false,
        canGoBack: false,
        canGoForward: false,
        createdAt: nowIso,
      });
      expect(tabDefaults.loadError).toBeNull();
      expect(tabDefaults.zoomFactor).toBe(1);

      const tabWithErrorAndZoom = EmbeddedBrowserTabSchema.parse({
        ...tabDefaults,
        loadError,
        zoomFactor: 1.25,
      });
      expect(tabWithErrorAndZoom.loadError?.errorCode).toBe(-130);
      expect(tabWithErrorAndZoom.zoomFactor).toBe(1.25);
      expect(
        EmbeddedBrowserTabSchema.safeParse({ ...tabDefaults, zoomFactor: 0.25 }).success,
      ).toBe(false);
      expect(
        EmbeddedBrowserTabSchema.safeParse({ ...tabDefaults, zoomFactor: 2.5 }).success,
      ).toBe(false);

      const downloadItem = EmbeddedBrowserDownloadItemSchema.parse({
        id: 'dl-1',
        fileName: 'invoice.pdf',
        totalBytes: 4096,
        receivedBytes: 4096,
        state: 'completed',
        startedAt: nowIso,
        completedAt: nowIso,
      });
      expect(downloadItem.savePath).toBeNull();
      expect(
        EmbeddedBrowserDownloadItemSchema.safeParse({ ...downloadItem, totalBytes: -1 }).success,
      ).toBe(false);

      const findState = EmbeddedBrowserFindStateSchema.parse({
        active: true,
        query: 'billing',
        activeMatchOrdinal: 2,
        matches: 5,
      });
      expect(findState.matches).toBe(5);

      const profileId = '11111111-1111-4111-8111-111111111111';
      const browserSnapDefaults = EmbeddedBrowserStateSnapshotSchema.parse({
        profileId,
        partition: `persist:claudedeck-p-${profileId}`,
        proxyPort: 24100,
        appliedTz: 'America/Los_Angeles',
        appliedLocale: 'en-US',
        activeTabId: 'tab-1',
        unreadRedirectCount: 0,
        viewportVisible: true,
        tabs: [tabWithErrorAndZoom],
      });
      expect(browserSnapDefaults.downloads).toEqual([]);
      expect(browserSnapDefaults.findState).toBeNull();

      const browserSnapFull = EmbeddedBrowserStateSnapshotSchema.parse({
        ...browserSnapDefaults,
        downloads: [downloadItem],
        findState,
      });
      expect(browserSnapFull.downloads).toHaveLength(1);
      expect(browserSnapFull.findState?.query).toBe('billing');

      // New ManageEmbeddedBrowserInputSchema actions
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'find-in-page',
          profileId,
          findQuery: 'Stripe',
          findForward: true,
          findNext: false,
        }).action,
      ).toBe('find-in-page');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'stop-find-in-page',
          profileId,
        }).action,
      ).toBe('stop-find-in-page');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'set-zoom',
          profileId,
          zoomDelta: 'in',
        }).action,
      ).toBe('set-zoom');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'set-zoom',
          profileId,
          zoomFactor: 1.5,
        }).action,
      ).toBe('set-zoom');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'reveal-download',
          profileId,
          downloadId: 'dl-1',
        }).action,
      ).toBe('reveal-download');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'push-download-to-vm',
          profileId,
          downloadId: 'dl-1',
        }).action,
      ).toBe('push-download-to-vm');
      expect(
        ManageEmbeddedBrowserInputSchema.parse({
          action: 'clear-downloads',
          profileId,
        }).action,
      ).toBe('clear-downloads');

      // Ed25519 backward-compatible updater signature fields
      const signedUpdateStatus = AppUpdateStatusSchema.parse({
        currentVersion: '0.2.0',
        latestVersion: '0.3.0',
        updateAvailable: true,
        platform: 'darwin',
        arch: 'arm64',
        assetName: 'Claude-VM-0.3.0-macOS-arm64.dmg',
        assetDownloadUrl:
          'https://github.com/miaoyofun/claude-vm/releases/download/v0.3.0/Claude-VM-0.3.0-macOS-arm64.dmg',
        expectedSha256: 'c'.repeat(64),
        releaseNotes: 'v0.3.0 signed release',
        releaseHtmlUrl: 'https://github.com/miaoyofun/claude-vm/releases/tag/v0.3.0',
        canAutoInstall: true,
        checkedAt: nowIso,
        signatureMode: 'enforced',
        signatureAssetUrl:
          'https://github.com/miaoyofun/claude-vm/releases/download/v0.3.0/Claude-VM-0.3.0-macOS-arm64.dmg.sig',
        signaturePresent: true,
      });
      expect(signedUpdateStatus.signatureMode).toBe('enforced');
      expect(signedUpdateStatus.signaturePresent).toBe(true);

      const signedInstallResult = InstallAppUpdateResultSchema.parse({
        ok: true,
        installedVersion: '0.3.0',
        assetName: 'Claude-VM-0.3.0-macOS-arm64.dmg',
        sha256: 'c'.repeat(64),
        bytesDownloaded: 110_000_000,
        installMethod: 'macos-dmg-app-swap',
        relaunchScheduled: false,
        detail: 'Verified Ed25519 signature and swapped app bundle',
        installedAt: nowIso,
        signatureVerified: true,
      });
      expect(signedInstallResult.signatureVerified).toBe(true);

      // Bridge API type check for B1 methods
      type BridgeV030Contract = Pick<
        ClaudeDeckBridgeApi,
        'readHostClipboardImagePng' | 'pasteImageToVnc'
      >;
      const verifyV030Bridge = (api: BridgeV030Contract): BridgeV030Contract => api;
      expect(typeof verifyV030Bridge).toBe('function');
    });

    it('emits advisory datacenter-egress-risk and stripe-egress-blocked warnings in runFleetIsolationAudit', () => {
      const checkedAt = '2026-12-08T06:00:00.000Z';
      const healthyMatrix = {
        checkedAt,
        claudeWeb: { status: 'ok' as const },
        anthropicApi: { status: 'ok' as const },
        googleOauth: { status: 'ok' as const },
        stripeCheckout: { status: 'ok' as const },
        cloudflareTurnstile: { status: 'ok' as const },
      };
      const stripeBlockedMatrix = {
        ...healthyMatrix,
        stripeCheckout: { status: 'tls-blocked' as const, detail: 'TLS reset' },
      };

      // 1. Residential ISP + healthy matrix -> 100% score, zero findings
      const cleanProfile = makeV030Profile(10, {
        ispOrg: 'Comcast Cable',
        ipClass: 'residential-isp',
        reputationRisk: 'low',
        serviceMatrix: healthyMatrix,
      });
      const cleanReport = runFleetIsolationAudit([cleanProfile]);
      expect(cleanReport.scorePercent).toBe(100);
      expect(cleanReport.findings).toEqual([]);

      // 2. Datacenter hosting + Stripe tls-blocked without override -> both warnings emitted
      const riskyProfile = makeV030Profile(11, {
        ispOrg: 'DigitalOcean, LLC',
        ipClass: 'datacenter-hosting',
        reputationRisk: 'high',
        serviceMatrix: stripeBlockedMatrix,
      });
      const riskyReport = runFleetIsolationAudit([riskyProfile]);
      const dcFinding = riskyReport.findings.find(
        (f) => f.id === `datacenter-egress-risk-${riskyProfile.id}`,
      );
      expect(dcFinding).toBeDefined();
      expect(dcFinding?.severity).toBe('warning');
      expect(dcFinding?.category).toBe('proxy-binding');
      expect(dcFinding?.summary).toMatch(/Cloudflare.*Stripe.*Anthropic/i);

      const stripeFinding = riskyReport.findings.find(
        (f) => f.id === `stripe-egress-blocked-${riskyProfile.id}`,
      );
      expect(stripeFinding).toBeDefined();
      expect(stripeFinding?.severity).toBe('warning');
      expect(stripeFinding?.category).toBe('proxy-binding');
      expect(stripeFinding?.summary).toContain('stripe.com');

      // 3. Disabled override or non-apex-only override does NOT clear stripe-egress-blocked
      const disabledOverrideProfile = makeV030Profile(12, {
        ipClass: 'business',
        serviceMatrix: stripeBlockedMatrix,
        domainExitOverrides: [
          {
            id: 'ov-disabled',
            label: 'Disabled Stripe',
            domainSuffixes: ['stripe.com'],
            targetMode: 'node',
            targetId: 'node-clean',
            enabled: false,
          },
          {
            id: 'ov-sub-only',
            label: 'Subdomain only',
            domainSuffixes: ['js.stripe.com'],
            targetMode: 'node',
            targetId: 'node-clean',
            enabled: true,
          },
        ],
      });
      const disabledReport = runFleetIsolationAudit([disabledOverrideProfile]);
      expect(
        disabledReport.findings.some(
          (f) => f.id === `stripe-egress-blocked-${disabledOverrideProfile.id}`,
        ),
      ).toBe(true);

      // 4. Enabled domainExitOverrides covering stripe.com clears stripe-egress-blocked
      const mitigatedProfile = makeV030Profile(13, {
        ipClass: 'business',
        serviceMatrix: stripeBlockedMatrix,
        domainExitOverrides: [
          {
            id: 'ov-stripe-enabled',
            label: 'Clean Stripe Exit',
            domainSuffixes: ['stripe.com', 'stripe.network'],
            targetMode: 'node',
            targetId: 'node-clean-res',
            enabled: true,
          },
        ],
      });
      const mitigatedReport = runFleetIsolationAudit([mitigatedProfile]);
      expect(mitigatedReport.findings).toEqual([]);
      expect(mitigatedReport.scorePercent).toBe(100);
    });
  });
});
