import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  EnvIsolationError,
  GeoAlignmentError,
  HostnameSchema,
  LocallyAdministeredUnicastMacSchema,
  MountSecurityError,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  buildIsolatedHostToolEnv,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  resolveJailedProjectPath,
  toGuestMountPath,
  validateAuthorizedMount,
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
  });

  describe('EnvSanitizer zero host env inheritance', () => {
    it('creates isolated guest env without reading process.env and rejects leaks', () => {
      process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret';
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

      delete process.env.ANTHROPIC_API_KEY;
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
  });
});
