import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppUpdateStatusSchema, InstallAppUpdateResultSchema } from '@claudedeck/shared';
import {
  AppUpdaterService,
  GITHUB_LATEST_RELEASE_API,
  MAX_UPDATE_DOWNLOAD_BYTES,
  assertAllowedUpdateUrl,
  compareSemver,
  parseSha256SumsText,
  resolveExpectedReleaseAssetName,
} from './app-updater.js';

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function makeBinaryResponse(bytes: Uint8Array, extraHeaders: Record<string, string> = {}): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const mid = Math.floor(bytes.byteLength / 2);
      controller.enqueue(bytes.subarray(0, mid));
      controller.enqueue(bytes.subarray(mid));
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      ...extraHeaders,
    },
  });
}

describe('Supply-Chain-Verified Quarantine-Free AppUpdaterService', () => {
  const tempDirs: string[] = [];

  function createTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('compares semver triplets numerically, resolves release asset names, and parses SHA256SUMS.txt safely', () => {
    expect(compareSemver('0.1.9', 'v0.1.10')).toBe(-1);
    expect(compareSemver('v1.2.0', '1.2.0')).toBe(0);
    expect(compareSemver('v1.2.3-rc.2+build9', '1.2.3')).toBe(0);
    expect(compareSemver('2.0.0', 'v1.99.99')).toBe(1);
    expect(compareSemver('1.2', '1.2.1')).toBe(-1);
    expect(compareSemver('invalid', '1.0.0')).toBe(0);

    expect(resolveExpectedReleaseAssetName('v1.4.0', 'darwin', 'arm64')).toBe(
      'Claude-VM-1.4.0-macOS-arm64.dmg',
    );
    expect(resolveExpectedReleaseAssetName('1.4.0', 'darwin', 'x64')).toBe(
      'Claude-VM-1.4.0-macOS-x64.dmg',
    );
    expect(resolveExpectedReleaseAssetName('v1.4.0', 'win32', 'x64')).toBe(
      'Claude-VM-1.4.0-Windows-x64-Setup.exe',
    );
    expect(resolveExpectedReleaseAssetName('1.4.0', 'linux', 'x64')).toBe(
      'Claude-VM-1.4.0-Linux-x64.AppImage',
    );
    expect(resolveExpectedReleaseAssetName('1.4.0', 'linux', 'arm64')).toBe(
      'Claude-VM-1.4.0-Linux-arm64.AppImage',
    );
    expect(resolveExpectedReleaseAssetName('1.4.0', 'freebsd', 'x64')).toBeNull();
    expect(resolveExpectedReleaseAssetName('../1.4.0', 'darwin', 'arm64')).toBeNull();

    const digestA = 'a'.repeat(64);
    const digestB = 'B'.repeat(64);
    const sums = parseSha256SumsText(
      [
        '# Release checksums',
        `${digestA}  Claude-VM-1.4.0-macOS-arm64.dmg`,
        `${digestB} *./Claude-VM-1.4.0-Linux-x64.AppImage`,
        `${'c'.repeat(64)}  ../evil-traversal.dmg`,
        'malformed line',
      ].join('\n'),
    );
    expect(sums.get('Claude-VM-1.4.0-macOS-arm64.dmg')).toBe(digestA);
    expect(sums.get('Claude-VM-1.4.0-Linux-x64.AppImage')).toBe(digestB.toLowerCase());
    expect(sums.has('../evil-traversal.dmg')).toBe(false);
    expect(sums.size).toBe(2);
  });

  it('enforces strict HTTPS GitHub host allowlist, validates every redirect hop, and caps redirects at 5', async () => {
    expect(() => assertAllowedUpdateUrl('https://api.github.com/repos/x/y')).not.toThrow();
    expect(() => assertAllowedUpdateUrl('https://objects.githubusercontent.com/blob')).not.toThrow();
    expect(() => assertAllowedUpdateUrl('http://github.com/miaoyofun/claude-vm')).toThrow(/HTTPS/i);
    expect(() => assertAllowedUpdateUrl('https://evil-mirror.example.com/update.dmg')).toThrow(
      /allowlist/i,
    );
    expect(() =>
      assertAllowedUpdateUrl('https://user:secret@github.com/miaoyofun/claude-vm'),
    ).toThrow(/credentials/i);

    // Redirect to disallowed host must fail closed
    const badRedirectUpdater = new AppUpdaterService({
      currentVersion: '1.0.0',
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async () =>
        new Response(null, {
          status: 302,
          headers: { location: 'https://attacker.example.org/releases/latest' },
        }),
    });
    const badStatus = await badRedirectUpdater.checkForUpdates();
    expect(AppUpdateStatusSchema.parse(badStatus)).toBeTruthy();
    expect(badStatus.updateAvailable).toBe(false);
    expect(badStatus.error).toMatch(/allowlist/i);

    // Redirect loop > 5 hops must fail closed
    const loopUpdater = new AppUpdaterService({
      currentVersion: '1.0.0',
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async () =>
        new Response(null, {
          status: 302,
          headers: { location: GITHUB_LATEST_RELEASE_API },
        }),
    });
    const loopStatus = await loopUpdater.checkForUpdates();
    expect(loopStatus.updateAvailable).toBe(false);
    expect(loopStatus.error).toMatch(/redirect limit/i);
  });

  it('caches checkForUpdates for 10 minutes, fails closed when SHA256SUMS.txt is missing, and rejects tampered/oversized payloads immediately', async () => {
    const stageRoot = createTempDir('upd-tamper-');
    const appsRoot = createTempDir('upd-apps-');
    const authenticPayload = Buffer.from('authentic-dmg-binary-contents');
    const authenticSha = sha256Hex(authenticPayload);

    let nowMs = 1_700_000_000_000;
    let apiCalls = 0;
    let serveTamperedBinary = true;
    let includeShaSumsEntry = false;

    const assetName = 'Claude-VM-1.5.0-macOS-arm64.dmg';
    const assetUrl = `https://github.com/miaoyofun/claude-vm/releases/download/v1.5.0/${assetName}`;
    const sumsUrl =
      'https://github.com/miaoyofun/claude-vm/releases/download/v1.5.0/SHA256SUMS.txt';
    const cdnAssetUrl = 'https://release-assets.githubusercontent.com/signed-dmg-150';

    const updater = new AppUpdaterService({
      currentVersion: '1.4.0',
      platform: 'darwin',
      arch: 'arm64',
      darwinAppPath: path.join(appsRoot, 'Claude-VM.app'),
      stagingParentDir: stageRoot,
      now: () => nowMs,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          apiCalls += 1;
          return new Response(
            JSON.stringify({
              tag_name: 'v1.5.0',
              body: 'Security hardening release',
              html_url: 'https://github.com/miaoyofun/claude-vm/releases/tag/v1.5.0',
              assets: [
                { name: assetName, browser_download_url: assetUrl },
                { name: 'SHA256SUMS.txt', browser_download_url: sumsUrl },
              ],
            }),
            { status: 200 },
          );
        }
        if (u === sumsUrl) {
          const text = includeShaSumsEntry
            ? `${authenticSha}  ${assetName}\n`
            : `${'f'.repeat(64)}  Claude-VM-1.5.0-Linux-x64.AppImage\n`;
          return new Response(text, { status: 200 });
        }
        if (u === assetUrl) {
          return new Response(null, {
            status: 302,
            headers: { location: cdnAssetUrl },
          });
        }
        if (u === cdnAssetUrl) {
          const body = serveTamperedBinary
            ? Buffer.from('TAMPERED-MITM-DMG-PAYLOAD')
            : authenticPayload;
          return makeBinaryResponse(body);
        }
        throw new Error(`Unexpected URL: ${u}`);
      },
    });

    // 1. Missing SHA256SUMS.txt entry -> updateAvailable=false and downloadAndInstallUpdate refuses fail-closed!
    const missingShaStatus = await updater.checkForUpdates();
    expect(missingShaStatus.updateAvailable).toBe(false);
    expect(missingShaStatus.expectedSha256).toBeNull();
    expect(missingShaStatus.error).toMatch(/SHA256SUMS\.txt/i);
    await expect(updater.downloadAndInstallUpdate()).rejects.toThrow(/SHA256SUMS\.txt/i);

    // 2. Enable valid SHA256SUMS.txt entry and verify 10-minute cache + forceRefresh
    includeShaSumsEntry = true;
    apiCalls = 0;
    const okStatus1 = await updater.checkForUpdates({ forceRefresh: true });
    expect(AppUpdateStatusSchema.parse(okStatus1)).toBeTruthy();
    expect(okStatus1.updateAvailable).toBe(true);
    expect(okStatus1.expectedSha256).toBe(authenticSha);
    expect(apiCalls).toBe(1);

    nowMs += 5 * 60 * 1000; // +5 min (< 10 min TTL) -> served from cache
    const okStatus2 = await updater.checkForUpdates();
    expect(okStatus2.latestVersion).toBe('1.5.0');
    expect(apiCalls).toBe(1);

    const okStatusForced = await updater.checkForUpdates({ forceRefresh: true });
    expect(okStatusForced.latestVersion).toBe('1.5.0');
    expect(apiCalls).toBe(2);

    // 3. Tampered payload fails SHA-256 verification and leaves zero staged files in stageRoot!
    await expect(updater.downloadAndInstallUpdate()).rejects.toThrow(
      /SHA-256 verification failed/i,
    );
    expect(fs.readdirSync(stageRoot)).toEqual([]);

    // 4. Oversized Content-Length (> 300 MiB) rejected before streaming
    const oversizedUpdater = new AppUpdaterService({
      currentVersion: '1.4.0',
      platform: 'darwin',
      arch: 'arm64',
      darwinAppPath: path.join(appsRoot, 'Claude-VM.app'),
      stagingParentDir: stageRoot,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.5.0',
              assets: [
                { name: assetName, browser_download_url: assetUrl },
                { name: 'SHA256SUMS.txt', browser_download_url: sumsUrl },
              ],
            }),
            { status: 200 },
          );
        }
        if (u === sumsUrl) {
          return new Response(`${authenticSha}  ${assetName}\n`, { status: 200 });
        }
        return new Response('too-big', {
          status: 200,
          headers: { 'content-length': String(MAX_UPDATE_DOWNLOAD_BYTES + 1024) },
        });
      },
    });
    await expect(oversizedUpdater.downloadAndInstallUpdate()).rejects.toThrow(/300 MiB/i);
    expect(fs.readdirSync(stageRoot)).toEqual([]);
    serveTamperedBinary = false;
  });

  it('executes quarantine-free macOS DMG attach -> ditto -> codesign --verify -> xattr -cr -> atomic .app swap and preserves existing app on codesign failure', async () => {
    const appsDir = createTempDir('macos-apps-');
    const stageRoot = createTempDir('macos-stage-');
    const targetAppPath = path.join(appsDir, 'Claude-VM.app');

    // Seed existing v1.0.0 app bundle
    fs.mkdirSync(path.join(targetAppPath, 'Contents'), { recursive: true });
    fs.writeFileSync(path.join(targetAppPath, 'Contents', 'version.txt'), '1.0.0');

    const dmgBytes = Buffer.from('UDIF-DMG-1.6.0-SIGNED');
    const dmgSha = sha256Hex(dmgBytes);
    const assetName = 'Claude-VM-1.6.0-macOS-arm64.dmg';
    const assetUrl = `https://objects.githubusercontent.com/${assetName}`;
    const sumsUrl = 'https://objects.githubusercontent.com/SHA256SUMS.txt';

    const executedCmds: Array<{ file: string; args: readonly string[] }> = [];
    let failCodesign = true;
    let relaunched = false;

    const updater = new AppUpdaterService({
      currentVersion: '1.0.0',
      platform: 'darwin',
      arch: 'arm64',
      darwinAppPath: targetAppPath,
      stagingParentDir: stageRoot,
      onScheduleRelaunch: () => {
        relaunched = true;
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.6.0',
              assets: [
                { name: assetName, browser_download_url: assetUrl },
                { name: 'SHA256SUMS.txt', browser_download_url: sumsUrl },
              ],
            }),
            { status: 200 },
          );
        }
        if (u === sumsUrl) {
          return new Response(`${dmgSha}  ${assetName}\n`, { status: 200 });
        }
        return makeBinaryResponse(dmgBytes);
      },
      execCommand: async (file, args) => {
        executedCmds.push({ file, args });
        if (file === 'hdiutil' && args[0] === 'attach') {
          const mpIdx = args.indexOf('-mountpoint');
          if (mpIdx !== -1 && args[mpIdx + 1]) {
            fs.mkdirSync(path.join(args[mpIdx + 1]!, 'Claude-VM.app', 'Contents'), {
              recursive: true,
            });
          }
        }
        if (file === 'ditto') {
          const dstApp = args[1]!;
          fs.mkdirSync(path.join(dstApp, 'Contents'), { recursive: true });
          fs.writeFileSync(path.join(dstApp, 'Contents', 'version.txt'), '1.6.0');
        }
        if (file === 'codesign' && failCodesign) {
          throw new Error('codesign: invalid signature (code or signature have been modified)');
        }
        return { stdout: '', stderr: '' };
      },
    });

    // 1. When codesign fails, xattr -cr MUST NOT run, existing /Applications/Claude-VM.app MUST remain intact at 1.0.0, and DMG must still detach!
    await expect(updater.downloadAndInstallUpdate({ relaunchAfterInstall: true })).rejects.toThrow(
      /codesign/i,
    );
    expect(executedCmds.some((c) => c.file === 'xattr')).toBe(false);
    expect(fs.readFileSync(path.join(targetAppPath, 'Contents', 'version.txt'), 'utf8')).toBe(
      '1.0.0',
    );
    expect(executedCmds.some((c) => c.file === 'hdiutil' && c.args[0] === 'detach')).toBe(true);
    expect(relaunched).toBe(false);

    // 2. When codesign succeeds, verifies signature BEFORE stripping quarantine, swaps atomically, detaches DMG, and schedules relaunch!
    executedCmds.length = 0;
    failCodesign = false;
    const installRes = await updater.downloadAndInstallUpdate({
      expectedVersion: '1.6.0',
      relaunchAfterInstall: true,
    });
    expect(InstallAppUpdateResultSchema.parse(installRes)).toBeTruthy();
    expect(installRes.installMethod).toBe('macos-dmg-app-swap');
    expect(installRes.installedVersion).toBe('1.6.0');
    expect(installRes.sha256).toBe(dmgSha);
    expect(installRes.relaunchScheduled).toBe(true);
    expect(relaunched).toBe(true);
    expect(fs.readFileSync(path.join(targetAppPath, 'Contents', 'version.txt'), 'utf8')).toBe(
      '1.6.0',
    );
    expect(executedCmds.map((c) => c.file)).toEqual([
      'hdiutil', // attach
      'ditto',
      'codesign', // --verify --deep --strict BEFORE quarantine strip
      'xattr', // -cr quarantine strip
      'hdiutil', // detach
    ]);
    expect(executedCmds[2]!.args.slice(0, 3)).toEqual(['--verify', '--deep', '--strict']);
    expect(executedCmds[3]!.args[0]).toBe('-cr');
  });

  it('executes Linux ELF AppImage atomic swap and Windows MZ PE Setup launch while rejecting corrupt magic headers', async () => {
    const linuxDir = createTempDir('linux-appimage-');
    const stageRoot = createTempDir('cross-stage-');
    const appImageTarget = path.join(linuxDir, 'Claude-VM.AppImage');
    fs.writeFileSync(appImageTarget, 'old-appimage', { mode: 0o755 });

    // Valid ELF header (\x7fELF) + payload
    const elfBytes = Buffer.concat([
      Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
      Buffer.from('AppImage-1.7.0-x64'),
    ]);
    const elfSha = sha256Hex(elfBytes);
    const linuxAsset = 'Claude-VM-1.7.0-Linux-x64.AppImage';

    const linuxUpdater = new AppUpdaterService({
      currentVersion: '1.6.0',
      platform: 'linux',
      arch: 'x64',
      env: { APPIMAGE: appImageTarget },
      stagingParentDir: stageRoot,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.7.0',
              assets: [
                {
                  name: linuxAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${linuxAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${elfSha}  ${linuxAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(elfBytes);
      },
    });

    const linuxRes = await linuxUpdater.downloadAndInstallUpdate();
    expect(InstallAppUpdateResultSchema.parse(linuxRes)).toBeTruthy();
    expect(linuxRes.installMethod).toBe('linux-appimage-swap');
    expect(fs.readFileSync(appImageTarget).equals(elfBytes)).toBe(true);
    if (process.platform !== 'win32') {
      expect(fs.statSync(appImageTarget).mode & 0o111).not.toBe(0);
    }

    // Windows MZ PE header verification + detached installer launch
    const peBytes = Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.from('NSIS-Setup-1.7.0')]);
    const peSha = sha256Hex(peBytes);
    const winAsset = 'Claude-VM-1.7.0-Windows-x64-Setup.exe';
    const spawned: string[] = [];

    const winUpdater = new AppUpdaterService({
      currentVersion: '1.6.0',
      platform: 'win32',
      arch: 'x64',
      stagingParentDir: stageRoot,
      spawnDetached: vi.fn((exePath) => {
        spawned.push(exePath);
      }),
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.7.0',
              assets: [
                {
                  name: winAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${winAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${peSha}  ${winAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(peBytes);
      },
    });

    const winRes = await winUpdater.downloadAndInstallUpdate();
    expect(InstallAppUpdateResultSchema.parse(winRes)).toBeTruthy();
    expect(winRes.installMethod).toBe('windows-installer-launch');
    expect(spawned).toHaveLength(1);
    expect(fs.existsSync(spawned[0]!)).toBe(true);
    // Clean up staged Windows installer left for detached process
    fs.rmSync(path.dirname(spawned[0]!), { recursive: true, force: true });

    // Non-PE payload on Windows MUST fail closed even if SHA-256 matches
    const nonPeBytes = Buffer.from('NOT-AN-EXE-AT-ALL');
    const nonPeSha = sha256Hex(nonPeBytes);
    const badWinUpdater = new AppUpdaterService({
      currentVersion: '1.6.0',
      platform: 'win32',
      arch: 'x64',
      stagingParentDir: stageRoot,
      spawnDetached: () => {},
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.7.0',
              assets: [
                {
                  name: winAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${winAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${nonPeSha}  ${winAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(nonPeBytes);
      },
    });
    await expect(badWinUpdater.downloadAndInstallUpdate()).rejects.toThrow(/MZ PE/i);
  });

  it('enforces downgrade guard, mounted DMG symlink guard, Linux .deb/.tar.gz fallback, Windows relaunchScheduled=false, and cached-install relaunch without re-downloading', async () => {
    const stageRoot = createTempDir('upd-hardening-');
    const appsDir = createTempDir('upd-dmg-sym-');
    const targetAppPath = path.join(appsDir, 'Claude-VM.app');

    // 1. Downgrade & same-version guard
    const payload = Buffer.from('same-or-older-dmg');
    const payloadSha = sha256Hex(payload);
    for (const nonNewerTag of ['v1.6.0', 'v1.5.9']) {
      const asset = `Claude-VM-${nonNewerTag.slice(1)}-macOS-arm64.dmg`;
      const downgradeUpdater = new AppUpdaterService({
        currentVersion: '1.6.0',
        platform: 'darwin',
        arch: 'arm64',
        darwinAppPath: targetAppPath,
        stagingParentDir: stageRoot,
        fetchImpl: async (url) => {
          const u = String(url);
          if (u === GITHUB_LATEST_RELEASE_API) {
            return new Response(
              JSON.stringify({
                tag_name: nonNewerTag,
                assets: [
                  { name: asset, browser_download_url: `https://objects.githubusercontent.com/${asset}` },
                  {
                    name: 'SHA256SUMS.txt',
                    browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                  },
                ],
              }),
              { status: 200 },
            );
          }
          return new Response(`${payloadSha}  ${asset}\n`, { status: 200 });
        },
      });
      await expect(downgradeUpdater.downloadAndInstallUpdate()).rejects.toThrow(
        /Refusing to install non-newer release/i,
      );
    }

    // 2. Mounted DMG symlink guard + cached-install relaunch on macOS
    const dmgAsset = 'Claude-VM-1.8.0-macOS-arm64.dmg';
    const dmgSha = sha256Hex(payload);
    let binaryDownloads = 0;
    let createSymlinkInDmg = process.platform !== 'win32';
    const symCmds: string[] = [];

    const macUpdater = new AppUpdaterService({
      currentVersion: '1.7.0',
      platform: 'darwin',
      arch: 'arm64',
      darwinAppPath: targetAppPath,
      stagingParentDir: stageRoot,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.8.0',
              assets: [
                {
                  name: dmgAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${dmgAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${dmgSha}  ${dmgAsset}\n`, { status: 200 });
        }
        binaryDownloads += 1;
        return makeBinaryResponse(payload);
      },
      execCommand: async (file, args) => {
        symCmds.push(`${file}:${args[0] ?? ''}`);
        if (file === 'hdiutil' && args[0] === 'attach') {
          const mp = args[args.indexOf('-mountpoint') + 1]!;
          const mountedApp = path.join(mp, 'Claude-VM.app');
          if (createSymlinkInDmg) {
            fs.symlinkSync(appsDir, mountedApp, 'dir');
          } else {
            fs.mkdirSync(path.join(mountedApp, 'Contents'), { recursive: true });
          }
        }
        if (file === 'ditto') {
          fs.mkdirSync(path.join(args[1]!, 'Contents'), { recursive: true });
        }
        return { stdout: '', stderr: '' };
      },
    });

    if (process.platform !== 'win32') {
      await expect(macUpdater.downloadAndInstallUpdate()).rejects.toThrow(/symlink|directory/i);
      expect(symCmds).not.toContain('ditto:' + path.join(stageRoot, 'Claude-VM.app'));
      expect(symCmds.some((c) => c.startsWith('ditto:'))).toBe(false);
      expect(symCmds).toContain('hdiutil:detach');
    }

    createSymlinkInDmg = false;
    binaryDownloads = 0;
    const firstMacInstall = await macUpdater.downloadAndInstallUpdate({
      expectedVersion: '1.8.0',
      relaunchAfterInstall: false,
    });
    expect(firstMacInstall.ok).toBe(true);
    expect(firstMacInstall.relaunchScheduled).toBe(false);
    expect(binaryDownloads).toBe(1);

    // Second call with relaunchAfterInstall: true reuses cached install without re-downloading!
    const cachedMacRelaunch = await macUpdater.downloadAndInstallUpdate({
      expectedVersion: '1.8.0',
      relaunchAfterInstall: true,
    });
    expect(cachedMacRelaunch.ok).toBe(true);
    expect(cachedMacRelaunch.relaunchScheduled).toBe(true);
    expect(binaryDownloads).toBe(1);

    // 3. Linux .deb and .tar.gz fallback when .AppImage is absent from release.yml assets
    const debBytes = Buffer.from('!<arch>\ndebian-binary-1.8.0');
    const debSha = sha256Hex(debBytes);
    const debAsset = 'Claude-VM-1.8.0-Linux-x64.deb';
    const tarAsset = 'Claude-VM-1.8.0-Linux-x64.tar.gz';

    const linuxDebUpdater = new AppUpdaterService({
      currentVersion: '1.7.0',
      platform: 'linux',
      arch: 'x64',
      stagingParentDir: stageRoot,
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.8.0',
              assets: [
                {
                  name: debAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${debAsset}`,
                },
                {
                  name: tarAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${tarAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${debSha}  ${debAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(debBytes);
      },
    });

    const debStatus = await linuxDebUpdater.checkForUpdates();
    expect(debStatus.updateAvailable).toBe(true);
    expect(debStatus.assetName).toBe(debAsset);
    expect(debStatus.canAutoInstall).toBe(false);

    const debInstall = await linuxDebUpdater.downloadAndInstallUpdate();
    expect(debInstall.ok).toBe(true);
    expect(debInstall.assetName).toBe(debAsset);
    expect(debInstall.installMethod).toBe('staged-download');

    // 4. Windows relaunchAfterInstall sets relaunchScheduled=false (NSIS owns process replacement)
    const peBytes = Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.from('NSIS-1.8.0')]);
    const peSha = sha256Hex(peBytes);
    const winAsset = 'Claude-VM-1.8.0-Windows-x64-Setup.exe';
    let winRelaunchCbCalled = false;
    let winDownloads = 0;

    const winUpdater = new AppUpdaterService({
      currentVersion: '1.7.0',
      platform: 'win32',
      arch: 'x64',
      stagingParentDir: stageRoot,
      spawnDetached: () => {},
      onScheduleRelaunch: () => {
        winRelaunchCbCalled = true;
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.8.0',
              assets: [
                {
                  name: winAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${winAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${peSha}  ${winAsset}\n`, { status: 200 });
        }
        winDownloads += 1;
        return makeBinaryResponse(peBytes);
      },
    });

    const winRes1 = await winUpdater.downloadAndInstallUpdate({ relaunchAfterInstall: true });
    expect(winRes1.installMethod).toBe('windows-installer-launch');
    expect(winRes1.relaunchScheduled).toBe(false);
    expect(winRelaunchCbCalled).toBe(false);
    expect(winDownloads).toBe(1);

    const winRes2 = await winUpdater.downloadAndInstallUpdate({ relaunchAfterInstall: true });
    expect(winRes2.relaunchScheduled).toBe(false);
    expect(winDownloads).toBe(1);
  });

  it('enforces installInFlight mutex, attaches AbortSignal timeouts to fetches, and rejects symlink/UID-mismatched macOS & Linux install targets', async () => {
    const stageRoot = createTempDir('upd-mutex-sym-');
    const realAppsDir = createTempDir('upd-real-apps-');
    const elfBytes = Buffer.concat([
      Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
      Buffer.from('AppImage-1.9.0-hardened'),
    ]);
    const elfSha = sha256Hex(elfBytes);
    const linuxAsset = 'Claude-VM-1.9.0-Linux-x64.AppImage';

    // 1. Concurrent downloadAndInstallUpdate rejected by installInFlight mutex + AbortSignal attached to fetchImpl
    let releaseDownload!: () => void;
    const downloadGate = new Promise<void>((resolve) => {
      releaseDownload = resolve;
    });
    const recordedSignals: Array<AbortSignal | null | undefined> = [];

    const validLinuxDir = createTempDir('upd-linux-ok-');
    const validAppImagePath = path.join(validLinuxDir, 'Claude-VM.AppImage');
    fs.writeFileSync(validAppImagePath, 'old-elf', { mode: 0o755 });

    const mutexUpdater = new AppUpdaterService({
      currentVersion: '1.8.0',
      platform: 'linux',
      arch: 'x64',
      env: { APPIMAGE: validAppImagePath },
      stagingParentDir: stageRoot,
      fetchImpl: async (url, init) => {
        recordedSignals.push(init?.signal);
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.9.0',
              assets: [
                {
                  name: linuxAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${linuxAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${elfSha}  ${linuxAsset}\n`, { status: 200 });
        }
        await downloadGate;
        return makeBinaryResponse(elfBytes);
      },
    });

    const firstInstallPromise = mutexUpdater.downloadAndInstallUpdate();
    await expect(mutexUpdater.downloadAndInstallUpdate()).rejects.toThrow(/already in progress/i);

    releaseDownload();
    const firstInstallRes = await firstInstallPromise;
    expect(firstInstallRes.ok).toBe(true);
    expect(recordedSignals.length).toBeGreaterThanOrEqual(3);
    expect(recordedSignals.every((sig) => sig instanceof AbortSignal)).toBe(true);

    if (process.platform !== 'win32') {
      // 2. macOS installDarwinDmg rejects symlink parent dir AND symlink target .app bundle
      const dmgBytes = Buffer.from('UDIF-DMG-1.9.0');
      const dmgSha = sha256Hex(dmgBytes);
      const macAsset = 'Claude-VM-1.9.0-macOS-arm64.dmg';
      const makeMacFetch = (): typeof fetch => async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.9.0',
              assets: [
                {
                  name: macAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${macAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${dmgSha}  ${macAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(dmgBytes);
      };

      const symlinkParentRoot = createTempDir('upd-sym-parent-');
      const appsSymlinkDir = path.join(symlinkParentRoot, 'ApplicationsLink');
      fs.symlinkSync(realAppsDir, appsSymlinkDir, 'dir');

      const macSymlinkParentUpdater = new AppUpdaterService({
        currentVersion: '1.8.0',
        platform: 'darwin',
        arch: 'arm64',
        darwinAppPath: path.join(appsSymlinkDir, 'Claude-VM.app'),
        stagingParentDir: stageRoot,
        fetchImpl: makeMacFetch(),
      });
      await expect(macSymlinkParentUpdater.downloadAndInstallUpdate()).rejects.toThrow(/symlink/i);

      const symlinkTargetApp = path.join(realAppsDir, 'Claude-VM.app');
      const victimDir = createTempDir('upd-victim-app-');
      fs.symlinkSync(victimDir, symlinkTargetApp, 'dir');

      const macSymlinkTargetUpdater = new AppUpdaterService({
        currentVersion: '1.8.0',
        platform: 'darwin',
        arch: 'arm64',
        darwinAppPath: symlinkTargetApp,
        stagingParentDir: stageRoot,
        fetchImpl: makeMacFetch(),
      });
      await expect(macSymlinkTargetUpdater.downloadAndInstallUpdate()).rejects.toThrow(/symlink/i);

      // 3. Linux installLinuxAppImage rejects symlink parent, symlink target, directory target, and UID mismatch
      const makeLinuxFetch = (): typeof fetch => async (url) => {
        const u = String(url);
        if (u === GITHUB_LATEST_RELEASE_API) {
          return new Response(
            JSON.stringify({
              tag_name: 'v1.9.0',
              assets: [
                {
                  name: linuxAsset,
                  browser_download_url: `https://objects.githubusercontent.com/${linuxAsset}`,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://objects.githubusercontent.com/SHA256SUMS.txt',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.endsWith('SHA256SUMS.txt')) {
          return new Response(`${elfSha}  ${linuxAsset}\n`, { status: 200 });
        }
        return makeBinaryResponse(elfBytes);
      };

      // 3a. Symlink parent dir
      const linuxParentLink = path.join(symlinkParentRoot, 'LinuxBinLink');
      fs.symlinkSync(validLinuxDir, linuxParentLink, 'dir');
      const linuxSymParentUpdater = new AppUpdaterService({
        currentVersion: '1.8.0',
        platform: 'linux',
        arch: 'x64',
        env: { APPIMAGE: path.join(linuxParentLink, 'Claude-VM.AppImage') },
        stagingParentDir: stageRoot,
        fetchImpl: makeLinuxFetch(),
      });
      await expect(linuxSymParentUpdater.downloadAndInstallUpdate()).rejects.toThrow(/symlink/i);

      // 3b. Symlink target file
      const linuxSymDir = createTempDir('upd-linux-symtarget-');
      const victimFile = path.join(linuxSymDir, 'victim.bin');
      fs.writeFileSync(victimFile, 'keep-me');
      const symAppImage = path.join(linuxSymDir, 'Claude-VM.AppImage');
      fs.symlinkSync(victimFile, symAppImage);
      const linuxSymTargetUpdater = new AppUpdaterService({
        currentVersion: '1.8.0',
        platform: 'linux',
        arch: 'x64',
        env: { APPIMAGE: symAppImage },
        stagingParentDir: stageRoot,
        fetchImpl: makeLinuxFetch(),
      });
      await expect(linuxSymTargetUpdater.downloadAndInstallUpdate()).rejects.toThrow(/symlink/i);
      expect(fs.readFileSync(victimFile, 'utf8')).toBe('keep-me');

      // 3c. Directory target instead of regular file
      const dirAsAppImage = path.join(linuxSymDir, 'DirInsteadOfFile.AppImage');
      fs.mkdirSync(dirAsAppImage);
      const linuxDirTargetUpdater = new AppUpdaterService({
        currentVersion: '1.8.0',
        platform: 'linux',
        arch: 'x64',
        env: { APPIMAGE: dirAsAppImage },
        stagingParentDir: stageRoot,
        fetchImpl: makeLinuxFetch(),
      });
      await expect(linuxDirTargetUpdater.downloadAndInstallUpdate()).rejects.toThrow(
        /regular file/i,
      );

      // 3d. UID mismatch on existing AppImage target
      if (typeof process.getuid === 'function') {
        const getuidSpy = vi
          .spyOn(process, 'getuid')
          .mockReturnValue(process.getuid() + 9999);
        try {
          const linuxUidMismatchUpdater = new AppUpdaterService({
            currentVersion: '1.8.0',
            platform: 'linux',
            arch: 'x64',
            env: { APPIMAGE: validAppImagePath },
            stagingParentDir: stageRoot,
            fetchImpl: makeLinuxFetch(),
          });
          await expect(linuxUidMismatchUpdater.downloadAndInstallUpdate()).rejects.toThrow(/UID/i);
        } finally {
          getuidSpy.mockRestore();
        }
      }
    }
  });
});
