import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  ProfileSchema,
  resolveAlignedGeoLocale,
  type Profile,
} from '@claudedeck/shared';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  LimaVmOrchestrator,
  WsVncBridge,
  buildEnsureBaseVmCommand,
  buildReadVncAuthSecretCommand,
  buildStageBundleToLimaCommand,
  buildStartProfileNamespaceCommand,
  buildStopProfileNamespaceCommand,
  detectHostRuntimeCapabilities,
  generateLinuxNativeNetnsPlan,
  generateWindowsWsl2BootstrapScript,
  materializeProfileBundle,
  resolveProfileBundleDir,
} from './index.js';

const execFileAsync = promisify(execFile);

function createTestProfile(overrides: Partial<Profile> = {}): Profile {
  const now = new Date().toISOString();
  const base = ProfileSchema.parse({
    id: crypto.randomUUID(),
    name: 'Tokyo Ops Profile',
    group: 'Operations',
    tags: ['netns'],
    notes: '',
    accentColor: '#10b981',
    runtimeMode: 'local-container',
    fingerprint: {
      hostname: 'WS-T14G4-9B1C',
      machineId: '11223344556677889900aabbccddeeff',
      hardwareUuid: crypto.randomUUID(),
      macAddress: '02:7b:3c:4d:5e:6f',
      gatewayMacAddress: '02:7b:3c:4d:5e:6e',
      smbios: {
        vendor: 'Lenovo',
        productModel: 'ThinkPad T14 Gen 4',
        systemSerial: 'PF4A9B8C7D6E',
        boardSerial: 'MB9A8B7C6D5E',
        chassisSerial: 'CH1A2B3C4D5E',
      },
      guestUsers: {
        workspaceUser: 'ops_kai',
        workspaceHome: '/home/ops_kai',
        browserUser: 'web_kai',
        browserHome: '/home/web_kai',
      },
      audioDevice: {
        vendor: 'Steinberg',
        model: 'UR22C USB',
        sinkName: 'usb_steinberg_ur22c',
        description: 'Steinberg UR22C USB Audio Interface',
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
        extensionName: 'Window Layout Helper',
        extensionId: 'abcdefghijklmnopabcdefghijklmnop',
      },
      createdAt: now,
      rotatedAt: now,
    },
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedTimezone: 'Asia/Tokyo',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
    },
    proxy: {
      mode: 'node',
      targetId: 'node-jp-tyo-01',
      expectedCountryCode: 'JP',
      dedicatedMixedPort: 24104,
      dedicatedDnsPort: 25104,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {},
    status: 'stopped',
    lastError: null,
    createdAt: now,
    updatedAt: now,
  });

  return { ...base, ...overrides };
}

async function createFakeBin(dir: string, name: string, executable = true): Promise<string> {
  const fullPath = path.join(dir, name);
  await fs.promises.writeFile(fullPath, '#!/bin/sh\nexit 0\n', 'utf8');
  await fs.promises.chmod(fullPath, executable ? 0o755 : 0o644);
  return fullPath;
}

describe('platform-drivers & guest provisioning', () => {
  let tempRoot: string;

  beforeEach(async () => {
    tempRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-platform-test-'));
  });

  afterEach(async () => {
    await fs.promises.rm(tempRoot, { recursive: true, force: true });
  });

  it('re-exports WsVncBridge from @claudedeck/runtime-driver', () => {
    expect(typeof WsVncBridge).toBe('function');
  });

  it('detectHostRuntimeCapabilities probes tools via fixed paths without shell across macOS, Linux, and Windows', async () => {
    const macBins = path.join(tempRoot, 'mac-bins');
    const linuxFullBins = path.join(tempRoot, 'linux-full');
    const linuxPartialBins = path.join(tempRoot, 'linux-partial');
    const winSys32 = path.join(tempRoot, 'win-sys32');
    const emptyBins = path.join(tempRoot, 'empty-bins');
    await Promise.all([
      fs.promises.mkdir(macBins, { recursive: true }),
      fs.promises.mkdir(linuxFullBins, { recursive: true }),
      fs.promises.mkdir(linuxPartialBins, { recursive: true }),
      fs.promises.mkdir(winSys32, { recursive: true }),
      fs.promises.mkdir(emptyBins, { recursive: true }),
    ]);

    const fakeLimactl = await createFakeBin(macBins, 'limactl');
    const fakeMihomo = await createFakeBin(macBins, 'mihomo');

    const macCaps = detectHostRuntimeCapabilities({
      platform: 'darwin',
      arch: 'arm64',
      extraBinDirs: [macBins],
      standardBinDirs: [],
    });
    expect(macCaps.platform).toBe('darwin');
    expect(macCaps.arch).toBe('arm64');
    expect(macCaps.hasLimactl).toBe(true);
    expect(macCaps.limactlPath).toBe(fakeLimactl);
    expect(macCaps.hasMihomo).toBe(true);
    expect(macCaps.mihomoPath).toBe(fakeMihomo);
    expect(macCaps.hasDocker).toBe(false);
    expect(macCaps.hasNativeNetns).toBe(false);
    expect(macCaps.hasWsl).toBe(false);
    expect(macCaps.supportsNativeIsolatedWindow).toBe(true);
    expect(macCaps.recommendedMode).toBe('local-container');

    // Linux with unshare + ip + nft (no limactl) -> local-container via native netns
    await Promise.all([
      createFakeBin(linuxFullBins, 'unshare'),
      createFakeBin(linuxFullBins, 'ip'),
      createFakeBin(linuxFullBins, 'nft'),
      createFakeBin(linuxFullBins, 'docker'),
    ]);
    const linuxCaps = detectHostRuntimeCapabilities({
      platform: 'linux',
      arch: 'x64',
      extraBinDirs: [linuxFullBins],
      standardBinDirs: [],
    });
    expect(linuxCaps.hasNativeNetns).toBe(true);
    expect(linuxCaps.hasDocker).toBe(true);
    expect(linuxCaps.hasLimactl).toBe(false);
    expect(linuxCaps.supportsNativeIsolatedWindow).toBe(true);
    expect(linuxCaps.recommendedMode).toBe('local-container');

    // Linux missing nft -> native netns unavailable -> preview-sandbox
    await Promise.all([
      createFakeBin(linuxPartialBins, 'unshare'),
      createFakeBin(linuxPartialBins, 'ip'),
    ]);
    const linuxPartialCaps = detectHostRuntimeCapabilities({
      platform: 'linux',
      arch: 'x64',
      extraBinDirs: [linuxPartialBins],
      standardBinDirs: [],
    });
    expect(linuxPartialCaps.hasNativeNetns).toBe(false);
    expect(linuxPartialCaps.recommendedMode).toBe('preview-sandbox');

    // Windows with wsl.exe present
    await createFakeBin(winSys32, 'wsl.exe', false);
    const winCaps = detectHostRuntimeCapabilities({
      platform: 'win32',
      arch: 'x64',
      extraBinDirs: [],
      standardBinDirs: [],
      windowsSystem32Dir: winSys32,
    });
    expect(winCaps.hasWsl).toBe(true);
    expect(winCaps.hasNativeNetns).toBe(false);
    expect(winCaps.supportsNativeIsolatedWindow).toBe(true);
    expect(winCaps.recommendedMode).toBe('preview-sandbox');

    // No runtimes installed -> preview-sandbox
    const bareCaps = detectHostRuntimeCapabilities({
      platform: 'darwin',
      arch: 'arm64',
      extraBinDirs: [emptyBins],
      standardBinDirs: [],
    });
    expect(bareCaps.hasLimactl).toBe(false);
    expect(bareCaps.hasDocker).toBe(false);
    expect(bareCaps.hasMihomo).toBe(false);
    expect(bareCaps.supportsNativeIsolatedWindow).toBe(true);
    expect(bareCaps.recommendedMode).toBe('preview-sandbox');
  });

  it('builds safe LimaVmOrchestrator command specs and executes strictly with buildIsolatedHostToolEnv (never process.env)', async () => {
    const profileId = '12345678-1234-4234-8234-123456789abc';
    const ensureSpec = buildEnsureBaseVmCommand(
      'claudedeck-base',
      '/var/lib/claudedeck/lima-base.yaml',
      '/opt/homebrew/bin/limactl',
    );
    expect(ensureSpec.binary).toBe('/opt/homebrew/bin/limactl');
    expect(ensureSpec.requiresShell).toBe(false);
    expect(ensureSpec.args).toEqual([
      'start',
      '--tty=false',
      '--name=claudedeck-base',
      '/var/lib/claudedeck/lima-base.yaml',
    ]);

    const startSpec = buildStartProfileNamespaceCommand(
      'claudedeck-base',
      `/var/lib/claudedeck/${profileId}`,
    );
    expect(startSpec.requiresShell).toBe(false);
    expect(startSpec.args).toEqual([
      'shell',
      '--workdir',
      '/',
      'claudedeck-base',
      '--',
      'sudo',
      '-n',
      '/opt/claudedeck/guest/profile-netns-init.sh',
      '--env-file',
      `/var/lib/claudedeck/${profileId}/bootstrap.env`,
    ]);

    const stageSpecs = buildStageBundleToLimaCommand(
      'claudedeck-base',
      `/tmp/host-bundles/${profileId}`,
      profileId,
    );
    expect(stageSpecs).toHaveLength(3);
    expect(stageSpecs.every((s) => s.requiresShell === false)).toBe(true);
    const expectedStageDir = `/tmp/claudedeck-stage-${profileId}`;

    // Step 1: Remove any leftover temporary staging dir to avoid nested <id>/<id> on re-staging
    expect(stageSpecs[0]!.args).toContain('shell');
    expect(stageSpecs[0]!.args).toContain('sudo');
    expect(stageSpecs[0]!.args).toContain('-n');
    expect(stageSpecs[0]!.args.slice(-3)).toEqual(['-rf', '--', expectedStageDir]);

    // Step 2: Copy host bundle into temporary /tmp staging dir (never directly into root-owned /var/lib/claudedeck)
    expect(stageSpecs[1]!.args).toEqual([
      'copy',
      '-r',
      `/tmp/host-bundles/${profileId}`,
      `claudedeck-base:${expectedStageDir}`,
    ]);

    // Step 3: Atomically install into root-owned 0700 /var/lib/claudedeck/<profileId> via sudo -n
    expect(stageSpecs[2]!.args).toContain('shell');
    expect(stageSpecs[2]!.args).toContain('sudo');
    expect(stageSpecs[2]!.args).toContain('-n');
    expect(stageSpecs[2]!.args.slice(-2)).toEqual([profileId, expectedStageDir]);
    const installScriptArg = stageSpecs[2]!.args[stageSpecs[2]!.args.indexOf('-c') + 1] ?? '';
    expect(installScriptArg).toContain('TARGET_DIR="/var/lib/claudedeck/${PROFILE_ID}"');
    expect(installScriptArg).toContain('mv "${TMP_TARGET}" "${TARGET_DIR}"');
    expect(installScriptArg).toContain('rm -rf "${PREV_TARGET}" "${STAGE_DIR}"');

    const stopSpec = buildStopProfileNamespaceCommand('claudedeck-base', profileId);
    expect(stopSpec.requiresShell).toBe(false);
    expect(stopSpec.args).toContain('/usr/bin/env');
    expect(stopSpec.args).toContain('-i');
    expect(stopSpec.args.slice(-3)).toEqual([profileId, 'cd_prof_12345678', 'vh_12345678']);
    const stopScriptArg = stopSpec.args[stopSpec.args.indexOf('-c') + 1] ?? '';
    expect(stopScriptArg).toContain('pkill -KILL -P "${PROC_PID}"');
    expect(stopScriptArg).toContain('kill -KILL "${PROC_PID}"');

    // Guardrails reject flag injection, shell metacharacters, and path traversal
    expect(() => buildEnsureBaseVmCommand('--bad-vm', '/tmp/a.yaml')).toThrow();
    expect(() => buildEnsureBaseVmCommand('vm;rm -rf /', '/tmp/a.yaml')).toThrow();
    expect(() => buildStartProfileNamespaceCommand('valid-vm', '/tmp/../etc')).toThrow();
    expect(() => buildStopProfileNamespaceCommand('valid-vm', 'not;valid')).toThrow();

    // Verify safe executor NEVER inherits host process.env secrets
    const prevKey = process.env.ANTHROPIC_API_KEY;
    const prevSsh = process.env.SSH_AUTH_SOCK;
    process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret-must-not-leak';
    process.env.SSH_AUTH_SOCK = '/tmp/host-ssh.sock';

    const recordedCalls: Array<{
      binary: string;
      args: readonly string[];
      env: Record<string, string>;
      shell: false;
    }> = [];

    try {
      const scratchRoot = path.join(tempRoot, 'lima-scratch');
      const orchestrator = new LimaVmOrchestrator({
        limactlPath: '/opt/homebrew/bin/limactl',
        scratchRootDir: scratchRoot,
        tz: 'America/New_York',
        posixLocale: 'en_US.UTF-8',
        commandRunner: async (binary, args, opts) => {
          recordedCalls.push({ binary, args, env: opts.env, shell: opts.shell });
          return { stdout: 'ok', stderr: '' };
        },
      });

      const res = await orchestrator.ensureBaseVm(
        'claudedeck-base',
        '/var/lib/claudedeck/lima-base.yaml',
      );
      expect(res.stdout).toBe('ok');
      expect(recordedCalls).toHaveLength(1);
      const call = recordedCalls[0]!;
      expect(call.shell).toBe(false);
      expect(call.env.ANTHROPIC_API_KEY).toBeUndefined();
      expect(call.env.SSH_AUTH_SOCK).toBeUndefined();
      expect(call.env.HOME).toBe(scratchRoot);
      expect(call.env.USER).toBe('claudedeck');
      expect(call.env.TZ).toBe('America/New_York');
      expect(call.env.LANG).toBe('en_US.UTF-8');
      expect(call.env.LC_ALL).toBe('en_US.UTF-8');

      // Also verify stageBundleToLima executes all 3 steps cleanly with isolated env
      const stageResults = await orchestrator.stageBundleToLima(
        'claudedeck-base',
        `/tmp/host-bundles/${profileId}`,
        profileId,
      );
      expect(stageResults).toHaveLength(3);
      expect(recordedCalls).toHaveLength(4);
      expect(recordedCalls[2]!.args).toEqual([
        'copy',
        '-r',
        `/tmp/host-bundles/${profileId}`,
        `claudedeck-base:/tmp/claudedeck-stage-${profileId}`,
      ]);
    } finally {
      if (prevKey === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = prevKey;
      if (prevSsh === undefined) delete process.env.SSH_AUTH_SOCK;
      else process.env.SSH_AUTH_SOCK = prevSsh;
    }
  });

  it('generates direct Linux native netns plan (nft fail-closed before unshare) and hardened Windows WSL2 PowerShell bootstrap script', async () => {
    const profile = createTestProfile();
    const alignedGeo = resolveAlignedGeoLocale(
      { timezone: 'Asia/Tokyo', countryCode: 'JP' },
      'en_US',
    );
    const workRootDir = path.join(tempRoot, 'work');
    const expectedBundleDir = resolveProfileBundleDir(workRootDir, profile.id);
    const bundle = await materializeProfileBundle(
      workRootDir,
      profile,
      alignedGeo,
      {
        HOME: profile.fingerprint.guestUsers.workspaceHome,
        USER: profile.fingerprint.guestUsers.workspaceUser,
        TZ: 'Asia/Tokyo',
        LANG: 'en_US.UTF-8',
        LC_ALL: 'en_US.UTF-8',
      },
      {
        hostHomeDir: path.join(tempRoot, 'fake-home'),
        stateDirOverride: expectedBundleDir,
      },
    );

    const bootstrapRaw = await fs.promises.readFile(bundle.bootstrapEnvPath, 'utf8');
    expect(bootstrapRaw).toContain(`PROFILE_STATE_DIR=${expectedBundleDir}\n`);
    expect(bootstrapRaw).toContain(`NFT_CONF_PATH=${expectedBundleDir}/nftables.conf\n`);
    expect(bootstrapRaw).toContain(`CHROMIUM_FLAGS_PATH=${expectedBundleDir}/chromium-flags.json\n`);
    expect(fs.existsSync(`${expectedBundleDir}/nftables.conf`)).toBe(true);
    expect(fs.existsSync(`${expectedBundleDir}/chromium-flags.json`)).toBe(true);

    const linuxPlan = generateLinuxNativeNetnsPlan(profile, bundle);
    expect(linuxPlan.profileId).toBe(profile.id);
    expect(linuxPlan.netnsName).toMatch(/^cd_prof_[0-9a-f]{8}$/);
    expect(linuxPlan.vethHost).toMatch(/^vh_[0-9a-f]{8}$/);
    expect(linuxPlan.vethGuest).toBe('eth0');
    expect(linuxPlan.proxyGatewayIp).toBe('10.200.5.1');
    expect(linuxPlan.guestIp).toBe('10.200.5.2');
    expect(linuxPlan.gatewayListener).toEqual({
      slot: 5,
      proxyGatewayIp: '10.200.5.1',
      dedicatedMixedPort: 24104,
      dedicatedDnsPort: 25104,
      mihomoListenAddress: '10.200.5.1',
      guestIp: '10.200.5.2',
      vncPort: 5910,
      browserVncPort: 5911,
      workspaceVncTarget: '10.200.5.2:5910',
      browserVncTarget: '10.200.5.2:5911',
    });
    expect(linuxPlan.operatorNotes.some((n) => n.includes('listenAddress=10.200.5.1'))).toBe(true);
    expect(linuxPlan.operatorNotes.some((n) => n.includes('targetHost=10.200.5.2'))).toBe(true);
    const nftRaw = await fs.promises.readFile(bundle.nftablesPath, 'utf8');
    expect(nftRaw).toContain(
      'iifname "eth0" ip saddr 10.200.5.1 tcp dport { 5910, 5911 } ct state new accept',
    );
    expect(linuxPlan.macAddress).toBe(profile.fingerprint.macAddress);
    expect(linuxPlan.setupCommands.every((c) => c.requiresShell === false)).toBe(true);
    expect(linuxPlan.teardownCommands.every((c) => c.requiresShell === false)).toBe(true);

    // Verify fail-closed ordering: nft -f loads BEFORE unshare enters userland,
    // and unshare uses --mount-proc, --kill-child=SIGKILL, and drops privileges via runuser
    const nftIdx = linuxPlan.setupCommands.findIndex(
      (c) => c.args.includes('nft') && c.args.includes(bundle.nftablesPath),
    );
    const unshareIdx = linuxPlan.setupCommands.findIndex((c) => c.args.includes('unshare'));
    expect(nftIdx).toBeGreaterThan(-1);
    expect(unshareIdx).toBeGreaterThan(nftIdx);
    const unshareCmd = linuxPlan.setupCommands[unshareIdx]!;
    expect(unshareCmd.args).toContain('--mount-proc');
    expect(unshareCmd.args).toContain('--kill-child=SIGKILL');
    expect(unshareCmd.args).toContain('runuser');
    expect(unshareCmd.args).toContain(profile.fingerprint.guestUsers.workspaceUser);
    expect(unshareCmd.description).toContain('bootstrapCommand');
    expect(linuxPlan.bootstrapCommand.binary).toBe('/opt/claudedeck/guest/profile-netns-init.sh');
    expect(linuxPlan.bootstrapCommand.args).toEqual(['--env-file', bundle.bootstrapEnvPath]);

    // When bundle was materialized without stateDirOverride, generateLinuxNativeNetnsPlan passes --state-dir <bundleDir>
    const defaultBundle = await materializeProfileBundle(
      path.join(tempRoot, 'work-default'),
      profile,
      alignedGeo,
      {
        HOME: profile.fingerprint.guestUsers.workspaceHome,
        USER: profile.fingerprint.guestUsers.workspaceUser,
        TZ: 'Asia/Tokyo',
        LANG: 'en_US.UTF-8',
        LC_ALL: 'en_US.UTF-8',
      },
      { hostHomeDir: path.join(tempRoot, 'fake-home') },
    );
    const fallbackPlan = generateLinuxNativeNetnsPlan(profile, defaultBundle);
    expect(fallbackPlan.bootstrapCommand.args).toEqual([
      '--env-file',
      defaultBundle.bootstrapEnvPath,
      '--state-dir',
      defaultBundle.bundleDir,
    ]);

    // Verify Windows WSL2 Debian 13 PowerShell bootstrap script
    const wslScript = generateWindowsWsl2BootstrapScript(profile, bundle);
    expect(wslScript).toContain("Set-StrictMode -Version Latest");
    expect(wslScript).toContain("$env:WSLENV = ''");
    expect(wslScript).toContain('enabled = false');
    expect(wslScript).toContain('appendWindowsPath = false');
    expect(wslScript).toContain('ClaudeDeck-Debian13');
    expect(wslScript).toContain(profile.id);
    expect(wslScript).toContain('profile-netns-init.sh');
    expect(wslScript).toContain(`$GuestIp = '${bundle.guestIp}'`);
    expect(wslScript).toContain(`$WorkspaceVncPort = ${bundle.vncPort}`);
    expect(wslScript).toContain(`$BrowserVncPort = ${bundle.browserVncPort}`);
    expect(wslScript).toContain(
      'Workspace=$GuestIp:$WorkspaceVncPort Browser=$GuestIp:$BrowserVncPort',
    );
    expect(wslScript).not.toContain('Workspace=127.0.0.1:');
    expect(wslScript).not.toContain('Browser=127.0.0.1:');

    // Verify wsl --terminate executes AFTER writing /etc/wsl.conf and BEFORE staging artifacts
    const writeWslConfIdx = wslScript.indexOf('/etc/wsl.conf');
    const terminateIdx = wslScript.indexOf('& $WslExe --terminate $DistroName');
    const stagingLoopIdx = wslScript.indexOf('foreach ($ArtifactName in $BundleArtifacts)');
    expect(writeWslConfIdx).toBeGreaterThan(-1);
    expect(terminateIdx).toBeGreaterThan(writeWslConfIdx);
    expect(stagingLoopIdx).toBeGreaterThan(terminateIdx);

    // Verify bit-for-bit UTF-8/LF artifact staging via Base64 with CRLF stripping (tr -d '\r\n' | base64 -d)
    expect(wslScript).toContain('[System.IO.File]::ReadAllBytes($LocalArtifactPath)');
    expect(wslScript).toContain('[System.Convert]::ToBase64String(');
    expect(wslScript).toContain("tr -d '\\r\\n' | base64 -d > /etc/wsl.conf");
    expect(wslScript).toContain("tr -d '\\r\\n' | base64 -d > \"$1\"");
    expect(wslScript).not.toContain('ReadAllText');

    // Verify generateLinuxNativeNetnsPlan fails closed if resolvedTimezone or resolvedLocale is missing/invalid
    const missingTzProfile = createTestProfile({
      geo: {
        ...profile.geo,
        resolvedTimezone: null,
      },
    });
    expect(() => generateLinuxNativeNetnsPlan(missingTzProfile, bundle)).toThrow(
      /resolvedTimezone/i,
    );

    const invalidTzProfile = createTestProfile({
      geo: {
        ...profile.geo,
        resolvedTimezone: '+09:00',
      },
    });
    expect(() => generateLinuxNativeNetnsPlan(invalidTzProfile, bundle)).toThrow(
      /resolvedTimezone/i,
    );

    const invalidLocaleProfile = createTestProfile({
      geo: {
        ...profile.geo,
        resolvedLocale: 'zh_CN.UTF-8',
      },
    });
    expect(() => generateLinuxNativeNetnsPlan(invalidLocaleProfile, bundle)).toThrow(
      /resolvedLocale/i,
    );

    // Explicit opt-in zh_CN profile succeeds in generateLinuxNativeNetnsPlan and emits LANG=zh_CN.UTF-8
    const optInZhProfile = createTestProfile({
      geo: {
        ...profile.geo,
        localeMode: 'zh_CN',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'zh-CN',
      },
    });
    const zhPlan = generateLinuxNativeNetnsPlan(optInZhProfile, bundle);
    const zhUnshareCmd = zhPlan.setupCommands.find((cmd) => cmd.args.includes('unshare'));
    expect(zhUnshareCmd?.args).toContain('LANG=zh_CN.UTF-8');
    expect(zhUnshareCmd?.args).toContain('LC_ALL=zh_CN.UTF-8');
  });

  it('validates guest/install-claude-guest.sh syntax and golden-image template cleanup', async () => {
    const guestScriptPath = path.resolve(__dirname, '../../../guest/install-claude-guest.sh');
    const content = await fs.promises.readFile(guestScriptPath, 'utf8');

    expect(content).toContain('set -euo pipefail');
    expect(content).toContain('nftables');
    expect(content).toContain('iproute2');
    expect(content).toContain('tigervnc-standalone-server');
    expect(content).toContain('chromium');
    expect(content).toContain('pulseaudio');
    expect(content).toContain('dbus-x11');
    expect(content).toContain('@anthropic-ai/claude-code');
    expect(content).toContain('claude-desktop');
    expect(content).toContain('"zh_CN.UTF-8"');
    expect(content).toContain('--prepare-template');
    expect(content).toContain('truncate -s 0 /etc/machine-id');
    expect(content).toContain('rm -f /var/lib/dbus/machine-id');
    expect(content).toContain("^https://[A-Za-z0-9._:/-]+$");
    expect(content).toContain("--proto '=https' --tlsv1.2 -fsSL");
    expect(content).toContain('trap - RETURN');
    expect(content).toContain('mv -f "${ANTHROPIC_SOURCES_PATH}" "${ANTHROPIC_SOURCES_PATH}.disabled"');
    expect(content).toContain('find /tmp /var/tmp -mindepth 1 -delete');

    const { stderr } = await execFileAsync('bash', ['-n', guestScriptPath]);
    expect(stderr).toBe('');

    const netnsInitPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const netnsInitContent = await fs.promises.readFile(netnsInitPath, 'utf8');
    expect(netnsInitContent).toContain("assert_regex \"POSIX_LOCALE\" \"${POSIX_LOCALE}\" '^(en_[A-Z]{2}|zh_CN)\\.UTF-8$'");
    expect(netnsInitContent).toContain("assert_regex \"BROWSER_LANG\" \"${BROWSER_LANG}\" '^(en-[A-Z]{2}|zh-CN)$'");
    expect(netnsInitContent).toContain('HOST_PROXY_UPSTREAM');
    expect(netnsInitContent).toContain('mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp');
    expect(netnsInitContent).toContain('bindfs --force-user="${WORKSPACE_USER}"');
    expect(netnsInitContent).toContain('workspace.vncsecret');
    expect(netnsInitContent).toContain('-AlwaysShared');
    expect(netnsInitContent).toContain('-SendPrimary=0');
    expect(netnsInitContent).toContain('-SetPrimary=0');
    expect(netnsInitContent).toContain('XDG_CURRENT_DESKTOP="XFCE"');
    expect(netnsInitContent).not.toContain('XDG_CURRENT_DESKTOP="GNOME"');
    expect(netnsInitContent).toContain('gnome-keyring-daemon --unlock --daemonize --components=secrets');
    expect(netnsInitContent).toContain('--force-device-scale-factor="${SCREEN_SCALE}"');
    expect(netnsInitContent).not.toContain('claude-desktop --no-sandbox --disable-gpu --disable-dev-shm-usage --proxy-server=');
    const { stderr: netnsStderr } = await execFileAsync('bash', ['-n', netnsInitPath]);
    expect(netnsStderr).toBe('');
  });

  it('materializes HOST_PROXY_UPSTREAM in bootstrap.env and validates buildReadVncAuthSecretCommand & /run PID stop cleanup', async () => {
    const profile = createTestProfile();
    const fakeHome = path.join(tempRoot, 'fake-home');
    const workRoot = path.join(tempRoot, 'work-root');
    const alignedGeo = resolveAlignedGeoLocale({ timezone: 'America/New_York', localeMode: 'en_US' });
    const bundle = await materializeProfileBundle(
      workRoot,
      profile,
      alignedGeo,
      {
        HOME: profile.fingerprint.guestUsers.workspaceHome,
        USER: profile.fingerprint.guestUsers.workspaceUser,
        TZ: alignedGeo.tz,
        LANG: alignedGeo.posixLocale,
        LC_ALL: alignedGeo.posixLocale,
      },
      {
        hostHomeDir: fakeHome,
        hostProxyUpstream: '192.168.5.2',
      },
    );
    const bootEnv = await fs.promises.readFile(bundle.bootstrapEnvPath, 'utf8');
    expect(bootEnv).toContain('HOST_PROXY_UPSTREAM=192.168.5.2\n');

    await expect(
      materializeProfileBundle(
        workRoot,
        profile,
        alignedGeo,
        { TZ: alignedGeo.tz, LANG: alignedGeo.posixLocale, LC_ALL: alignedGeo.posixLocale },
        { hostHomeDir: fakeHome, hostProxyUpstream: 'not-an-ip' },
      ),
    ).rejects.toThrow(/hostProxyUpstream/i);

    const readSpec = buildReadVncAuthSecretCommand('claudedeck-base', profile.id, '/opt/homebrew/bin/limactl');
    expect(readSpec.binary).toBe('/opt/homebrew/bin/limactl');
    expect(readSpec.requiresShell).toBe(false);
    expect(readSpec.args).toContain(`/var/lib/claudedeck/${profile.id}/auth/workspace.vncsecret`);
    expect(() => buildReadVncAuthSecretCommand('claudedeck-base', '../etc/passwd')).toThrow(/Invalid profileId/i);

    const stopSpec = buildStopProfileNamespaceCommand('claudedeck-base', profile.id);
    const stopScript = stopSpec.args.find((a) => a.includes('STOP') || a.includes('socat-proxy.pid')) ?? '';
    expect(stopScript).toContain('/run/claudedeck/${PROFILE_ID}');
    expect(stopScript).toContain('socat-proxy.pid');
    expect(stopScript).toContain('socat-dns-udp.pid');
    expect(stopScript).toContain('socat-dns-tcp.pid');
    expect(stopScript).toContain('socat-vnc.pid');
  });

  it('enforces fail-closed claudedeck-code-shell --pid entry, :53 DNS socat forwarders, lossless per-profile homes, /etc/passwd+/etc/group filtering, and /var/lib/claudedeck+/opt/claudedeck masking', async () => {
    const netnsInitPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const nftTmplPath = path.resolve(__dirname, '../../../guest/nftables-failclosed.nft.tmpl');
    const [netnsInit, nftTmpl] = await Promise.all([
      fs.promises.readFile(netnsInitPath, 'utf8'),
      fs.promises.readFile(nftTmplPath, 'utf8'),
    ]);

    // 1. nftables-failclosed.nft.tmpl synced with bundle-generator.ts
    expect(nftTmpl).toContain('iifname "lo" tcp dport {{VNC_PORT}} accept');
    expect(nftTmpl).toContain('tcp dport { {{VNC_PORT}}, ${BROWSER_VNC_PORT} } ct state new accept');

    // 2. Native :53 DNS UDP + TCP socat forwarders & teardown
    expect(netnsInit).toContain('"UDP4-LISTEN:${DNS_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork"');
    expect(netnsInit).toContain('"UDP4:${HOST_PROXY_UPSTREAM}:${DNS_PORT}"');
    expect(netnsInit).toContain('"TCP-LISTEN:${DNS_PORT},bind=${PROXY_GATEWAY_IP},reuseaddr,fork"');
    expect(netnsInit).toContain('"TCP:${HOST_PROXY_UPSTREAM}:${DNS_PORT}"');
    expect(netnsInit).toContain('socat-dns-udp.pid');
    expect(netnsInit).toContain('socat-dns-tcp.pid');

    // 3. Lossless per-profile homes + stale UID wipe + legacy migration + clean /home tmpfs + /usr/local/libexec/desktop-helpers + masking
    expect(netnsInit).toContain('install -d -m 0700 -o root -g root "${PROFILE_BIN_DIR}"');
    expect(netnsInit).toContain('chmod 0700 "${CODE_WRAPPER_PATH}"');
    expect(netnsInit).toContain('if [[ -d /var/lib/claudedeck ]]; then');
    expect(netnsInit).toContain('options edns0 trust-ad single-request use-vc');
    expect(netnsInit).toContain('PROFILE_AUTH_DIR="${PROFILE_AUTH_DIR}"');
    expect(netnsInit).toContain('PROFILE_AUTH_DIR="${PROFILE_AUTH_DIR:-${PROFILE_STATE_DIR}/auth}"');
    expect(netnsInit).toContain('rm -rf --one-file-system -- "${WS_PERSIST_HOME}"');
    expect(netnsInit).toContain('rm -rf --one-file-system -- "${BR_PERSIST_HOME}"');
    expect(netnsInit).toContain('WS_PERSIST_HOME="${PROFILE_HOMES_DIR}/ws"');
    expect(netnsInit).toContain('BR_PERSIST_HOME="${PROFILE_HOMES_DIR}/br"');
    expect(netnsInit).toContain('.claudedeck-migrated-profile');
    expect(netnsInit).toContain('mount -t tmpfs -o mode=0755,size=64m tmpfs /home');
    expect(netnsInit).toContain('mount --bind "${PROFILE_STATE_DIR}/homes/ws" "/home/${WORKSPACE_USER}"');
    expect(netnsInit).toContain('mount --bind "${PROFILE_STATE_DIR}/homes/br" "/home/${BROWSER_USER}"');
    expect(netnsInit).toContain('safe_bind_etc "${ETC_OVERLAY_DIR}/passwd" /etc/passwd');
    expect(netnsInit).toContain('safe_bind_etc "${ETC_OVERLAY_DIR}/group" /etc/group');
    expect(netnsInit).toContain('safe_bind_etc "${ETC_OVERLAY_DIR}/subuid" /etc/subuid');
    expect(netnsInit).toContain('safe_bind_etc "${ETC_OVERLAY_DIR}/subgid" /etc/subgid');
    expect(netnsInit).toContain('MOUNTS_MANIFEST_PATH="${PROFILE_STATE_DIR}/mounts.manifest"');
    expect(netnsInit).toContain('local mount_src="${SESSION_RUN_DIR}/mnt-src/${alias_name}"');
    expect(netnsInit).toContain('fsname=projectfs');
    expect(netnsInit).toContain('umount -l "${SESSION_RUN_DIR}/mnt-src" && rmdir "${SESSION_RUN_DIR}/mnt-src"');
    expect(netnsInit).toContain('--perms=a-w');
    expect(netnsInit).toContain('mount -o remount,bind,ro "/workspace/projects/${alias_name}"');
    expect(netnsInit).toContain('GUEST_HELPERS_DIR="/usr/local/libexec/desktop-helpers"');
    expect(netnsInit).toContain('--user-data-dir="${WORKSPACE_HOME}/.config/chromium-oauth"');
    expect(netnsInit).toContain('chromium --no-sandbox --disable-gpu --disable-dev-shm-usage "${CHROMIUM_ARGS[@]}"');
    expect(netnsInit).toContain('mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /var/lib/claudedeck');
    expect(netnsInit).toContain('mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /opt/claudedeck');
    expect(netnsInit).toContain('TARGET_PID="\\${CHILD_PID}"');
    expect(netnsInit).toContain('EXPECTED_NETNS="\\$(readlink "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"');
    expect(netnsInit).toContain('TARGET_NETNS="\\$(readlink "/proc/\\${CHILD_PID}/ns/net" 2>/dev/null || true)"');
    expect(netnsInit).toContain('exec nsenter --target "\\${CHILD_PID}" --mount --uts --net --pid --');

    // Stage bundle command preserves ${PREV_TARGET}/homes across restarts
    const stageSpecs = buildStageBundleToLimaCommand(
      'claudedeck-base',
      '/tmp/bundle',
      '12345678-1234-4234-8234-123456789abc',
    );
    const stageScript = stageSpecs[2]!.args[stageSpecs[2]!.args.indexOf('-c') + 1] ?? '';
    expect(stageScript).toContain('mv "${PREV_TARGET}/homes" "${TMP_TARGET}/homes"');

    // 4. Live execution test of claudedeck-code-shell fail-closed root -> namespace entry
    const wrapperMatch = /cat > "\$\{CODE_WRAPPER_PATH\}" <<WRAPPER_EOF\n([\s\S]*?)\nWRAPPER_EOF/.exec(
      netnsInit,
    );
    expect(wrapperMatch?.[1]).toBeTruthy();
    const stateDirSim = path.join(tempRoot, 'sim-state');
    const fakeBinDir = path.join(tempRoot, 'fake-root-bins');
    const runuserCanary = path.join(tempRoot, 'FAIL_OPEN_RUNUSER_EXECUTED');
    const nsenterInvokedMarker = path.join(tempRoot, 'NSENTER_INVOKED');
    const mockChildPidFile = path.join(tempRoot, 'mock-child-pid');
    const mockTargetNetnsFile = path.join(tempRoot, 'mock-target-netns');
    await Promise.all([
      fs.promises.mkdir(stateDirSim, { recursive: true }),
      fs.promises.mkdir(fakeBinDir, { recursive: true }),
    ]);

    // Simulate id -u == 0, ps --ppid, readlink netns check, and a canary runuser
    await fs.promises.writeFile(path.join(fakeBinDir, 'id'), '#!/bin/sh\necho 0\n', { mode: 0o755 });
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'ps'),
      `#!/bin/sh\nif [ -f "${mockChildPidFile}" ]; then cat "${mockChildPidFile}"; fi\n`,
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'readlink'),
      `#!/bin/sh
case "$1" in
  /run/netns/cd_prof_12345678) echo "net:[4026532500]" ;;
  /proc/*/ns/net) if [ -f "${mockTargetNetnsFile}" ]; then cat "${mockTargetNetnsFile}"; fi ;;
  *) exit 1 ;;
esac
`,
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'runuser'),
      `#!/bin/sh\ntouch "${runuserCanary}"\nexit 0\n`,
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'nsenter'),
      `#!/bin/sh\ntouch "${nsenterInvokedMarker}"\necho "simulated nsenter setns failure" >&2\nexit 1\n`,
      { mode: 0o755 },
    );

    const renderedWrapper = wrapperMatch![1]!
      .replace(/\\\$/g, '$')
      .replaceAll('${PROFILE_STATE_DIR}', stateDirSim)
      .replaceAll('${NETNS_NAME}', 'cd_prof_12345678')
      .replaceAll('${GUEST_HELPERS_DIR}', '/usr/local/libexec/desktop-helpers');
    const wrapperPath = path.join(tempRoot, 'claudedeck-code-shell');
    await fs.promises.writeFile(wrapperPath, renderedWrapper, { mode: 0o700 });

    const testEnv = { PATH: `${fakeBinDir}:${process.env.PATH ?? '/usr/bin:/bin'}` };

    // (a0) Non-root caller -> fail-closed exit 1 unconditionally (even if CLAUDEVM_IN_NS=1)
    await fs.promises.writeFile(path.join(fakeBinDir, 'id'), '#!/bin/sh\necho 1000\n', { mode: 0o755 });
    await expect(
      execFileAsync('bash', [wrapperPath], { env: { ...testEnv, CLAUDEVM_IN_NS: '1' } }),
    ).rejects.toMatchObject({ code: 1 });
    await fs.promises.writeFile(path.join(fakeBinDir, 'id'), '#!/bin/sh\necho 0\n', { mode: 0o755 });

    // (a) Missing namespace.pid -> fail-closed exit 1 with exact error message
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining(
        'Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace.',
      ),
    });
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // (b) Live PARENT_PID in namespace.pid with NO child PID -> NEVER falls back to PARENT_PID, exits 1
    await fs.promises.writeFile(
      path.join(stateDirSim, 'namespace.pid'),
      `${process.pid}\n`,
      'utf8',
    );
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining(
        'Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace.',
      ),
    });
    expect(fs.existsSync(nsenterInvokedMarker)).toBe(false);
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // (c) Live CHILD_PID, but /proc/<CHILD_PID>/ns/net does not match /run/netns/<NETNS_NAME> -> exits 1 before nsenter
    await fs.promises.writeFile(mockChildPidFile, `${process.pid}\n`, 'utf8');
    await fs.promises.writeFile(mockTargetNetnsFile, 'net:[4026531992]\n', 'utf8');
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining('netns verification failed'),
    });
    expect(fs.existsSync(nsenterInvokedMarker)).toBe(false);
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // (d) Live CHILD_PID with verified matching netns, but nsenter fails -> exits 1 immediately, NEVER falls open to runuser!
    await fs.promises.writeFile(mockTargetNetnsFile, 'net:[4026532500]\n', 'utf8');
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
    });
    expect(fs.existsSync(nsenterInvokedMarker)).toBe(true);
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // 5. Live awk test of /etc/passwd and /etc/group filtering (strips macOS UID 501 Lima user & other profiles)
    const samplePasswd = [
      'root:x:0:0:root:/root:/bin/bash',
      'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
      'messagebus:x:104:110::/nonexistent:/usr/sbin/nologin',
      'hostuser:x:501:1000:hostuser:/home/hostuser.linux:/bin/bash',
      'lima:x:1000:1000:lima:/home/lima:/bin/bash',
      'ops_kai:x:1001:1001::/home/ops_kai:/bin/bash',
      'web_kai:x:1002:1002::/home/web_kai:/bin/bash',
      'dev_other:x:1003:1003::/home/dev_other:/bin/bash',
      'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin',
    ].join('\n') + '\n';
    const sampleGroup = [
      'root:x:0:',
      'sudo:x:27:hostuser,lima,dev_other',
      'messagebus:x:110:',
      'hostuser:x:501:',
      'lima:x:1000:',
      'ops_kai:x:1001:',
      'web_kai:x:1002:',
      'dev_other:x:1003:',
      'nogroup:x:65534:',
    ].join('\n') + '\n';

    const srcPasswdPath = path.join(tempRoot, 'passwd.src');
    const srcGroupPath = path.join(tempRoot, 'group.src');
    const outPasswdPath = path.join(tempRoot, 'passwd.out');
    await Promise.all([
      fs.promises.writeFile(srcPasswdPath, samplePasswd, 'utf8'),
      fs.promises.writeFile(srcGroupPath, sampleGroup, 'utf8'),
    ]);

    const { stdout: filteredPasswd } = await execFileAsync('awk', [
      '-F:',
      '-v',
      'ws=ops_kai',
      '-v',
      'br=web_kai',
      '$1 == ws || $1 == br { print; next } $1 == "nobody" || ($3 + 0) == 65534 { print; next } ($3 + 0) < 1000 && $6 !~ /^\\/home\\// && $1 != "lima" { print; next }',
      srcPasswdPath,
    ]);
    await fs.promises.writeFile(outPasswdPath, filteredPasswd, 'utf8');

    const { stdout: filteredGroup } = await execFileAsync('awk', [
      '-F:',
      '-v',
      'ws=ops_kai',
      '-v',
      'br=web_kai',
      '-v',
      'wsg=1001',
      '-v',
      'brg=1002',
      'FILENAME == ARGV[1] { allowed[$1] = 1; next } FILENAME == ARGV[2] { all_passwd[$1] = 1; next } { gid = $3 + 0; keep = 0; if ($1 == ws || $1 == br || gid == (wsg + 0) || gid == (brg + 0)) keep = 1; else if ($1 == "nogroup" || gid == 65534) keep = 1; else if (gid < 1000 && $1 != "lima" && !(($1 in all_passwd) && !($1 in allowed))) keep = 1; if (!keep) next; n = split($4, members, ","); out_m = ""; for (i = 1; i <= n; i++) { m = members[i]; if (m != "" && (m in allowed)) out_m = (out_m == "" ? m : out_m "," m); } print $1 ":" $2 ":" $3 ":" out_m }',
      outPasswdPath,
      srcPasswdPath,
      srcGroupPath,
    ]);

    expect(filteredPasswd).toContain('root:x:0:0:');
    expect(filteredPasswd).toContain('messagebus:x:104:110:');
    expect(filteredPasswd).toContain('ops_kai:x:1001:1001:');
    expect(filteredPasswd).toContain('web_kai:x:1002:1002:');
    expect(filteredPasswd).toContain('nobody:x:65534:65534:');
    expect(filteredPasswd).not.toContain('hostuser');
    expect(filteredPasswd).not.toContain('lima');
    expect(filteredPasswd).not.toContain('dev_other');

    expect(filteredGroup).toContain('sudo:x:27:\n');
    expect(filteredGroup).toContain('ops_kai:x:1001:\n');
    expect(filteredGroup).toContain('web_kai:x:1002:\n');
    expect(filteredGroup).toContain('nogroup:x:65534:\n');
    expect(filteredGroup).not.toContain('hostuser');
    expect(filteredGroup).not.toContain('lima');
    expect(filteredGroup).not.toContain('dev_other');

    // 6. Live awk test of /etc/subuid and /etc/subgid filtering
    const sampleSubuid = [
      'hostuser:100000:65536',
      'lima:165536:65536',
      'ops_kai:231072:65536',
      'web_kai:296608:65536',
      'dev_other:362144:65536',
    ].join('\n') + '\n';
    const srcSubuidPath = path.join(tempRoot, 'subuid.src');
    await fs.promises.writeFile(srcSubuidPath, sampleSubuid, 'utf8');
    const { stdout: filteredSubuid } = await execFileAsync('awk', [
      '-F:',
      '-v',
      'ws=ops_kai',
      '-v',
      'br=web_kai',
      '$1 == ws || $1 == br { print }',
      srcSubuidPath,
    ]);
    expect(filteredSubuid).toBe('ops_kai:231072:65536\nweb_kai:296608:65536\n');
    expect(filteredSubuid).not.toContain('hostuser');
    expect(filteredSubuid).not.toContain('lima');
    expect(filteredSubuid).not.toContain('dev_other');

    // 7. Fail-closed read-only fallback when mounts.manifest has unknown mode or is absent
    expect(netnsInit).toContain('if [[ "${manifest_mode}" != "rw" ]]; then');
    expect(netnsInit).toContain('manifest_mode="ro"');
    expect(netnsInit).toContain('mount_project_alias "$(basename "${mount_src}")" "ro"');

    // 8. Private tmpfs-backed overlayfs over /etc isolates symlinked /etc/localtime & /etc/resolv.conf
    //    with 0755 merged /etc permissions and valid TZ_IANA variable (never undefined GUEST_TZ)
    expect(netnsInit).toContain('mount -t overlay overlay');
    expect(netnsInit).toContain('mkdir -p -m 0755 "${SESSION_RUN_DIR}/etc-ovl/upper"');
    expect(netnsInit).toContain('ln -s "/usr/share/zoneinfo/${TZ_IANA}" /etc/localtime');
    expect(netnsInit).not.toContain('GUEST_TZ');

    // 9. useradd disables subordinate UID/GID ranges so 3+ profiles (7+ guest users) never exhaust Lima's /etc/subuid
    const subUidDisables = netnsInit.match(/-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0/g) ?? [];
    expect(subUidDisables.length).toBeGreaterThanOrEqual(2);
  });
});
