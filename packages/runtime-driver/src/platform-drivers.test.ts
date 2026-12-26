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
  buildClaudeCodeLaunchCommand,
  buildEnsureBaseVmCommand,
  buildReadVncAuthSecretCommand,
  buildStageBundleToLimaCommand,
  buildStartProfileNamespaceCommand,
  buildStopProfileNamespaceCommand,
  detectHostRuntimeCapabilities,
  generateLinuxNativeNetnsPlan,
  generateWindowsWsl2BootstrapScript,
  launchHostTerminalForProfile,
  materializeProfileBundle,
  posixShellQuote,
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
    const killParentIdx = stopScriptArg.indexOf('kill -KILL "${PROC_PID}"');
    const pkillChildrenIdx = stopScriptArg.indexOf('pkill -KILL -P "${PROC_PID}"');
    expect(killParentIdx).toBeGreaterThan(-1);
    expect(pkillChildrenIdx).toBeGreaterThan(killParentIdx);
    expect(stopScriptArg).not.toContain('127.0.0.1');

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
      expect(call.env.LIMA_HOME).toBe(path.join(scratchRoot, 'lima'));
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
      workspaceVncTarget: '127.0.0.1:5910',
      browserVncTarget: '10.200.5.2:5911',
    });
    expect(linuxPlan.operatorNotes.some((n) => n.includes('listenAddress=10.200.5.1'))).toBe(true);
    expect(linuxPlan.operatorNotes.some((n) => n.includes('targetHost=127.0.0.1'))).toBe(true);
    expect(linuxPlan.teardownCommands.some((c) =>
      c.args.some((arg) => arg.includes('UNIX-CONNECT:/run/claudedeck/')))).toBe(true);
    const nftRaw = await fs.promises.readFile(bundle.nftablesPath, 'utf8');
    expect(nftRaw).toContain(
      'iifname "eth0" ip saddr 10.200.5.1 tcp dport { 5910, 5911 } ct state new accept',
    );
    expect(linuxPlan.macAddress).toBe(profile.fingerprint.macAddress);
    expect(linuxPlan.setupCommands.every((c) => c.requiresShell === false)).toBe(true);
    expect(linuxPlan.teardownCommands.every((c) => c.requiresShell === false)).toBe(true);

    // Verify fail-closed ordering: nft -f loads as the final setup step with NO interactive /bin/bash trailing step,
    // and bootstrapCommand invokes profile-netns-init.sh directly
    const nftIdx = linuxPlan.setupCommands.findIndex(
      (c) => c.args.includes('nft') && c.args.includes(bundle.nftablesPath),
    );
    expect(nftIdx).toBe(linuxPlan.setupCommands.length - 1);
    expect(linuxPlan.setupCommands.some((c) => c.args.includes('/bin/bash'))).toBe(false);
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
    expect(wslScript).toContain('Workspace=127.0.0.1:$WorkspaceVncPort');
    expect(wslScript).not.toContain('Workspace=$GuestIp:');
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

    // Explicit opt-in zh_CN profile succeeds in generateLinuxNativeNetnsPlan without trailing interactive /bin/bash
    const optInZhProfile = createTestProfile({
      geo: {
        ...profile.geo,
        localeMode: 'zh_CN',
        resolvedLocale: 'zh_CN.UTF-8',
        resolvedBrowserLang: 'zh-CN',
      },
    });
    const zhPlan = generateLinuxNativeNetnsPlan(optInZhProfile, bundle);
    expect(zhPlan.setupCommands.some((cmd) => cmd.args.includes('/bin/bash'))).toBe(false);
    expect(zhPlan.bootstrapCommand.binary).toBe('/opt/claudedeck/guest/profile-netns-init.sh');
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
    expect(content).toContain('clean_temp_dir_preserving_self');
    expect(content).toContain('cleanup_guest_caches');
    expect(content).toContain('--compact-caches');
    expect(content).toContain('/etc/claude-vm/guest-cache-compacted');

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
    expect(netnsInit).toContain('umount -R -l "${SESSION_RUN_DIR}/mnt-src" && rmdir "${SESSION_RUN_DIR}/mnt-src"');
    expect(netnsInit).toContain('--perms=a-w');
    expect(netnsInit).toContain('mount -o remount,bind,ro "/workspace/projects/${alias_name}"');
    expect(netnsInit).toContain('GUEST_HELPERS_DIR="/usr/local/libexec/desktop-helpers"');
    expect(netnsInit).toContain('--user-data-dir="${WORKSPACE_HOME}/.config/chromium-oauth"');
    expect(netnsInit).toContain('chromium --no-sandbox --disable-gpu --disable-dev-shm-usage "${CHROMIUM_ARGS[@]}"');
    expect(netnsInit).toContain('mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /var/lib/claudedeck');
    expect(netnsInit).toContain('mount -t tmpfs -o mode=0000,size=4k,uid=0,gid=0 tmpfs /opt/claudedeck');
    expect(netnsInit).toContain('NS_PID_FILE="/run/claudedeck/${PROFILE_ID}/namespace.pid"');
    expect(netnsInit).toContain('TARGET_PID="\\${CHILD_PID}"');
    expect(netnsInit).toContain('EXPECTED_NETNS="\\$(stat -Lc \'%d:%i\' "/run/netns/${NETNS_NAME}" 2>/dev/null || true)"');
    expect(netnsInit).toContain('TARGET_NETNS="\\$(stat -Lc \'%d:%i\' "/proc/\\${CHILD_PID}/ns/net" 2>/dev/null || true)"');
    expect(netnsInit).toContain('exec nsenter --target "\\${CHILD_PID}" --ipc --mount --uts --net --pid --');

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
    const simProfileId = '12345678-1234-4234-8234-123456789abc';
    const runPidRootSim = path.join(tempRoot, 'sim-run-claudedeck');
    const stateDirSim = path.join(tempRoot, 'sim-state');
    const fakeBinDir = path.join(tempRoot, 'fake-root-bins');
    const runuserCanary = path.join(tempRoot, 'FAIL_OPEN_RUNUSER_EXECUTED');
    const nsenterInvokedMarker = path.join(tempRoot, 'NSENTER_INVOKED');
    const mockChildPidFile = path.join(tempRoot, 'mock-child-pid');
    const mockTargetNetnsFile = path.join(tempRoot, 'mock-target-netns');
    await Promise.all([
      fs.promises.mkdir(runPidRootSim, { recursive: true }),
      fs.promises.mkdir(stateDirSim, { recursive: true }),
      fs.promises.mkdir(fakeBinDir, { recursive: true }),
    ]);

    // Simulate id -u == 0, ps --ppid, stat -Lc '%d:%i' netns check, and a canary runuser
    await fs.promises.writeFile(path.join(fakeBinDir, 'id'), '#!/bin/sh\necho 0\n', { mode: 0o755 });
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'ps'),
      `#!/bin/sh\nif [ -f "${mockChildPidFile}" ]; then cat "${mockChildPidFile}"; fi\n`,
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBinDir, 'stat'),
      `#!/bin/sh
if [ "$1" = "-Lc" ] && [ "$2" = "%d:%i" ]; then
  case "$3" in
    /run/netns/cd_prof_12345678) echo "3:4026532500" ;;
    /proc/*/ns/net) if [ -f "${mockTargetNetnsFile}" ]; then cat "${mockTargetNetnsFile}"; else exit 1; fi ;;
    *) exit 1 ;;
  esac
  exit 0
fi
exit 1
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
      .replaceAll('/run/claudedeck/${PROFILE_ID}', path.join(runPidRootSim, simProfileId))
      .replaceAll('${PROFILE_ID}', simProfileId)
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

    // (a) Missing namespace.pid in both /run/claudedeck/<id> and PROFILE_STATE_DIR -> fail-closed exit 1 with exact error message
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining(
        'Error: Isolated profile namespace is not running; refusing fail-open execution in root namespace.',
      ),
    });
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // (b) Live PARENT_PID in PROFILE_STATE_DIR/namespace.pid fallback with NO child PID -> NEVER falls back to PARENT_PID, exits 1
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
    await fs.promises.writeFile(mockTargetNetnsFile, '3:4026531992\n', 'utf8');
    await expect(execFileAsync('bash', [wrapperPath], { env: testEnv })).rejects.toMatchObject({
      code: 1,
      stderr: expect.stringContaining('netns verification failed'),
    });
    expect(fs.existsSync(nsenterInvokedMarker)).toBe(false);
    expect(fs.existsSync(runuserCanary)).toBe(false);

    // (d) Live CHILD_PID via primary /run/claudedeck/<id>/namespace.pid with verified matching netns,
    //     but nsenter fails -> exits 1 immediately, NEVER falls open to runuser!
    await fs.promises.mkdir(path.join(runPidRootSim, simProfileId), { recursive: true });
    await fs.promises.writeFile(
      path.join(runPidRootSim, simProfileId, 'namespace.pid'),
      `${process.pid}\n`,
      'utf8',
    );
    await fs.promises.writeFile(path.join(stateDirSim, 'namespace.pid'), 'not-a-pid\n', 'utf8');
    await fs.promises.writeFile(mockTargetNetnsFile, '3:4026532500\n', 'utf8');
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

  it('STOP_NAMESPACE_GUEST_SCRIPT kills only cmdline-verified tmpfs /run PIDs, ignores persistent /var/lib PIDs, and unmounts only non-virtiofs mounts', async () => {
    const profileId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    const stopSpec = buildStopProfileNamespaceCommand('claudedeck-base', profileId);
    const stopScriptRaw = stopSpec.args[stopSpec.args.indexOf('-c') + 1] ?? '';

    const rawScriptCheckPath = path.join(tempRoot, 'stop-raw-check.sh');
    await fs.promises.writeFile(rawScriptCheckPath, `${stopScriptRaw}\n`, 'utf8');
    const { stderr: syntaxStderr } = await execFileAsync('bash', ['-n', rawScriptCheckPath]);
    expect(syntaxStderr).toBe('');

    // Verify persistent /var/lib/claudedeck/*.pid is ONLY removed, never read into PROC_PID / killed
    expect(stopScriptRaw).not.toContain('for pid_root in');
    expect(stopScriptRaw).toContain('rm -f "/var/lib/claudedeck/${PROFILE_ID}"/*.pid');
    expect(stopScriptRaw).toContain('PID_FILE="/run/claudedeck/${PROFILE_ID}/${pid_name}"');
    expect(stopScriptRaw).toContain('ip netns del "${NETNS_NAME}" 2>/dev/null || true');
    expect(stopScriptRaw).toContain('ip link del "${VETH_HOST}" 2>/dev/null || true');
    expect(stopScriptRaw).toContain('findmnt -n -o FSTYPE --target "${entry}"');

    // Execute STOP_NAMESPACE_GUEST_SCRIPT against simulated /run, /var/lib, /proc, and mountpoints
    const simRunDir = path.join(tempRoot, 'sim-run');
    const simVarDir = path.join(tempRoot, 'sim-var');
    const simProcDir = path.join(tempRoot, 'sim-proc');
    const fakeBin = path.join(tempRoot, 'stop-fake-bins');
    const killLog = path.join(tempRoot, 'kill.log');
    const umountLog = path.join(tempRoot, 'umount.log');

    await Promise.all([
      fs.promises.mkdir(path.join(simRunDir, profileId), { recursive: true }),
      fs.promises.mkdir(path.join(simVarDir, profileId), { recursive: true }),
      fs.promises.mkdir(path.join(simVarDir, 'mounts', profileId, 'virtio-proj'), { recursive: true }),
      fs.promises.mkdir(path.join(simVarDir, 'mounts', profileId, 'bind-proj'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '4242'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '5151'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '5252'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '5353'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '6161'), { recursive: true }),
      fs.promises.mkdir(path.join(simProcDir, '7171'), { recursive: true }),
      fs.promises.mkdir(fakeBin, { recursive: true }),
    ]);

    await fs.promises.writeFile(
      path.join(simVarDir, profileId, 'bootstrap.env'),
      ['PROXY_GATEWAY_IP=10.200.5.1', 'GUEST_IP=10.200.5.2', 'VNC_PORT=5910', 'BROWSER_VNC_PORT=5911'].join('\n') + '\n',
      'utf8',
    );

    // Stale PID 4242 in persistent /var/lib/claudedeck/<id>/socat-proxy.pid (even with matching cmdline!) must NEVER be killed
    await fs.promises.writeFile(path.join(simVarDir, profileId, 'socat-proxy.pid'), '4242\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '4242', 'cmdline'),
      'socat\0TCP-LISTEN:24100,bind=10.200.5.1\0',
      'utf8',
    );

    // Recycled unrelated PID 5151 with 127.0.0.1 in cmdline must NEVER be killed
    await fs.promises.writeFile(path.join(simRunDir, profileId, 'socat-dns-udp.pid'), '5151\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '5151', 'cmdline'),
      ['postgres', '-h', '127.0.0.1', '-D', '/var/lib/postgresql/data', ''].join('\x00'),
      'utf8',
    );

    // Sibling profile's socat PID 5252 (bound to 10.200.99.1) must NEVER be killed
    await fs.promises.writeFile(path.join(simRunDir, profileId, 'socat-proxy.pid'), '5252\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '5252', 'cmdline'),
      'socat\0TCP-LISTEN:24198,bind=10.200.99.1,reuseaddr,fork\0TCP:192.168.5.2:24198\0',
      'utf8',
    );

    // Unscoped unshare PID 5353 (missing PROFILE_ID and NETNS_NAME) must NEVER be killed
    await fs.promises.writeFile(path.join(simRunDir, profileId, 'ns-inner.pid'), '5353\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '5353', 'cmdline'),
      'unshare\0--uts\0/bin/bash\0',
      'utf8',
    );

    // Profile-scoped VNC socat PID 7171 targeting 10.200.5.2:5910 MUST be killed (parent before pkill -P)
    await fs.promises.writeFile(path.join(simRunDir, profileId, 'socat-vnc.pid'), '7171\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '7171', 'cmdline'),
      'socat\0TCP-LISTEN:5910,bind=127.0.0.1,reuseaddr,fork\0TCP:10.200.5.2:5910\0',
      'utf8',
    );

    // Verified namespace PID 6161 in tmpfs /run/claudedeck/<id>/namespace.pid MUST be killed (parent before pkill -P)
    await fs.promises.writeFile(path.join(simRunDir, profileId, 'namespace.pid'), '6161\n', 'utf8');
    await fs.promises.writeFile(
      path.join(simProcDir, '6161', 'cmdline'),
      `unshare\0--ipc\0/var/lib/claudedeck/${profileId}/ns-inner-boot.sh\0`,
      'utf8',
    );

    const logKillScript = [
      '#!/usr/bin/env bash',
      `printf '%s %s\\n' "$(basename "$0")" "$*" >> "${killLog}"`,
      'exit 0',
      '',
    ].join('\n');
    await fs.promises.writeFile(path.join(fakeBin, 'pkill_ext'), logKillScript, { mode: 0o755 });
    await fs.promises.writeFile(path.join(fakeBin, 'kill_ext'), logKillScript, { mode: 0o755 });
    await fs.promises.writeFile(
      path.join(fakeBin, 'ip'),
      '#!/bin/sh\nif [ "$1" = "netns" ] && [ "$2" = "list" ]; then echo "cd_prof_aaaaaaaa"; fi\nexit 0\n',
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBin, 'mountpoint'),
      '#!/bin/sh\nexit 0\n',
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBin, 'findmnt'),
      [
        '#!/bin/sh',
        'case "$*" in',
        '  *virtio-proj*) echo "virtiofs" ;;',
        '  *bind-proj*) echo "ext4" ;;',
        '  *) echo "" ;;',
        'esac',
        '',
      ].join('\n'),
      { mode: 0o755 },
    );
    await fs.promises.writeFile(
      path.join(fakeBin, 'umount'),
      `#!/bin/sh\nprintf '%s\\n' "$*" >> "${umountLog}"\nexit 0\n`,
      { mode: 0o755 },
    );

    const simStopScript = stopScriptRaw
      .replaceAll('/run/claudedeck', simRunDir)
      .replaceAll('/var/lib/claudedeck', simVarDir)
      .replaceAll('/proc/', `${simProcDir}/`)
      .replaceAll('pkill -KILL', 'pkill_ext -KILL')
      .replaceAll('kill -KILL', 'kill_ext -KILL');
    const simStopPath = path.join(tempRoot, 'sim-stop.sh');
    await fs.promises.writeFile(simStopPath, `${simStopScript}\n`, { mode: 0o755 });

    await execFileAsync('bash', [simStopPath, profileId, 'cd_prof_aaaaaaaa', 'vh_aaaaaaaa'], {
      env: { PATH: `${fakeBin}:${process.env.PATH ?? '/usr/bin:/bin'}` },
    });

    // Leftover persistent .pid file removed without killing 4242; recycled 5151/5252/5353 spared; verified 6161 & 7171 killed (parent before children)
    expect(fs.existsSync(path.join(simVarDir, profileId, 'socat-proxy.pid'))).toBe(false);
    expect(fs.existsSync(path.join(simRunDir, profileId))).toBe(false);
    const killOut = fs.readFileSync(killLog, 'utf8');
    expect(killOut).not.toContain('4242');
    expect(killOut).not.toContain('5151');
    expect(killOut).not.toContain('5252');
    expect(killOut).not.toContain('5353');
    const kill6161Idx = killOut.indexOf('kill_ext -KILL 6161');
    const pkill6161Idx = killOut.indexOf('pkill_ext -KILL -P 6161');
    expect(kill6161Idx).toBeGreaterThan(-1);
    expect(pkill6161Idx).toBeGreaterThan(kill6161Idx);
    const kill7171Idx = killOut.indexOf('kill_ext -KILL 7171');
    const pkill7171Idx = killOut.indexOf('pkill_ext -KILL -P 7171');
    expect(kill7171Idx).toBeGreaterThan(-1);
    expect(pkill7171Idx).toBeGreaterThan(kill7171Idx);

    // Only non-virtiofs bind-proj was unmounted; virtio-proj was preserved
    const umountOut = fs.readFileSync(umountLog, 'utf8');
    expect(umountOut).toContain('bind-proj');
    expect(umountOut).not.toContain('virtio-proj');

    if (process.platform !== 'win32') {
      for (const owner of ['other-profile', profileId]) {
        const dir = path.join(simRunDir, profileId);
        fs.mkdirSync(path.join(dir, 'vnc'), { recursive: true });
        fs.writeFileSync(path.join(dir, 'vnc', 'xvnc.sock'), 'stale');
        fs.writeFileSync(path.join(dir, 'socat-vnc.pid'), '7171\n');
        fs.writeFileSync(path.join(simProcDir, '7171', 'cmdline'),
          `socat\0TCP-LISTEN:5910,bind=127.0.0.1,reuseaddr,fork\0UNIX-CONNECT:${simRunDir}/${owner}/vnc/xvnc.sock\0`);
        fs.writeFileSync(killLog, '');
        await execFileAsync('bash', [simStopPath, profileId, 'cd_prof_aaaaaaaa', 'vh_aaaaaaaa'], {
          env: { PATH: `${fakeBin}:/usr/bin:/bin` },
        });
        expect(fs.readFileSync(killLog, 'utf8').includes('kill_ext -KILL 7171')).toBe(owner === profileId);
        expect(fs.existsSync(dir)).toBe(false);
      }
    }
  });

  it('WSL2 bootstrap enforces UTF-8/BOM stripping, conditional wsl.conf without unnecessary --terminate, guest script staging, and pixelRatio-matched SCREEN_SCALE', async () => {
    const qhd1xProfile = createTestProfile();
    qhd1xProfile.fingerprint = {
      ...qhd1xProfile.fingerprint,
      display: {
        screenWidth: 2560,
        screenHeight: 1440,
        windowWidth: 1920,
        windowHeight: 1080,
        pixelRatio: 1,
        customConfigured: true,
      },
    };
    const alignedGeo = resolveAlignedGeoLocale(
      { timezone: 'Asia/Tokyo', countryCode: 'JP' },
      'en_US',
    );
    const workRootDir = path.join(tempRoot, 'work-qhd');
    const bundle1x = await materializeProfileBundle(
      workRootDir,
      qhd1xProfile,
      alignedGeo,
      {
        HOME: qhd1xProfile.fingerprint.guestUsers.workspaceHome,
        USER: qhd1xProfile.fingerprint.guestUsers.workspaceUser,
        TZ: 'Asia/Tokyo',
        LANG: 'en_US.UTF-8',
        LC_ALL: 'en_US.UTF-8',
      },
      { hostHomeDir: path.join(tempRoot, 'fake-home') },
    );

    // 1a. Explicit customConfigured 2560x1440 with pixelRatio: 1 honors SCREEN_SCALE=1
    const boot1x = await fs.promises.readFile(bundle1x.bootstrapEnvPath, 'utf8');
    const flags1x = JSON.parse(await fs.promises.readFile(bundle1x.chromiumFlagsPath, 'utf8')) as {
      args: string[];
    };
    expect(boot1x).toContain('SCREEN_WIDTH=2560\n');
    expect(boot1x).toContain('SCREEN_HEIGHT=1440\n');
    expect(boot1x).toContain('SCREEN_SCALE=1\n');
    expect(flags1x.args).toContain('--force-device-scale-factor=1');

    // 1b. Legacy auto-generated 2560x1440 without customConfigured auto-upgrades to 2x Retina (SCREEN_SCALE=2)
    const legacyQhdProfile = createTestProfile();
    legacyQhdProfile.fingerprint = {
      ...legacyQhdProfile.fingerprint,
      display: {
        screenWidth: 2560,
        screenHeight: 1440,
        windowWidth: 1920,
        windowHeight: 1080,
        pixelRatio: 1,
      },
    };
    const bundleLegacy2x = await materializeProfileBundle(
      path.join(tempRoot, 'work-qhd-legacy'),
      legacyQhdProfile,
      alignedGeo,
      {
        HOME: legacyQhdProfile.fingerprint.guestUsers.workspaceHome,
        USER: legacyQhdProfile.fingerprint.guestUsers.workspaceUser,
        TZ: 'Asia/Tokyo',
        LANG: 'en_US.UTF-8',
        LC_ALL: 'en_US.UTF-8',
      },
      { hostHomeDir: path.join(tempRoot, 'fake-home') },
    );
    const bootLegacy2x = await fs.promises.readFile(bundleLegacy2x.bootstrapEnvPath, 'utf8');
    const flagsLegacy2x = JSON.parse(
      await fs.promises.readFile(bundleLegacy2x.chromiumFlagsPath, 'utf8'),
    ) as { args: string[] };
    expect(bootLegacy2x).toContain('SCREEN_SCALE=2\n');
    expect(flagsLegacy2x.args).toContain('--force-device-scale-factor=2');

    // 2. WSL2 PowerShell bootstrap sets WSL_UTF8=1, strips leading UTF-8 BOM, guards wsl --terminate behind $ExistingWslConfB64 -ne $WslConfB64, and stages profile-netns-init.sh (0755)
    const customGuestDir = path.join(tempRoot, 'custom-guest-scripts');
    await fs.promises.mkdir(customGuestDir, { recursive: true });
    const stagedHostInitPath = path.join(customGuestDir, 'profile-netns-init.sh');
    await fs.promises.writeFile(stagedHostInitPath, '#!/usr/bin/env bash\nexit 0\n', 'utf8');

    const wslScript = generateWindowsWsl2BootstrapScript(qhd1xProfile, bundle1x, {
      guestScriptsDir: customGuestDir,
    });
    expect(wslScript).toContain("$env:WSL_UTF8 = '1'");
    expect(wslScript).toContain("-replace '^\\uFEFF', ''");
    expect(wslScript).toContain('if ($ExistingWslConfB64 -ne $WslConfB64) {');
    expect(wslScript).toContain(`$HostGuestInitScript = '${stagedHostInitPath}'`);
    expect(wslScript).toContain(
      'install -d -m 0755 /opt/claudedeck/guest && umask 022 && tr -d \'\\r\\n\' | base64 -d > /opt/claudedeck/guest/profile-netns-init.sh && chmod 0755 /opt/claudedeck/guest/profile-netns-init.sh',
    );
    expect(wslScript).not.toContain('ReadAllText');

    // Verify wsl --terminate is strictly inside the conditional block (`if ($ExistingWslConfB64 -ne $WslConfB64) { ... }`)
    const condBlockMatch =
      /if \(\$ExistingWslConfB64 -ne \$WslConfB64\) \{([\s\S]*?)\n\}/.exec(wslScript);
    expect(condBlockMatch?.[1]).toBeTruthy();
    expect(condBlockMatch![1]).toContain('& $WslExe --terminate $DistroName');
    const outsideCondScript = wslScript.replace(condBlockMatch![0], '');
    expect(outsideCondScript).not.toContain('--terminate');

    // When guestScriptsDir has no profile-netns-init.sh on disk, $HostGuestInitScript falls back cleanly to ''
    const emptyGuestDir = path.join(tempRoot, 'empty-guest-scripts');
    await fs.promises.mkdir(emptyGuestDir, { recursive: true });
    const wslNoHostScript = generateWindowsWsl2BootstrapScript(qhd1xProfile, bundle1x, {
      guestScriptsDir: emptyGuestDir,
    });
    expect(wslNoHostScript).toContain("$HostGuestInitScript = ''");
  });

  it('v0.1.5 guest hardening: dynamic code-shell cwd (0/1/2+ mounts), Openbox v2 + HiDPI Xft.dpi without GDK_SCALE, :3 Openbox/D-Bus, xdg-open guard, and --ensure-claude-desktop', async () => {
    const netnsInitPath = path.resolve(__dirname, '../../../guest/profile-netns-init.sh');
    const installGuestPath = path.resolve(__dirname, '../../../guest/install-claude-guest.sh');
    const [netnsInit, installGuest] = await Promise.all([
      fs.promises.readFile(netnsInitPath, 'utf8'),
      fs.promises.readFile(installGuestPath, 'utf8'),
    ]);

    // 1. install-claude-guest.sh includes --ensure-claude-desktop, procps, and libglib2.0-bin
    expect(installGuest).toContain('--ensure-claude-desktop');
    expect(installGuest).toContain('ENSURE_CLAUDE_DESKTOP_ONLY=1');
    expect(installGuest).toContain('procps \\');
    expect(installGuest).toContain('libglib2.0-bin \\');
    expect(installGuest).toContain('/run/claudedeck/.claude-desktop-ensured');

    // 2. profile-netns-init.sh Openbox v3 (Client pass-through without Frame Left-Press grab), Xvnc -UseBlacklist=0, HiDPI fix, :3 Openbox + dbus-run-session, and workspace dir
    expect(netnsInit).toContain(
      'install -d -m 0755 -o "${WORKSPACE_USER}" -g "${WORKSPACE_USER}" "${WORKSPACE_HOME}/workspace"',
    );
    expect(netnsInit).toContain('<!-- claudedeck-openbox-v3 -->');
    expect(netnsInit).toContain('<focusNew>yes</focusNew>');
    expect(netnsInit).toContain('<keybind key="A-Tab">');
    expect(netnsInit).toContain('<keybind key="A-F4">');
    expect(netnsInit).toContain('<keybind key="A-F10">');
    expect(netnsInit).toContain('<mousebind button="A-Left" action="Drag">');
    expect(netnsInit).toContain('<mousebind button="Left" action="DoubleClick">');
    // CRITICAL regression check: <context name="Frame"> must NEVER bind plain button="Left" (which swallows all client clicks in Openbox!)
    const frameContextMatch = /<context name="Frame">([\s\S]*?)<\/context>/.exec(netnsInit);
    expect(frameContextMatch?.[1]).toBeTruthy();
    expect(frameContextMatch![1]).not.toContain('button="Left"');
    expect(frameContextMatch![1]).toContain('button="A-Left"');
    expect(netnsInit).toContain('-UseBlacklist=0');
    expect(netnsInit).toContain('dbus-update-activation-environment');
    expect(netnsInit).not.toContain('GDK_SCALE=');
    expect(netnsInit).not.toContain('GDK_DPI_SCALE=');
    expect(netnsInit).toContain('xrdb -merge');
    expect(netnsInit).toContain(
      'dbus-run-session -- chromium --no-sandbox --disable-gpu --disable-dev-shm-usage "${CHROMIUM_ARGS[@]}"',
    );
    expect(netnsInit).toContain('ensure_openbox_rc_v3 "${BROWSER_USER}" "${BROWSER_HOME}" "0"');
    // CRITICAL regression check: guest Chromium must never hardcode unexcluded --host-resolver-rules
    // (which blocks 10.200.<slot>.1 with ERR_PROXY_CONNECTION_FAILED and shows kBadFlags banner)
    expect(netnsInit).not.toContain('--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"');
    expect(netnsInit).toContain('--proxy-bypass-list="<-loopback>"');
    expect(netnsInit).toContain('"${flag_arg}" == --host-resolver-rules=*');
    expect(netnsInit).toContain('ensure_openbox_rc_v3 "${WORKSPACE_USER}" "${WORKSPACE_HOME}" "1"');

    // 3. Live bash test of dynamic code-shell starting directory (0 mounts -> ~/workspace, 1 mount -> /workspace/projects/<alias>, 2+ -> /workspace/projects)
    const codeShellMatch =
      /cat > "\$\{INNER_CODE_SHELL\}" <<INNER_WRAPPER_EOF\n([\s\S]*?)\nINNER_WRAPPER_EOF/.exec(
        netnsInit,
      );
    expect(codeShellMatch?.[1]).toBeTruthy();

    const simProjectsRoot = path.join(tempRoot, 'sim-workspace-projects');
    const simWsHome = path.join(tempRoot, 'sim-ws-home');
    const fakeGuestBins = path.join(tempRoot, 'sim-guest-bins');
    await Promise.all([
      fs.promises.mkdir(simProjectsRoot, { recursive: true }),
      fs.promises.mkdir(simWsHome, { recursive: true }),
      fs.promises.mkdir(fakeGuestBins, { recursive: true }),
    ]);

    // Mock `claude` CLI that prints PWD and args verbatim to prove zero stdout translation wrapper pollution
    await fs.promises.writeFile(
      path.join(fakeGuestBins, 'claude'),
      '#!/usr/bin/env bash\nprintf "PWD=%s ARGS=%s\\n" "$(pwd -P)" "$*"\n',
      { mode: 0o755 },
    );
    // Simulate non-root guest user invocation (`id -u` != 0)
    await fs.promises.writeFile(
      path.join(fakeGuestBins, 'id'),
      '#!/bin/sh\necho 1001\n',
      { mode: 0o755 },
    );

    const renderedCodeShell = codeShellMatch![1]!
      .replace(/\\\$/g, '$')
      .replaceAll('/workspace/projects', simProjectsRoot)
      .replaceAll('${WORKSPACE_HOME}', simWsHome)
      .replaceAll('${WORKSPACE_USER}', 'ops_kai')
      .replaceAll('${CLEAN_GUEST_PATH}', `${fakeGuestBins}:/usr/bin:/bin`)
      .replaceAll('${OPEN_URL_PATH}', path.join(fakeGuestBins, 'open-url'))
      .replaceAll('${TZ_IANA}', 'Asia/Tokyo')
      .replaceAll('${POSIX_LOCALE}', 'en_US.UTF-8')
      .replaceAll('${PROXY_HTTP_URL}', 'http://10.200.1.1:24100')
      .replaceAll('${PROXY_SOCKS_URL}', 'socks5h://10.200.1.1:24100');

    const codeShellScriptPath = path.join(tempRoot, 'rendered-code-shell.sh');
    await fs.promises.writeFile(codeShellScriptPath, `${renderedCodeShell}\n`, { mode: 0o755 });
    const execEnv = { PATH: `${fakeGuestBins}:/usr/bin:/bin` };

    // Case A: 0 mounted subdirectories -> starts in writable ${WORKSPACE_HOME}/workspace
    const zeroMountOut = await execFileAsync('bash', [codeShellScriptPath, '-p', 'hello'], {
      env: execEnv,
    });
    const realSimWsWorkspace = await fs.promises.realpath(path.join(simWsHome, 'workspace'));
    expect(zeroMountOut.stdout).toBe(`PWD=${realSimWsWorkspace} ARGS=-p hello\n`);

    // Case B: Exactly 1 mounted project subdirectory -> starts directly inside /workspace/projects/alpha-api
    const projAlpha = path.join(simProjectsRoot, 'alpha-api');
    await fs.promises.mkdir(projAlpha, { recursive: true });
    const oneMountOut = await execFileAsync('bash', [codeShellScriptPath, '--version'], {
      env: execEnv,
    });
    const realProjAlpha = await fs.promises.realpath(projAlpha);
    expect(oneMountOut.stdout).toBe(`PWD=${realProjAlpha} ARGS=--version\n`);

    // Case C: 2 mounted project subdirectories -> starts in parent /workspace/projects
    const projBeta = path.join(simProjectsRoot, 'beta-web');
    await fs.promises.mkdir(projBeta, { recursive: true });
    const twoMountOut = await execFileAsync('bash', [codeShellScriptPath], {
      env: execEnv,
    });
    const realSimProjectsRoot = await fs.promises.realpath(simProjectsRoot);
    expect(twoMountOut.stdout).toBe(`PWD=${realSimProjectsRoot} ARGS=\n`);

    // 4. Live bash test of ${GUEST_HELPERS_DIR}/xdg-open routing (http/https -> open-url, claude:// -> claude-desktop, local path -> system xdg-open)
    const xdgMatch =
      /cat > "\$\{XDG_OPEN_WRAPPER_PATH\}" <<XDG_OPEN_EOF\n([\s\S]*?)\nXDG_OPEN_EOF/.exec(
        netnsInit,
      );
    expect(xdgMatch?.[1]).toBeTruthy();

    const helperDir = path.join(tempRoot, 'desktop-helpers');
    const sysBinDir = path.join(tempRoot, 'sys-usr-bin');
    const openUrlLog = path.join(tempRoot, 'open-url.log');
    const claudeDesktopLog = path.join(tempRoot, 'claude-desktop.log');
    const sysXdgOpenLog = path.join(tempRoot, 'sys-xdg-open.log');
    await Promise.all([
      fs.promises.mkdir(helperDir, { recursive: true }),
      fs.promises.mkdir(sysBinDir, { recursive: true }),
    ]);

    const mockOpenUrlPath = path.join(helperDir, 'open-url');
    await fs.promises.writeFile(
      mockOpenUrlPath,
      `#!/usr/bin/env bash\nprintf '%s\\n' "$*" >> "${openUrlLog}"\n`,
      { mode: 0o755 },
    );
    const mockOAuthDeliverPath = path.join(helperDir, 'oauth-deliver');
    await fs.promises.writeFile(
      mockOAuthDeliverPath,
      `#!/usr/bin/env bash\nprintf '%s\\n' "$*" >> "${claudeDesktopLog}"\n`,
      { mode: 0o755 },
    );
    const mockSysXdgOpenPath = path.join(sysBinDir, 'xdg-open');
    await fs.promises.writeFile(
      mockSysXdgOpenPath,
      `#!/usr/bin/env bash\nprintf 'PATH=%s ARGS=%s\\n' "$PATH" "$*" >> "${sysXdgOpenLog}"\n`,
      { mode: 0o755 },
    );

    const renderedXdgOpen = xdgMatch![1]!
      .replace(/\\\$/g, '$')
      .replaceAll('${CLEAN_SYSTEM_FALLBACK_PATH}', `${sysBinDir}:/usr/bin:/bin`)
      .replaceAll('${OPEN_URL_PATH}', mockOpenUrlPath)
      .replaceAll('${INNER_OAUTH_DELIVER}', mockOAuthDeliverPath)
      .replaceAll('/usr/bin/xdg-open', mockSysXdgOpenPath)
      .replaceAll('${VNC_DISPLAY}', ':2')
      .replaceAll('${WS_XAUTH}', '/tmp/ws-xauth')
      .replaceAll('${WORKSPACE_USER}', 'ops_kai')
      .replaceAll('${SCREEN_SCALE}', '2');
    const xdgWrapperPath = path.join(helperDir, 'xdg-open');
    await fs.promises.writeFile(xdgWrapperPath, `${renderedXdgOpen}\n`, { mode: 0o755 });

    const xdgEnv = {
      PATH: `${helperDir}:${sysBinDir}:/usr/bin:/bin`,
      XDG_CURRENT_DESKTOP: 'XFCE',
    };

    await execFileAsync('bash', [xdgWrapperPath, 'https://claude.ai/oauth/authorize?client_id=1'], {
      env: xdgEnv,
    });
    await execFileAsync('bash', [xdgWrapperPath, '--', 'http://localhost:3000/callback'], {
      env: xdgEnv,
    });
    expect(fs.readFileSync(openUrlLog, 'utf8')).toBe(
      'https://claude.ai/oauth/authorize?client_id=1\nhttp://localhost:3000/callback\n',
    );
    expect(fs.existsSync(sysXdgOpenLog)).toBe(false);

    await execFileAsync('bash', [xdgWrapperPath, 'claude://claude.ai/magic-link#tok123'], {
      env: xdgEnv,
    });
    expect(fs.readFileSync(claudeDesktopLog, 'utf8')).toContain(
      'claude-uri claude://claude.ai/magic-link#tok123',
    );

    // Fails closed if oauth-deliver helper is unavailable (never falls back to unvalidated direct launch)
    await fs.promises.unlink(mockOAuthDeliverPath);
    await expect(
      execFileAsync('bash', [xdgWrapperPath, 'claude://claude.ai/magic-link#tok123'], {
        env: xdgEnv,
      }),
    ).rejects.toMatchObject({ code: 1 });

    await execFileAsync('bash', [xdgWrapperPath, '/tmp/local-notes.txt'], { env: xdgEnv });
    const sysLogContent = fs.readFileSync(sysXdgOpenLog, 'utf8');
    expect(sysLogContent).toContain('ARGS=/tmp/local-notes.txt');
    expect(sysLogContent).not.toContain(helperDir);

    // Unsupported external protocol scheme is blocked fail-closed rather than escaping to exo-open
    await expect(
      execFileAsync('bash', [xdgWrapperPath, 'mailto:leak@example.com'], { env: xdgEnv }),
    ).rejects.toMatchObject({ code: 1 });
  });

  it('quotes spaces/apostrophes via posixShellQuote in claudeCodeLaunchCmd and launches host terminals safely across darwin, win32, and linux', async () => {
    const profileId = '12345678-1234-4234-8234-123456789abc';
    const spacedLimaHome = "/Users/o'connor/Library/Application Support/Claude-VM/lima";
    const spacedLimactl = '/Applications/Claude VM.app/Contents/Resources/bin/limactl';

    expect(posixShellQuote(spacedLimaHome)).toBe(
      "'/Users/o'\\''connor/Library/Application Support/Claude-VM/lima'",
    );
    expect(() => posixShellQuote('bad\nline')).toThrow(/control characters/i);

    const launchCmd = buildClaudeCodeLaunchCommand({
      limaHomeDir: spacedLimaHome,
      limactlPath: spacedLimactl,
      vmName: 'claudedeck-base',
      profileStateDir: `/var/lib/claudedeck/${profileId}`,
    });
    expect(launchCmd).toContain('env LIMA_HOME=');
    expect(launchCmd).toContain('shell --workdir / claudedeck-base -- sudo -n');
    expect(launchCmd).toContain('claudedeck-code-shell');

    // Prove live bash execution parses spaced + apostrophe-containing LIMA_HOME and binary path cleanly
    const mockBinDir = path.join(tempRoot, 'Dir With Spaces');
    await fs.promises.mkdir(mockBinDir, { recursive: true });
    const mockLimactl = path.join(mockBinDir, 'limactl');
    await fs.promises.writeFile(
      mockLimactl,
      '#!/usr/bin/env bash\nprintf "LIMA_HOME=%s|ARGS=%s\\n" "${LIMA_HOME}" "$*"\n',
      { mode: 0o755 },
    );
    const runnableCmd = buildClaudeCodeLaunchCommand({
      limaHomeDir: spacedLimaHome,
      limactlPath: mockLimactl,
      vmName: 'claudedeck-base',
      profileStateDir: `/var/lib/claudedeck/${profileId}`,
    });
    const { stdout: bashOut } = await execFileAsync('bash', ['-c', runnableCmd]);
    expect(bashOut).toBe(
      `LIMA_HOME=${spacedLimaHome}|ARGS=shell --workdir / claudedeck-base -- sudo -n /var/lib/claudedeck/${profileId}/bin/claudedeck-code-shell\n`,
    );

    // 1. darwin: writes 0o700 launch-claude-code.command, strips host secrets, and calls /usr/bin/open with shell: false
    const prevSecret = process.env.ANTHROPIC_API_KEY;
    process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret-never-forward';
    const execCalls: Array<{
      file: string;
      args: readonly string[];
      shell: false;
      env: Record<string, string>;
    }> = [];
    try {
      const macScratch = path.join(tempRoot, 'mac-scratch');
      const macRes = await launchHostTerminalForProfile({
        profileId,
        profileName: 'Mac Profile',
        claudeCodeLaunchCmd: launchCmd,
        runtimeScratchDir: macScratch,
        platform: 'darwin',
        execFileImpl: async (file, args, opts) => {
          execCalls.push({ file, args, shell: opts.shell, env: opts.env });
        },
      });
      expect(macRes.launched).toBe(true);
      expect(macRes.launcherPath).toBe(path.join(macScratch, 'launch-claude-code.command'));
      expect(macRes.commandPreview).toBe(launchCmd);
      expect(execCalls).toHaveLength(1);
      expect(execCalls[0]!.file).toBe('/usr/bin/open');
      expect(execCalls[0]!.args).toEqual([macRes.launcherPath!]);
      expect(execCalls[0]!.shell).toBe(false);
      expect(execCalls[0]!.env.ANTHROPIC_API_KEY).toBeUndefined();

      const macStat = await fs.promises.lstat(macRes.launcherPath!);
      expect(macStat.isSymbolicLink()).toBe(false);
      expect(macStat.mode & 0o777).toBe(0o700);
      const macScript = await fs.promises.readFile(macRes.launcherPath!, 'utf8');
      expect(macScript).toBe(`#!/bin/zsh\nset -e\nclear\nexec ${launchCmd}\n`);

      // Rejects symlink pre-planted at launch-claude-code.command
      const symlinkScratch = path.join(tempRoot, 'symlink-scratch');
      await fs.promises.mkdir(symlinkScratch, { recursive: true });
      const outsideTarget = path.join(tempRoot, 'outside-victim.sh');
      await fs.promises.writeFile(outsideTarget, 'ORIGINAL\n', 'utf8');
      await fs.promises.symlink(
        outsideTarget,
        path.join(symlinkScratch, 'launch-claude-code.command'),
      );
      await expect(
        launchHostTerminalForProfile({
          profileId,
          profileName: 'Symlink Attack',
          claudeCodeLaunchCmd: launchCmd,
          runtimeScratchDir: symlinkScratch,
          platform: 'darwin',
          execFileImpl: async () => undefined,
        }),
      ).rejects.toThrow(/symlink/i);
      expect(fs.readFileSync(outsideTarget, 'utf8')).toBe('ORIGINAL\n');

      // 2. win32: writes launch-claude-code.ps1 with PowerShell single-quote escaping and invokes cmd.exe /c start "" powershell.exe ...
      const winScratch = path.join(tempRoot, 'win-scratch');
      const winCalls: Array<{ file: string; args: readonly string[]; shell: false }> = [];
      const winRes = await launchHostTerminalForProfile({
        profileId,
        profileName: 'Win Profile',
        claudeCodeLaunchCmd: launchCmd,
        runtimeScratchDir: winScratch,
        platform: 'win32',
        windowsSystem32Dir: 'C:\\Windows\\System32',
        execFileImpl: async (file, args, opts) => {
          winCalls.push({ file, args, shell: opts.shell });
        },
      });
      expect(winRes.launched).toBe(true);
      expect(winRes.launcherPath).toBe(path.join(winScratch, 'launch-claude-code.ps1'));
      expect(winCalls).toHaveLength(1);
      expect(winCalls[0]!.file).toBe('C:\\Windows\\System32\\cmd.exe');
      expect(winCalls[0]!.shell).toBe(false);
      expect(winCalls[0]!.args).toEqual([
        '/c',
        'start',
        '',
        'powershell.exe',
        '-NoExit',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        winRes.launcherPath!,
      ]);
      const ps1Body = await fs.promises.readFile(winRes.launcherPath!, 'utf8');
      expect(ps1Body).toContain(
        "$env:LIMA_HOME = '/Users/o''connor/Library/Application Support/Claude-VM/lima'",
      );

      // 3. linux: tries x-terminal-emulator -> gnome-terminal -> konsole -> xterm
      const linuxScratch = path.join(tempRoot, 'linux-scratch');
      const triedBins: Array<{ file: string; args: readonly string[] }> = [];
      const linuxRes = await launchHostTerminalForProfile({
        profileId,
        profileName: 'Linux Profile',
        claudeCodeLaunchCmd: launchCmd,
        runtimeScratchDir: linuxScratch,
        platform: 'linux',
        execFileImpl: async (file, args) => {
          triedBins.push({ file, args });
          if (file.endsWith('x-terminal-emulator')) {
            throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
          }
        },
      });
      expect(linuxRes.launched).toBe(true);
      expect(triedBins).toHaveLength(2);
      expect(triedBins[0]!.file).toContain('x-terminal-emulator');
      expect(triedBins[1]!.file).toContain('gnome-terminal');
      expect(triedBins[1]!.args).toEqual(['--', linuxRes.launcherPath!]);

      // Headless Linux with zero installed terminal emulators returns launched: false cleanly
      const emptyTermDir = path.join(tempRoot, 'empty-linux-terms');
      await fs.promises.mkdir(emptyTermDir, { recursive: true });
      const headlessRes = await launchHostTerminalForProfile({
        profileId,
        profileName: 'Headless Linux',
        claudeCodeLaunchCmd: launchCmd,
        runtimeScratchDir: linuxScratch,
        platform: 'linux',
        linuxTerminalSearchDirs: [emptyTermDir],
        execFileImpl: async () => {
          throw new Error('Must not execute when no terminal binary exists');
        },
      });
      expect(headlessRes.launched).toBe(false);
      expect(headlessRes.launcherPath).toBe(path.join(linuxScratch, 'launch-claude-code.sh'));

      // 4. Rejects unquoted command injection in claudeCodeLaunchCmd
      await expect(
        launchHostTerminalForProfile({
          profileId,
          profileName: 'Injected',
          claudeCodeLaunchCmd: `${launchCmd}; touch /tmp/pwned`,
          runtimeScratchDir: macScratch,
          platform: 'darwin',
          execFileImpl: async () => undefined,
        }),
      ).rejects.toThrow(/metacharacter/i);
    } finally {
      if (prevSecret === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = prevSecret;
    }
  });
});
