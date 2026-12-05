#!/usr/bin/env node
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(desktopDir, '..', '..');
const guestSrcDir = path.join(repoRoot, 'guest');
const requireFromDesktop = createRequire(path.join(desktopDir, 'package.json'));

function resolveElectronBinary() {
  const resolved = requireFromDesktop('electron');
  if (typeof resolved === 'string' && resolved.length > 0 && fs.existsSync(resolved)) {
    return resolved;
  }
  throw new Error('Could not resolve local Electron binary.');
}

function replacePlistString(plistXml, key, nextValue) {
  const pattern = new RegExp(
    `(<key>${key}</key>\\s*<string>)([^<]*)(</string>)`,
    'm',
  );
  if (pattern.test(plistXml)) {
    return plistXml.replace(pattern, `$1${nextValue}$3`);
  }
  return plistXml;
}

/**
 * Creates/updates a zero-copy APFS `Claude-VM.app` bundle on macOS with `CFBundleDisplayName`
 * and `CFBundleName` set to `Claude-VM` plus `icon.icns`, while keeping the Mach-O executable
 * signature untouched so macOS Dock, Cmd+Tab, and Menu Bar display `Claude-VM` and Keychain
 * `safeStorage` ("claudedeck-desktop Safe Storage") continues decrypting existing secrets seamlessly.
 */
function ensureMacAppBundle(srcElectronBin) {
  const srcAppDir = path.resolve(srcElectronBin, '..', '..', '..');
  const releaseDir = path.join(desktopDir, 'release');
  const targetAppDir = path.join(releaseDir, 'Claude-VM.app');
  const targetBin = path.join(targetAppDir, 'Contents', 'MacOS', 'Electron');
  const stampPath = path.join(targetAppDir, 'Contents', '.claude-vm-stamp.json');
  const iconIcnsSrc = path.join(desktopDir, 'assets', 'icon.icns');

  const srcStat = fs.statSync(srcElectronBin);
  const iconStat = fs.existsSync(iconIcnsSrc) ? fs.statSync(iconIcnsSrc) : null;
  const hasGuestScripts = fs.existsSync(path.join(guestSrcDir, 'profile-netns-init.sh'));
  const desiredStamp = JSON.stringify({
    appName: 'Claude-VM',
    bundleId: 'com.claudedeck.claude-vm',
    dockStandaloneV3: true,
    desktopDir,
    guestSrcDir: hasGuestScripts ? guestSrcDir : null,
    electronSize: srcStat.size,
    electronMtimeMs: Math.trunc(srcStat.mtimeMs),
    iconSize: iconStat ? iconStat.size : 0,
    iconMtimeMs: iconStat ? Math.trunc(iconStat.mtimeMs) : 0,
  });

  const bundledAppPkg = path.join(targetAppDir, 'Contents', 'Resources', 'app', 'package.json');
  const bundledGuestInit = path.join(
    targetAppDir,
    'Contents',
    'Resources',
    'guest',
    'profile-netns-init.sh',
  );
  let upToDate = false;
  if (
    fs.existsSync(targetBin) &&
    fs.existsSync(stampPath) &&
    fs.existsSync(bundledAppPkg) &&
    (!hasGuestScripts || fs.existsSync(bundledGuestInit))
  ) {
    try {
      upToDate = fs.readFileSync(stampPath, 'utf8') === desiredStamp;
    } catch {
      upToDate = false;
    }
  }

  if (!upToDate) {
    fs.mkdirSync(releaseDir, { recursive: true });
    fs.rmSync(targetAppDir, { recursive: true, force: true });

    try {
      execFileSync('cp', ['-cR', srcAppDir, targetAppDir], { stdio: 'ignore' });
    } catch {
      execFileSync('cp', ['-R', srcAppDir, targetAppDir], { stdio: 'ignore' });
    }

    const infoPlistPath = path.join(targetAppDir, 'Contents', 'Info.plist');
    let plist = fs.readFileSync(infoPlistPath, 'utf8');
    plist = replacePlistString(plist, 'CFBundleDisplayName', 'Claude-VM');
    plist = replacePlistString(plist, 'CFBundleName', 'Claude-VM');
    plist = replacePlistString(plist, 'CFBundleIdentifier', 'com.claudedeck.claude-vm');
    if (iconStat) {
      plist = replacePlistString(plist, 'CFBundleIconFile', 'icon.icns');
    }
    plist = plist.replace(
      /<key>LSEnvironment<\/key>\s*<dict>/m,
      `<key>LSEnvironment</key>\n\t<dict>\n\t\t<key>PATH</key>\n\t\t<string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>\n\t\t<key>ELECTRON_FORCE_IS_PACKAGED</key>\n\t\t<string>1</string>`,
    );
    fs.writeFileSync(infoPlistPath, plist, 'utf8');

    const resourcesDir = path.join(targetAppDir, 'Contents', 'Resources');
    if (iconStat) {
      fs.copyFileSync(iconIcnsSrc, path.join(resourcesDir, 'icon.icns'));
      fs.copyFileSync(iconIcnsSrc, path.join(resourcesDir, 'electron.icns'));
    }

    // Symlink Contents/Resources/app -> desktopDir (and Contents/Resources/guest -> guestSrcDir)
    // so pinning Claude-VM.app in macOS Dock or double-clicking in Finder runs standalone with
    // packaged security guards active and guest provisioning scripts available.
    const bundledAppLink = path.join(resourcesDir, 'app');
    fs.rmSync(bundledAppLink, { recursive: true, force: true });
    fs.symlinkSync(desktopDir, bundledAppLink, 'dir');

    const bundledGuestLink = path.join(resourcesDir, 'guest');
    fs.rmSync(bundledGuestLink, { recursive: true, force: true });
    if (hasGuestScripts) {
      fs.symlinkSync(guestSrcDir, bundledGuestLink, 'dir');
    }

    const lsregisterBin =
      '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister';
    if (fs.existsSync(lsregisterBin)) {
      try {
        execFileSync(lsregisterBin, ['-f', targetAppDir], { stdio: 'ignore' });
      } catch {
        // Non-fatal if LaunchServices registration fails
      }
    }

    fs.writeFileSync(stampPath, desiredStamp, 'utf8');
  }

  return targetBin;
}

const rawArgs = process.argv.slice(2);
const prepareOnly = rawArgs.includes('--prepare-only');
const forwardArgs = rawArgs.filter((arg) => arg !== '--prepare-only');

const srcElectronBin = resolveElectronBinary();
const launchBin =
  process.platform === 'darwin' ? ensureMacAppBundle(srcElectronBin) : srcElectronBin;

if (prepareOnly) {
  process.stdout.write(`${launchBin}\n`);
  process.exit(0);
}

const mainEntry = path.join(desktopDir, 'dist-electron', 'main', 'index.js');
if (!fs.existsSync(mainEntry)) {
  process.stderr.write('Missing dist-electron/main/index.js — run `pnpm run build` first.\n');
  process.exit(1);
}

const hasExplicitDevOrSmokeEnv = Boolean(
  process.env.CLAUDEDECK_RENDERER_URL?.trim() ||
    process.env.CLAUDEDECK_DATA_DIR?.trim() ||
    process.env.CLAUDEDECK_SMOKE_TEST === '1',
);

const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;

const useBundledMacLaunch = process.platform === 'darwin' && !hasExplicitDevOrSmokeEnv;
if (useBundledMacLaunch) {
  delete env.CLAUDEDECK_RENDERER_URL;
  delete env.CLAUDEDECK_DATA_DIR;
  delete env.CLAUDEDECK_SMOKE_TEST;
  env.ELECTRON_FORCE_IS_PACKAGED = '1';
} else {
  delete env.ELECTRON_FORCE_IS_PACKAGED;
}

const effectiveBin = useBundledMacLaunch ? launchBin : srcElectronBin;
const effectiveArgs = useBundledMacLaunch ? forwardArgs : [mainEntry, ...forwardArgs];

const child = spawn(effectiveBin, effectiveArgs, {
  cwd: desktopDir,
  env,
  stdio: 'inherit',
  shell: false,
  windowsHide: false,
});

for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(sig, () => {
    if (!child.killed) {
      try {
        child.kill(sig);
      } catch {
        // Ignore
      }
    }
  });
}

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
