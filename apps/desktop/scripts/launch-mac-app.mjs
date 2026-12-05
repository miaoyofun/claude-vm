#!/usr/bin/env node
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, '..');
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
  const desiredStamp = JSON.stringify({
    appName: 'Claude-VM',
    bundleId: 'com.claudedeck.claude-vm',
    dockStandaloneV2: true,
    desktopDir,
    electronSize: srcStat.size,
    electronMtimeMs: Math.trunc(srcStat.mtimeMs),
    iconSize: iconStat ? iconStat.size : 0,
  });

  let upToDate = false;
  if (fs.existsSync(targetBin) && fs.existsSync(stampPath)) {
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
      `<key>LSEnvironment</key>\n\t<dict>\n\t\t<key>PATH</key>\n\t\t<string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>`,
    );
    fs.writeFileSync(infoPlistPath, plist, 'utf8');

    const resourcesDir = path.join(targetAppDir, 'Contents', 'Resources');
    if (iconStat) {
      fs.copyFileSync(iconIcnsSrc, path.join(resourcesDir, 'icon.icns'));
      fs.copyFileSync(iconIcnsSrc, path.join(resourcesDir, 'electron.icns'));
    }

    // Symlink Contents/Resources/app -> desktopDir so pinning Claude-VM.app in macOS Dock
    // or double-clicking it in Finder launches Claude-VM directly without needing a terminal.
    const bundledAppLink = path.join(resourcesDir, 'app');
    fs.rmSync(bundledAppLink, { recursive: true, force: true });
    fs.symlinkSync(desktopDir, bundledAppLink, 'dir');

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
const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;

const child = spawn(launchBin, [mainEntry, ...forwardArgs], {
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
