#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const desktopDir = path.join(repoRoot, 'apps', 'desktop');
const requireFromDesktop = createRequire(path.join(desktopDir, 'package.json'));

const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const electronPkg = JSON.parse(
  fs.readFileSync(path.join(desktopDir, 'node_modules', 'electron', 'package.json'), 'utf8'),
);

const APP_NAME = 'Claude-VM';
const BUNDLE_ID = 'com.claudevm.desktop';
const APP_VERSION = rootPkg.version || '0.1.0';
const ELECTRON_VERSION = electronPkg.version;
const OUTPUT_DIR = path.join(repoRoot, 'release-artifacts');
const CACHE_ROOT_DIR = path.join(
  os.tmpdir(),
  `claude-vm-electron-cache-${process.getuid?.() ?? 'user'}`,
);
const CACHE_DIR = path.join(CACHE_ROOT_DIR, `v${ELECTRON_VERSION}`);
const STRICT_SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function parseTargetsArg() {
  const arg = process.argv.slice(2).find((item) => item.startsWith('--targets='));
  if (!arg) {
    return ['darwin-arm64', 'darwin-x64', 'win32-x64'];
  }
  return arg
    .slice('--targets='.length)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseRequireNsisArg() {
  return process.argv.slice(2).includes('--require-nsis');
}

function parseExpectVersionArg() {
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    const item = argv[i];
    if (item.startsWith('--expect-version=')) {
      const value = item.slice('--expect-version='.length).trim();
      if (!value || !STRICT_SEMVER_REGEX.test(value)) {
        throw new Error(
          `Invalid --expect-version value "${value}" (expected valid semver without leading "v").`,
        );
      }
      return value;
    }
    if (item === '--expect-version') {
      const next = (argv[++i] ?? '').trim();
      if (!next || !STRICT_SEMVER_REGEX.test(next)) {
        throw new Error(
          `Invalid --expect-version value "${next}" (expected valid semver without leading "v").`,
        );
      }
      return next;
    }
  }
  return null;
}

function ensurePrivateCacheDir() {
  for (const dirPath of [CACHE_ROOT_DIR, CACHE_DIR]) {
    try {
      const preStat = fs.lstatSync(dirPath);
      if (preStat.isSymbolicLink() || !preStat.isDirectory()) {
        throw new Error(`Refusing to use symlinked or non-directory cache path: ${dirPath}`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    const postStat = fs.lstatSync(dirPath);
    if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory cache path: ${dirPath}`);
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(dirPath, 0o700);
    }
  }
}

function parseAndValidateShasums(rawContent) {
  const map = new Map();
  let matchingVersionEntries = 0;
  const expectedToken = `electron-v${ELECTRON_VERSION}`;
  const lines = rawContent.split(/\r?\n/);
  for (const line of lines) {
    const match = /^([0-9a-f]{64})\s+\*?(\S+)$/i.exec(line.trim());
    if (match) {
      const fileName = match[2];
      map.set(fileName, match[1].toLowerCase());
      if (fileName.includes(expectedToken)) {
        matchingVersionEntries += 1;
      }
    }
  }
  if (matchingVersionEntries === 0) {
    throw new Error(
      `Downloaded SHASUMS256.txt failed validation: no "${expectedToken}" entries found.`,
    );
  }
  return map;
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let bytesRead = 0;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function replacePlistString(plistXml, key, nextValue) {
  const pattern = new RegExp(`(<key>${key}</key>\\s*<string>)([^<]*)(</string>)`, 'm');
  if (pattern.test(plistXml)) {
    return plistXml.replace(pattern, `$1${nextValue}$3`);
  }
  return plistXml;
}

function findExecutable(candidates) {
  for (const candidate of candidates) {
    if (path.isAbsolute(candidate)) {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
      continue;
    }
    try {
      const resolved = execFileSync('which', [candidate], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      if (resolved) {
        return resolved;
      }
    } catch {
      // Try next candidate
    }
  }
  return null;
}

async function fetchElectronChecksums() {
  ensurePrivateCacheDir();
  const shasumsPath = path.join(CACHE_DIR, 'SHASUMS256.txt');
  const shasumsUrl = `https://github.com/electron/electron/releases/download/v${ELECTRON_VERSION}/SHASUMS256.txt`;
  if (fs.existsSync(shasumsPath)) {
    try {
      const existingContent = fs.readFileSync(shasumsPath, 'utf8');
      return parseAndValidateShasums(existingContent);
    } catch {
      fs.rmSync(shasumsPath, { force: true });
    }
  }

  process.stdout.write(`[package] Fetching official Electron v${ELECTRON_VERSION} SHASUMS256.txt...\n`);
  const tmpShasumsPath = `${shasumsPath}.${process.pid}.part`;
  fs.rmSync(tmpShasumsPath, { force: true });
  try {
    execFileSync('curl', ['-fsSL', '--retry', '3', '-o', tmpShasumsPath, shasumsUrl], {
      stdio: 'inherit',
    });
    const downloadedContent = fs.readFileSync(tmpShasumsPath, 'utf8');
    const validatedMap = parseAndValidateShasums(downloadedContent);
    fs.renameSync(tmpShasumsPath, shasumsPath);
    return validatedMap;
  } catch (err) {
    fs.rmSync(tmpShasumsPath, { force: true });
    throw err;
  }
}

function ensureElectronRuntimeZip(target, checksums) {
  const fileName = `electron-v${ELECTRON_VERSION}-${target}.zip`;
  const expectedSha = checksums.get(fileName);
  if (!expectedSha) {
    throw new Error(`No official SHA-256 entry found for ${fileName}`);
  }

  const destZip = path.join(CACHE_DIR, fileName);
  if (fs.existsSync(destZip)) {
    const currentSha = sha256File(destZip);
    if (currentSha === expectedSha) {
      return destZip;
    }
    fs.rmSync(destZip, { force: true });
  }

  // Check standard local Electron cache on macOS/Linux before downloading from GitHub
  const homeCacheDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'electron'),
    path.join(os.homedir(), '.cache', 'electron'),
  ];
  for (const baseCache of homeCacheDirs) {
    if (!fs.existsSync(baseCache)) continue;
    for (const entry of fs.readdirSync(baseCache, { withFileTypes: true })) {
      const candidate = entry.isDirectory()
        ? path.join(baseCache, entry.name, fileName)
        : entry.name === fileName
          ? path.join(baseCache, entry.name)
          : null;
      if (candidate && fs.existsSync(candidate) && sha256File(candidate) === expectedSha) {
        fs.copyFileSync(candidate, destZip);
        process.stdout.write(`[package] Reused verified local cache for ${fileName}\n`);
        return destZip;
      }
    }
  }

  const url = `https://github.com/electron/electron/releases/download/v${ELECTRON_VERSION}/${fileName}`;
  process.stdout.write(`[package] Downloading ${fileName}...\n`);
  const tmpZip = `${destZip}.part`;
  fs.rmSync(tmpZip, { force: true });
  execFileSync('curl', ['-fL', '--retry', '3', '-o', tmpZip, url], { stdio: 'inherit' });
  const downloadedSha = sha256File(tmpZip);
  if (downloadedSha !== expectedSha) {
    fs.rmSync(tmpZip, { force: true });
    throw new Error(
      `SHA-256 mismatch for ${fileName}: expected ${expectedSha}, got ${downloadedSha}`,
    );
  }
  fs.renameSync(tmpZip, destZip);
  return destZip;
}

async function stageSelfContainedAppPayload(stageRoot) {
  const vitePkgPath = requireFromDesktop.resolve('vite/package.json');
  const requireFromVite = createRequire(vitePkgPath);
  const esbuild = requireFromVite('esbuild');
  const stageAppDir = path.join(stageRoot, 'app');
  const stageGuestDir = path.join(stageRoot, 'guest');

  const preloadIndex = path.join(desktopDir, 'dist-electron', 'preload', 'index.cjs');
  const preloadIsolated = path.join(desktopDir, 'dist-electron', 'preload', 'isolated-window.cjs');
  const distRenderer = path.join(desktopDir, 'dist-renderer');

  for (const requiredPath of [preloadIndex, preloadIsolated, path.join(distRenderer, 'index.html')]) {
    if (!fs.existsSync(requiredPath)) {
      throw new Error(`Missing build artifact: ${requiredPath}. Run 'pnpm run build' first.`);
    }
  }

  const outMainDir = path.join(stageAppDir, 'dist-electron', 'main');
  const outMainFile = path.join(outMainDir, 'index.cjs');
  fs.mkdirSync(outMainDir, { recursive: true });

  process.stdout.write('[package] Bundling self-contained Electron main process payload (Node.js target)...\n');
  await esbuild.build({
    absWorkingDir: repoRoot,
    entryPoints: [path.join(desktopDir, 'src', 'main', 'index.ts')],
    outfile: outMainFile,
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    mainFields: ['main', 'module'],
    conditions: ['node'],
    sourcemap: false,
    minify: false,
    legalComments: 'none',
    external: ['electron', 'bufferutil', 'utf-8-validate'],
    banner: {
      js: 'const __claudeVmImportMetaUrl = require("node:url").pathToFileURL(__filename).href;',
    },
    define: {
      'import.meta.url': '__claudeVmImportMetaUrl',
    },
    logLevel: 'warning',
  });

  const bundledMainText = fs.readFileSync(outMainFile, 'utf8');
  if (
    bundledMainText.includes('ws does not work in the browser') ||
    bundledMainText.includes('browserExports.WebSocketServer')
  ) {
    throw new Error(
      'Packager self-check failed: browser stub for `ws` was bundled instead of Node.js `WebSocketServer`.',
    );
  }
  if (!bundledMainText.includes('WebSocketServer') || !bundledMainText.includes('websocket-server.js')) {
    throw new Error(
      'Packager self-check failed: Node.js `ws/lib/websocket-server.js` (`WebSocketServer`) is missing from main bundle.',
    );
  }
  execFileSync(process.execPath, ['--check', outMainFile], { stdio: 'inherit' });

  const stagePreloadDir = path.join(stageAppDir, 'dist-electron', 'preload');
  fs.mkdirSync(stagePreloadDir, { recursive: true });
  fs.copyFileSync(preloadIndex, path.join(stagePreloadDir, 'index.cjs'));
  fs.copyFileSync(preloadIsolated, path.join(stagePreloadDir, 'isolated-window.cjs'));

  fs.cpSync(distRenderer, path.join(stageAppDir, 'dist-renderer'), { recursive: true });

  const stageAssetsDir = path.join(stageAppDir, 'assets');
  fs.mkdirSync(stageAssetsDir, { recursive: true });
  for (const assetName of ['icon.png', 'icon.icns', 'icon.ico']) {
    const srcAsset = path.join(desktopDir, 'assets', assetName);
    if (fs.existsSync(srcAsset)) {
      fs.copyFileSync(srcAsset, path.join(stageAssetsDir, assetName));
    }
  }

  const packagedPkgJson = {
    name: '@claudedeck/desktop',
    productName: APP_NAME,
    description:
      'Claude-VM — Anti-detect multi-profile isolation console for Claude Desktop, Claude Code, and Chromium',
    version: APP_VERSION,
    private: true,
    license: 'MIT',
    main: './dist-electron/main/index.cjs',
  };
  fs.writeFileSync(
    path.join(stageAppDir, 'package.json'),
    `${JSON.stringify(packagedPkgJson, null, 2)}\n`,
    'utf8',
  );

  fs.mkdirSync(stageGuestDir, { recursive: true });
  for (const scriptName of ['profile-netns-init.sh', 'install-claude-guest.sh']) {
    const srcGuest = path.join(repoRoot, 'guest', scriptName);
    if (fs.existsSync(srcGuest)) {
      const dstGuest = path.join(stageGuestDir, scriptName);
      fs.copyFileSync(srcGuest, dstGuest);
      fs.chmodSync(dstGuest, 0o755);
    }
  }

  return { stageAppDir, stageGuestDir };
}

function buildMacDmg({ arch, electronZipPath, stageAppDir, stageGuestDir, workDir }) {
  if (process.platform !== 'darwin') {
    throw new Error(`Building macOS .dmg (${arch}) requires macOS host tools (ditto, codesign, hdiutil).`);
  }
  const archLabel = arch === 'arm64' ? 'arm64' : 'x64';
  const extractDir = path.join(workDir, `mac-${archLabel}`);
  fs.mkdirSync(extractDir, { recursive: true });

  process.stdout.write(`[package] Packaging macOS (${archLabel}) application bundle...\n`);
  execFileSync('/usr/bin/ditto', ['-x', '-k', electronZipPath, extractDir], { stdio: 'inherit' });

  const srcApp = path.join(extractDir, 'Electron.app');
  const appBundle = path.join(extractDir, `${APP_NAME}.app`);
  fs.renameSync(srcApp, appBundle);

  const infoPlistPath = path.join(appBundle, 'Contents', 'Info.plist');
  let plist = fs.readFileSync(infoPlistPath, 'utf8');
  plist = replacePlistString(plist, 'CFBundleDisplayName', APP_NAME);
  plist = replacePlistString(plist, 'CFBundleName', APP_NAME);
  plist = replacePlistString(plist, 'CFBundleIdentifier', BUNDLE_ID);
  plist = replacePlistString(plist, 'CFBundleShortVersionString', APP_VERSION);
  plist = replacePlistString(plist, 'CFBundleVersion', APP_VERSION);
  plist = replacePlistString(plist, 'CFBundleIconFile', 'icon.icns');
  const lsEnvironmentEntries = [
    '\t\t<key>PATH</key>',
    '\t\t<string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>',
    '\t\t<key>ELECTRON_FORCE_IS_PACKAGED</key>',
    '\t\t<string>1</string>',
  ].join('\n');
  if (/<key>LSEnvironment<\/key>\s*<dict>/m.test(plist)) {
    plist = plist.replace(
      /<key>LSEnvironment<\/key>\s*<dict>/m,
      `<key>LSEnvironment</key>\n\t<dict>\n${lsEnvironmentEntries}`,
    );
  } else {
    const rootClosePattern = /<\/dict>\s*<\/plist>\s*$/m;
    if (!rootClosePattern.test(plist)) {
      throw new Error('Malformed Info.plist: missing root closing </dict></plist>.');
    }
    plist = plist.replace(
      rootClosePattern,
      `\t<key>LSEnvironment</key>\n\t<dict>\n${lsEnvironmentEntries}\n\t</dict>\n</dict>\n</plist>\n`,
    );
  }
  if (!plist.includes('ELECTRON_FORCE_IS_PACKAGED')) {
    throw new Error(
      'Packager Info.plist self-check failed: ELECTRON_FORCE_IS_PACKAGED missing from LSEnvironment.',
    );
  }
  fs.writeFileSync(infoPlistPath, plist, 'utf8');

  const resourcesDir = path.join(appBundle, 'Contents', 'Resources');
  const iconIcns = path.join(stageAppDir, 'assets', 'icon.icns');
  if (fs.existsSync(iconIcns)) {
    fs.copyFileSync(iconIcns, path.join(resourcesDir, 'icon.icns'));
    fs.copyFileSync(iconIcns, path.join(resourcesDir, 'electron.icns'));
  }

  fs.rmSync(path.join(resourcesDir, 'default_app.asar'), { recursive: true, force: true });
  fs.cpSync(stageAppDir, path.join(resourcesDir, 'app'), { recursive: true });
  fs.cpSync(stageGuestDir, path.join(resourcesDir, 'guest'), { recursive: true });

  try {
    execFileSync('/usr/bin/xattr', ['-cr', appBundle], { stdio: 'ignore' });
  } catch {
    // Non-fatal if xattr unavailable
  }

  execFileSync('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', appBundle], {
    stdio: 'inherit',
  });
  execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', appBundle], {
    stdio: 'inherit',
  });

  const dmgStageDir = path.join(workDir, `dmg-stage-${archLabel}`);
  fs.mkdirSync(dmgStageDir, { recursive: true });
  execFileSync('/usr/bin/ditto', [appBundle, path.join(dmgStageDir, `${APP_NAME}.app`)], {
    stdio: 'inherit',
  });
  fs.symlinkSync('/Applications', path.join(dmgStageDir, 'Applications'));

  const outDmgName = `${APP_NAME}-${APP_VERSION}-macOS-${archLabel}.dmg`;
  const outDmgPath = path.join(OUTPUT_DIR, outDmgName);
  fs.rmSync(outDmgPath, { force: true });

  execFileSync(
    '/usr/bin/hdiutil',
    ['create', '-volname', APP_NAME, '-srcfolder', dmgStageDir, '-ov', '-format', 'UDZO', outDmgPath],
    { stdio: 'inherit' },
  );

  return [outDmgPath];
}

function buildWindowsPackages({
  arch,
  electronZipPath,
  stageAppDir,
  stageGuestDir,
  workDir,
  requireNsis = false,
}) {
  const archLabel = arch === 'arm64' ? 'arm64' : 'x64';
  const winRoot = path.join(workDir, `win-${archLabel}`);
  const appDir = path.join(winRoot, APP_NAME);
  fs.mkdirSync(appDir, { recursive: true });

  process.stdout.write(`[package] Staging Windows (${archLabel}) runtime directory...\n`);
  execFileSync('python3', ['-m', 'zipfile', '-e', electronZipPath, appDir], {
    stdio: 'inherit',
  });

  fs.renameSync(path.join(appDir, 'electron.exe'), path.join(appDir, `${APP_NAME}.exe`));
  const resourcesDir = path.join(appDir, 'resources');
  fs.rmSync(path.join(resourcesDir, 'default_app.asar'), { recursive: true, force: true });
  fs.cpSync(stageAppDir, path.join(resourcesDir, 'app'), { recursive: true });
  fs.cpSync(stageGuestDir, path.join(resourcesDir, 'guest'), { recursive: true });

  const builtArtifacts = [];

  // 1. Portable .zip archive
  const portableName = `${APP_NAME}-${APP_VERSION}-Windows-${archLabel}-Portable.zip`;
  const portablePath = path.join(OUTPUT_DIR, portableName);
  fs.rmSync(portablePath, { force: true });
  process.stdout.write(`[package] Creating ${portableName}...\n`);
  execFileSync(
    'python3',
    [
      '-c',
      [
        'import os, sys, zipfile',
        'src_root, out_zip = sys.argv[1], sys.argv[2]',
        'with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:',
        '  for dirpath, dirnames, filenames in os.walk(src_root):',
        '    dirnames.sort()',
        '    filenames.sort()',
        '    for fn in filenames:',
        '      full = os.path.join(dirpath, fn)',
        '      rel = os.path.relpath(full, os.path.dirname(src_root)).replace(os.sep, "/")',
        '      zf.write(full, rel)',
      ].join('\n'),
      appDir,
      portablePath,
    ],
    { stdio: 'inherit' },
  );
  builtArtifacts.push(portablePath);

  // 2. Native Windows Setup .exe installer via makensis (NSIS)
  const makensisBin = findExecutable([
    '/opt/homebrew/bin/makensis',
    '/usr/local/bin/makensis',
    'makensis',
  ]);
  if (makensisBin) {
    const setupName = `${APP_NAME}-${APP_VERSION}-Windows-${archLabel}-Setup.exe`;
    const setupPath = path.join(OUTPUT_DIR, setupName);
    fs.rmSync(setupPath, { force: true });

    const iconIcoPath = path.join(stageAppDir, 'assets', 'icon.ico');
    const hasIconIco = fs.existsSync(iconIcoPath);
    const semverMatch = /^(\d+\.\d+\.\d+)/.exec(APP_VERSION);
    const numericVersion = semverMatch ? `${semverMatch[1]}.0` : '0.1.0.0';
    const nsisScriptPath = path.join(workDir, `installer-${archLabel}.nsi`);
    const shortcutIconArgs = hasIconIco ? ' "" "${INSTALLED_ICON}" 0' : '';
    const displayIconValue = hasIconIco ? '${INSTALLED_ICON}' : '$INSTDIR\\${EXE_NAME}';
    const nsisScript = [
      'Unicode True',
      'SetCompressor /SOLID lzma',
      `!define APP_NAME "${APP_NAME}"`,
      '!define EXE_NAME "${APP_NAME}.exe"',
      '!define UNINSTALL_EXE "Uninstall-${APP_NAME}.exe"',
      `!define APP_VERSION "${APP_VERSION}"`,
      `!define SOURCE_DIR "${appDir}"`,
      `!define OUT_FILE "${setupPath}"`,
      ...(hasIconIco
        ? [
            `!define ICON_FILE "${iconIcoPath}"`,
            '!define INSTALLED_ICON "$INSTDIR\\resources\\app\\assets\\icon.ico"',
          ]
        : []),
      '',
      'Name "${APP_NAME} ${APP_VERSION}"',
      'OutFile "${OUT_FILE}"',
      'InstallDir "$LOCALAPPDATA\\Programs\\${APP_NAME}"',
      'InstallDirRegKey HKCU "Software\\${APP_NAME}" "InstallDir"',
      'RequestExecutionLevel user',
      '',
      `VIProductVersion "${numericVersion}"`,
      'VIAddVersionKey "ProductName" "${APP_NAME}"',
      'VIAddVersionKey "CompanyName" "${APP_NAME}"',
      'VIAddVersionKey "FileDescription" "${APP_NAME} Installer"',
      'VIAddVersionKey "FileVersion" "${APP_VERSION}"',
      'VIAddVersionKey "ProductVersion" "${APP_VERSION}"',
      'VIAddVersionKey "LegalCopyright" "MIT License"',
      '',
      '!include "MUI2.nsh"',
      '!define MUI_ABORTWARNING',
      ...(hasIconIco
        ? ['!define MUI_ICON "${ICON_FILE}"', '!define MUI_UNICON "${ICON_FILE}"']
        : []),
      '!define MUI_FINISHPAGE_RUN "$INSTDIR\\${EXE_NAME}"',
      '!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"',
      '',
      '!insertmacro MUI_PAGE_WELCOME',
      '!insertmacro MUI_PAGE_DIRECTORY',
      '!insertmacro MUI_PAGE_INSTFILES',
      '!insertmacro MUI_PAGE_FINISH',
      '',
      '!insertmacro MUI_UNPAGE_CONFIRM',
      '!insertmacro MUI_UNPAGE_INSTFILES',
      '',
      '!insertmacro MUI_LANGUAGE "English"',
      '!insertmacro MUI_LANGUAGE "SimpChinese"',
      '',
      '!macro STOP_RUNNING_APP',
      '  nsExec::ExecToStack \'"$SYSDIR\\taskkill.exe" /F /T /IM "${EXE_NAME}"\'',
      '  Pop $0',
      '  Pop $1',
      '  ClearErrors',
      '!macroend',
      '',
      'Function .onInit',
      '  !insertmacro STOP_RUNNING_APP',
      'FunctionEnd',
      '',
      'Function un.onInit',
      '  !insertmacro STOP_RUNNING_APP',
      'FunctionEnd',
      '',
      'Section "Install" SecMain',
      '  !insertmacro STOP_RUNNING_APP',
      '  SetOutPath "$INSTDIR"',
      '  File /r "${SOURCE_DIR}/*"',
      '  SetOutPath "$INSTDIR"',
      '  WriteRegStr HKCU "Software\\${APP_NAME}" "InstallDir" "$INSTDIR"',
      '  WriteUninstaller "$INSTDIR\\${UNINSTALL_EXE}"',
      '  CreateDirectory "$SMPROGRAMS\\${APP_NAME}"',
      `  CreateShortcut "$SMPROGRAMS\\\${APP_NAME}\\\${APP_NAME}.lnk" "$INSTDIR\\\${EXE_NAME}"${shortcutIconArgs}`,
      `  CreateShortcut "$DESKTOP\\\${APP_NAME}.lnk" "$INSTDIR\\\${EXE_NAME}"${shortcutIconArgs}`,
      '  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "DisplayName" "${APP_NAME}"',
      '  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "DisplayVersion" "${APP_VERSION}"',
      '  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "Publisher" "${APP_NAME}"',
      `  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\\${APP_NAME}" "DisplayIcon" "${displayIconValue}"`,
      '  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "UninstallString" "$\\"$INSTDIR\\${UNINSTALL_EXE}$\\""',
      '  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "QuietUninstallString" "$\\"$INSTDIR\\${UNINSTALL_EXE}$\\" /S"',
      '  WriteRegDWORD HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "NoModify" 1',
      '  WriteRegDWORD HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}" "NoRepair" 1',
      'SectionEnd',
      '',
      'Section "Uninstall"',
      '  !insertmacro STOP_RUNNING_APP',
      '  Delete "$DESKTOP\\${APP_NAME}.lnk"',
      '  Delete "$SMPROGRAMS\\${APP_NAME}\\${APP_NAME}.lnk"',
      '  RMDir "$SMPROGRAMS\\${APP_NAME}"',
      '  StrCmp "$INSTDIR" "" skip_instdir_cleanup',
      '  Delete "$INSTDIR\\${EXE_NAME}"',
      '  Delete "$INSTDIR\\${UNINSTALL_EXE}"',
      '  Delete "$INSTDIR\\Uninstall ${APP_NAME}.exe"',
      '  Delete "$INSTDIR\\*.dll"',
      '  Delete "$INSTDIR\\*.pak"',
      '  Delete "$INSTDIR\\*.dat"',
      '  Delete "$INSTDIR\\*.bin"',
      '  Delete "$INSTDIR\\*.json"',
      '  Delete "$INSTDIR\\LICENSE*"',
      '  Delete "$INSTDIR\\version"',
      '  RMDir /r "$INSTDIR\\locales"',
      '  RMDir /r "$INSTDIR\\resources"',
      '  SetOutPath "$TEMP"',
      '  RMDir "$INSTDIR"',
      'skip_instdir_cleanup:',
      '  DeleteRegKey HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}"',
      '  DeleteRegKey HKCU "Software\\${APP_NAME}"',
      'SectionEnd',
      '',
    ].join('\n');

    fs.writeFileSync(nsisScriptPath, nsisScript, 'utf8');
    process.stdout.write(`[package] Compiling ${setupName} via makensis...\n`);
    execFileSync(makensisBin, ['-WX', '-V2', nsisScriptPath], { stdio: 'inherit' });
    builtArtifacts.push(setupPath);
  } else if (requireNsis) {
    throw new Error(
      'makensis (NSIS) is required when --require-nsis is set, but was not found in PATH.',
    );
  } else {
    process.stdout.write(
      '[package] Warning: makensis not found; skipped Windows Setup .exe (Portable .zip was generated).\n',
    );
  }

  return builtArtifacts;
}

async function main() {
  const expectedVersion = parseExpectVersionArg();
  if (expectedVersion !== null && APP_VERSION !== expectedVersion) {
    throw new Error(
      `Release version mismatch: expected version "${expectedVersion}" (--expect-version), but root package.json version is "${APP_VERSION}".`,
    );
  }
  const targets = parseTargetsArg();
  const requireNsis = parseRequireNsisArg();
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'claude-vm-pkg-'));
  try {
    const { stageAppDir, stageGuestDir } = await stageSelfContainedAppPayload(
      path.join(workDir, 'payload'),
    );
    const checksums = await fetchElectronChecksums();
    const allBuiltPaths = [];

    for (const target of targets) {
      const zipPath = ensureElectronRuntimeZip(target, checksums);
      if (target === 'darwin-arm64' || target === 'darwin-x64') {
        const arch = target.endsWith('arm64') ? 'arm64' : 'x64';
        allBuiltPaths.push(
          ...buildMacDmg({ arch, electronZipPath: zipPath, stageAppDir, stageGuestDir, workDir }),
        );
      } else if (target === 'win32-x64' || target === 'win32-arm64') {
        const arch = target.endsWith('arm64') ? 'arm64' : 'x64';
        allBuiltPaths.push(
          ...buildWindowsPackages({
            arch,
            electronZipPath: zipPath,
            stageAppDir,
            stageGuestDir,
            workDir,
            requireNsis,
          }),
        );
      } else {
        throw new Error(`Unsupported target "${target}".`);
      }
    }

    const shaLines = allBuiltPaths.map(
      (artifactPath) => `${sha256File(artifactPath)}  ${path.basename(artifactPath)}`,
    );
    const sumsPath = path.join(OUTPUT_DIR, 'SHA256SUMS.txt');
    fs.writeFileSync(sumsPath, `${shaLines.join('\n')}\n`, 'utf8');

    process.stdout.write('\n[package] Release artifacts built successfully:\n');
    for (const line of shaLines) {
      process.stdout.write(`  ${line}\n`);
    }
    process.stdout.write(`  Output directory: ${OUTPUT_DIR}\n`);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

await main();
