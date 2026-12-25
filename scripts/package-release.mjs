#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { bundleVpsServer } from './bundle-vps-server.mjs';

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

function parseCliOptionValue(flagName) {
  const argv = process.argv.slice(2);
  const prefix = `${flagName}=`;
  for (let i = 0; i < argv.length; i += 1) {
    const item = argv[i];
    if (item.startsWith(prefix)) {
      return item.slice(prefix.length).trim();
    }
    if (item === flagName) {
      return (argv[++i] ?? '').trim();
    }
  }
  return null;
}

function parseTargetsArg() {
  const explicitTargets = parseCliOptionValue('--targets');
  if (explicitTargets) {
    return explicitTargets
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  const platformRaw = parseCliOptionValue('--platform');
  const archRaw = parseCliOptionValue('--arch');
  if (platformRaw) {
    const normalizedPlatform = platformRaw.toLowerCase();
    const requestedArchs = archRaw
      ? archRaw
          .split(',')
          .map((a) => a.trim().toLowerCase())
          .filter(Boolean)
      : null;

    let platformTargets;
    if (normalizedPlatform === 'linux') {
      platformTargets = ['linux-x64', 'linux-arm64'];
    } else if (normalizedPlatform === 'darwin' || normalizedPlatform === 'macos') {
      platformTargets = ['darwin-arm64', 'darwin-x64'];
    } else if (normalizedPlatform === 'win32' || normalizedPlatform === 'windows') {
      platformTargets = ['win32-x64', 'win32-arm64'];
    } else if (normalizedPlatform === 'all') {
      platformTargets = [
        'darwin-arm64',
        'darwin-x64',
        'win32-x64',
        'linux-x64',
        'linux-arm64',
      ];
    } else {
      throw new Error(
        `Unsupported --platform value "${platformRaw}" (expected linux, darwin, win32, or all).`,
      );
    }

    if (requestedArchs && requestedArchs.length > 0 && !requestedArchs.includes('all')) {
      const filtered = platformTargets.filter((t) =>
        requestedArchs.some((arch) => t.endsWith(`-${arch}`)),
      );
      if (filtered.length === 0) {
        throw new Error(
          `No matching targets for --platform=${platformRaw} --arch=${archRaw}.`,
        );
      }
      return filtered;
    }

    if (normalizedPlatform === 'win32' || normalizedPlatform === 'windows') {
      return ['win32-x64'];
    }
    return platformTargets;
  }

  return ['darwin-arm64', 'darwin-x64', 'win32-x64'];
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

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function encodeDosDateTime(dateObj) {
  const year = Math.max(1980, Math.min(2107, dateObj.getFullYear()));
  const month = dateObj.getMonth() + 1;
  const day = dateObj.getDate();
  const hours = dateObj.getHours();
  const minutes = dateObj.getMinutes();
  const seconds = Math.floor(dateObj.getSeconds() / 2);
  const dosDate = ((year - 1980) << 9) | (month << 5) | day;
  const dosTime = (hours << 11) | (minutes << 5) | seconds;
  return { dosDate: dosDate & 0xffff, dosTime: dosTime & 0xffff };
}

function parseZip64Extra(extraBuf, needUncompressed, needCompressed, needOffset) {
  let pos = 0;
  while (pos + 4 <= extraBuf.length) {
    const headerId = extraBuf.readUInt16LE(pos);
    const dataSize = extraBuf.readUInt16LE(pos + 2);
    const dataEnd = pos + 4 + dataSize;
    if (dataEnd > extraBuf.length) break;
    if (headerId === 0x0001) {
      let fieldPos = pos + 4;
      const out = {};
      if (needUncompressed && fieldPos + 8 <= dataEnd) {
        out.uncompressedSize = Number(extraBuf.readBigUInt64LE(fieldPos));
        fieldPos += 8;
      }
      if (needCompressed && fieldPos + 8 <= dataEnd) {
        out.compressedSize = Number(extraBuf.readBigUInt64LE(fieldPos));
        fieldPos += 8;
      }
      if (needOffset && fieldPos + 8 <= dataEnd) {
        out.localHeaderOffset = Number(extraBuf.readBigUInt64LE(fieldPos));
      }
      return out;
    }
    pos = dataEnd;
  }
  return {};
}

function extractZipArchive(zipPath, destDir) {
  const zipBuf = fs.readFileSync(zipPath);
  if (zipBuf.length < 22) {
    throw new Error(`Invalid ZIP archive (too small): ${zipPath}`);
  }

  const resolvedDest = path.resolve(destDir);
  fs.mkdirSync(resolvedDest, { recursive: true });

  const minSearchOffset = Math.max(0, zipBuf.length - 22 - 65535);
  let eocdOffset = -1;
  for (let pos = zipBuf.length - 22; pos >= minSearchOffset; pos -= 1) {
    if (zipBuf.readUInt32LE(pos) === 0x06054b50) {
      const commentLen = zipBuf.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === zipBuf.length) {
        eocdOffset = pos;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error(`Invalid ZIP archive (missing End of Central Directory): ${zipPath}`);
  }

  let totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  let cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  let cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  if (
    (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) &&
    eocdOffset >= 20 &&
    zipBuf.readUInt32LE(eocdOffset - 20) === 0x07064b50
  ) {
    const zip64EocdOffset = Number(zipBuf.readBigUInt64LE(eocdOffset - 12));
    if (
      zip64EocdOffset >= 0 &&
      zip64EocdOffset + 56 <= zipBuf.length &&
      zipBuf.readUInt32LE(zip64EocdOffset) === 0x06064b50
    ) {
      totalEntries = Number(zipBuf.readBigUInt64LE(zip64EocdOffset + 32));
      cdSize = Number(zipBuf.readBigUInt64LE(zip64EocdOffset + 40));
      cdOffset = Number(zipBuf.readBigUInt64LE(zip64EocdOffset + 48));
    }
  }

  let cdPos = cdOffset;
  const cdEnd = cdOffset + cdSize;
  for (let i = 0; i < totalEntries && cdPos < cdEnd; i += 1) {
    if (cdPos + 46 > zipBuf.length || zipBuf.readUInt32LE(cdPos) !== 0x02014b50) {
      throw new Error(`Corrupt Central Directory entry in ${zipPath} at offset ${cdPos}`);
    }

    const compressionMethod = zipBuf.readUInt16LE(cdPos + 10);
    const expectedCrc32 = zipBuf.readUInt32LE(cdPos + 16) >>> 0;
    let compressedSize = zipBuf.readUInt32LE(cdPos + 20);
    let uncompressedSize = zipBuf.readUInt32LE(cdPos + 24);
    const fileNameLen = zipBuf.readUInt16LE(cdPos + 28);
    const extraLen = zipBuf.readUInt16LE(cdPos + 30);
    const commentLen = zipBuf.readUInt16LE(cdPos + 32);
    const externalAttrs = zipBuf.readUInt32LE(cdPos + 38);
    let localHeaderOffset = zipBuf.readUInt32LE(cdPos + 42);

    const nameStart = cdPos + 46;
    const extraStart = nameStart + fileNameLen;
    const nextCdPos = extraStart + extraLen + commentLen;
    if (nextCdPos > zipBuf.length) {
      throw new Error(`Truncated Central Directory entry in ${zipPath}`);
    }

    const rawEntryName = zipBuf.subarray(nameStart, extraStart).toString('utf8');
    if (
      uncompressedSize === 0xffffffff ||
      compressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      const z64 = parseZip64Extra(
        zipBuf.subarray(extraStart, extraStart + extraLen),
        uncompressedSize === 0xffffffff,
        compressedSize === 0xffffffff,
        localHeaderOffset === 0xffffffff,
      );
      if (z64.uncompressedSize !== undefined) uncompressedSize = z64.uncompressedSize;
      if (z64.compressedSize !== undefined) compressedSize = z64.compressedSize;
      if (z64.localHeaderOffset !== undefined) localHeaderOffset = z64.localHeaderOffset;
    }

    cdPos = nextCdPos;

    const normalizedEntry = rawEntryName.replace(/\\/g, '/');
    if (
      !normalizedEntry ||
      normalizedEntry.startsWith('/') ||
      normalizedEntry.includes('\0') ||
      /^[A-Za-z]:/.test(normalizedEntry)
    ) {
      throw new Error(`Unsafe ZIP entry path rejected: "${rawEntryName}"`);
    }
    const segments = normalizedEntry.split('/').filter(Boolean);
    if (segments.some((seg) => seg === '..' || seg === '.')) {
      throw new Error(`Path traversal ZIP entry rejected: "${rawEntryName}"`);
    }
    if (segments.length === 0) {
      continue;
    }

    const targetPath = path.resolve(resolvedDest, ...segments);
    if (targetPath !== resolvedDest && !targetPath.startsWith(`${resolvedDest}${path.sep}`)) {
      throw new Error(`Zip-Slip escape blocked for entry: "${rawEntryName}"`);
    }

    const isSymlink = ((externalAttrs >>> 16) & 0o170000) === 0o120000;
    if (isSymlink) {
      throw new Error(`Symlink ZIP entry rejected in extractZipArchive: "${rawEntryName}"`);
    }

    const isDirectory = normalizedEntry.endsWith('/') || (externalAttrs & 0x10) !== 0;
    if (isDirectory) {
      fs.mkdirSync(targetPath, { recursive: true });
      continue;
    }

    if (
      localHeaderOffset + 30 > zipBuf.length ||
      zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50
    ) {
      throw new Error(`Corrupt Local File Header in ${zipPath} for "${rawEntryName}"`);
    }
    const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBuf.length) {
      throw new Error(`Truncated compressed payload in ${zipPath} for "${rawEntryName}"`);
    }

    const compressedSlice = zipBuf.subarray(dataStart, dataEnd);
    let fileData;
    if (compressionMethod === 0) {
      fileData = compressedSlice;
    } else if (compressionMethod === 8) {
      fileData = zlib.inflateRawSync(compressedSlice);
    } else {
      throw new Error(
        `Unsupported ZIP compression method ${compressionMethod} for "${rawEntryName}"`,
      );
    }

    if (fileData.length !== uncompressedSize) {
      throw new Error(
        `Uncompressed size mismatch for "${rawEntryName}": expected ${uncompressedSize}, got ${fileData.length}`,
      );
    }
    const actualCrc32 = computeCrc32(fileData);
    if (actualCrc32 !== expectedCrc32) {
      throw new Error(
        `CRC-32 mismatch for "${rawEntryName}": expected 0x${expectedCrc32.toString(16)}, got 0x${actualCrc32.toString(16)}`,
      );
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, fileData);
    if (process.platform !== 'win32') {
      const unixMode = (externalAttrs >>> 16) & 0o777;
      if ((unixMode & 0o111) !== 0) {
        fs.chmodSync(targetPath, unixMode);
      }
    }
  }
}

function collectSortedFilesRecursive(dirPath, outList = []) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const dirs = [];
  const files = [];
  for (const entry of entries) {
    if (entry.isDirectory()) {
      dirs.push(entry.name);
    } else if (entry.isFile()) {
      files.push(entry.name);
    }
  }
  dirs.sort();
  files.sort();
  for (const fileName of files) {
    outList.push(path.join(dirPath, fileName));
  }
  for (const subDir of dirs) {
    collectSortedFilesRecursive(path.join(dirPath, subDir), outList);
  }
  return outList;
}

function createZipArchiveFromDir(srcRoot, outZipPath) {
  const baseParent = path.dirname(path.resolve(srcRoot));
  const files = collectSortedFilesRecursive(path.resolve(srcRoot));
  const centralDirChunks = [];
  let currentOffset = 0;

  const fd = fs.openSync(outZipPath, 'w');
  try {
    for (const fullPath of files) {
      const relPosix = path.relative(baseParent, fullPath).split(path.sep).join('/');
      const nameBuf = Buffer.from(relPosix, 'utf8');
      const rawData = fs.readFileSync(fullPath);
      const stat = fs.statSync(fullPath);
      const { dosDate, dosTime } = encodeDosDateTime(stat.mtime);
      const crc32Val = computeCrc32(rawData);

      let method = 0;
      let payload = rawData;
      if (rawData.length > 0) {
        const deflated = zlib.deflateRawSync(rawData, { level: 6 });
        if (deflated.length < rawData.length) {
          method = 8;
          payload = deflated;
        }
      }

      const utf8Flag = 0x0800;
      const localHeaderOffset = currentOffset;
      const localHeader = Buffer.alloc(30);
      localHeader.writeUInt32LE(0x04034b50, 0);
      localHeader.writeUInt16LE(20, 4); // version needed 2.0
      localHeader.writeUInt16LE(utf8Flag, 6);
      localHeader.writeUInt16LE(method, 8);
      localHeader.writeUInt16LE(dosTime, 10);
      localHeader.writeUInt16LE(dosDate, 12);
      localHeader.writeUInt32LE(crc32Val, 14);
      localHeader.writeUInt32LE(payload.length, 18);
      localHeader.writeUInt32LE(rawData.length, 22);
      localHeader.writeUInt16LE(nameBuf.length, 26);
      localHeader.writeUInt16LE(0, 28);

      fs.writeSync(fd, localHeader);
      fs.writeSync(fd, nameBuf);
      if (payload.length > 0) {
        fs.writeSync(fd, payload);
      }
      currentOffset += localHeader.length + nameBuf.length + payload.length;

      const unixPerm = (stat.mode & 0o777) || 0o644;
      const externalAttrs = ((0o100000 | unixPerm) << 16) >>> 0;
      const cdHeader = Buffer.alloc(46);
      cdHeader.writeUInt32LE(0x02014b50, 0);
      cdHeader.writeUInt16LE((3 << 8) | 20, 4); // UNIX + 2.0
      cdHeader.writeUInt16LE(20, 6);
      cdHeader.writeUInt16LE(utf8Flag, 8);
      cdHeader.writeUInt16LE(method, 10);
      cdHeader.writeUInt16LE(dosTime, 12);
      cdHeader.writeUInt16LE(dosDate, 14);
      cdHeader.writeUInt32LE(crc32Val, 16);
      cdHeader.writeUInt32LE(payload.length, 20);
      cdHeader.writeUInt32LE(rawData.length, 24);
      cdHeader.writeUInt16LE(nameBuf.length, 28);
      cdHeader.writeUInt16LE(0, 30);
      cdHeader.writeUInt16LE(0, 32);
      cdHeader.writeUInt16LE(0, 34);
      cdHeader.writeUInt16LE(0, 36);
      cdHeader.writeUInt32LE(externalAttrs, 38);
      cdHeader.writeUInt32LE(localHeaderOffset, 42);

      centralDirChunks.push(cdHeader, nameBuf);
    }

    const cdOffset = currentOffset;
    let cdSize = 0;
    for (const chunk of centralDirChunks) {
      fs.writeSync(fd, chunk);
      cdSize += chunk.length;
    }

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(files.length, 8);
    eocd.writeUInt16LE(files.length, 10);
    eocd.writeUInt32LE(cdSize, 12);
    eocd.writeUInt32LE(cdOffset, 16);
    eocd.writeUInt16LE(0, 20);
    fs.writeSync(fd, eocd);
  } finally {
    fs.closeSync(fd);
  }
}

async function downloadFileWithRetry(url, destPath, { retries = 3, timeoutMs = 120_000 } = {}) {
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt += 1) {
    fs.rmSync(destPath, { force: true });
    try {
      const response = await fetch(url, {
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok || !response.body) {
        throw new Error(`HTTP ${response.status} ${response.statusText} fetching ${url}`);
      }
      await pipeline(Readable.fromWeb(response.body), fs.createWriteStream(destPath));
      return;
    } catch (err) {
      lastErr = err;
      fs.rmSync(destPath, { force: true });
      if (attempt < retries) {
        const delayMs = 500 * Math.pow(2, attempt - 1);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  throw lastErr;
}

function findExecutable(candidates) {
  const locatorBin = process.platform === 'win32' ? 'where.exe' : 'which';
  for (const candidate of candidates) {
    if (path.isAbsolute(candidate)) {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
      continue;
    }
    try {
      const resolved = execFileSync(locatorBin, [candidate], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        windowsHide: true,
      })
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find(Boolean);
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
    await downloadFileWithRetry(shasumsUrl, tmpShasumsPath, {
      retries: 3,
      timeoutMs: 30_000,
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

async function ensureElectronRuntimeZip(target, checksums) {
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

  // Check standard local Electron caches across macOS, Linux, and Windows before downloading
  const winLocalAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const homeCacheDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'electron'),
    path.join(os.homedir(), '.cache', 'electron'),
    path.join(winLocalAppData, 'electron', 'Cache'),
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
  await downloadFileWithRetry(url, tmpZip, {
    retries: 3,
    timeoutMs: 300_000,
  });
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
  const stageTranslatorCoreDir = path.join(stageRoot, 'translator-core');
  const stageServerDir = path.join(stageRoot, 'server');
  const srcTranslatorCore = path.join(repoRoot, 'packages', 'proxy-core', 'translator-core');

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
    license: 'SEE LICENSE IN LICENSE',
    main: './dist-electron/main/index.cjs',
  };
  fs.writeFileSync(
    path.join(stageAppDir, 'package.json'),
    `${JSON.stringify(packagedPkgJson, null, 2)}\n`,
    'utf8',
  );

  // Build-time zero-host-path-leak assertion across staged desktop text bundles
  const hostHomeDir = os.homedir();
  if (hostHomeDir && hostHomeDir !== '/' && hostHomeDir.length > 3) {
    const homeVariants = [
      hostHomeDir,
      hostHomeDir.replace(/\\/g, '/'),
      JSON.stringify(hostHomeDir).slice(1, -1),
    ].filter(Boolean);
    const assertNoHomeLeakInDir = (dirPath) => {
      if (!fs.existsSync(dirPath)) return;
      for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
        const fullPath = path.join(dirPath, entry.name);
        if (entry.isDirectory()) {
          assertNoHomeLeakInDir(fullPath);
        } else if (entry.isFile() && /\.(?:cjs|mjs|js|css|html|json)$/i.test(entry.name)) {
          const text = fs.readFileSync(fullPath, 'utf8');
          for (const candidate of homeVariants) {
            if (text.includes(candidate)) {
              throw new Error(
                `Packager self-check failed: host home directory path leaked into ${path.relative(stageAppDir, fullPath)}.`,
              );
            }
          }
        }
      }
    };
    assertNoHomeLeakInDir(stageAppDir);
  }

  fs.mkdirSync(stageGuestDir, { recursive: true });
  for (const scriptName of ['profile-netns-init.sh', 'install-claude-guest.sh']) {
    const srcGuest = path.join(repoRoot, 'guest', scriptName);
    if (fs.existsSync(srcGuest)) {
      const dstGuest = path.join(stageGuestDir, scriptName);
      fs.copyFileSync(srcGuest, dstGuest);
      if (process.platform !== 'win32') {
        fs.chmodSync(dstGuest, 0o755);
      }
    }
  }

  if (!fs.existsSync(srcTranslatorCore)) {
    throw new Error(
      `Missing build/runtime asset directory: ${srcTranslatorCore}. Run 'pnpm run build' first.`,
    );
  }
  fs.cpSync(srcTranslatorCore, stageTranslatorCoreDir, { recursive: true });

  const vpsServerBundle = await bundleVpsServer();
  fs.mkdirSync(stageServerDir, { recursive: true });
  const stagedVpsBundlePath = path.join(stageServerDir, 'claude-vm-server.bundle.cjs');
  fs.copyFileSync(vpsServerBundle.outfile, stagedVpsBundlePath);
  if (process.platform !== 'win32') {
    fs.chmodSync(stagedVpsBundlePath, 0o755);
  }

  return { stageAppDir, stageGuestDir, stageTranslatorCoreDir, stageServerDir };
}

function buildMacDmg({
  arch,
  electronZipPath,
  stageAppDir,
  stageGuestDir,
  stageTranslatorCoreDir,
  stageServerDir,
  workDir,
}) {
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
  if (stageTranslatorCoreDir && fs.existsSync(stageTranslatorCoreDir)) {
    fs.cpSync(stageTranslatorCoreDir, path.join(resourcesDir, 'translator-core'), {
      recursive: true,
    });
  }
  if (stageServerDir && fs.existsSync(stageServerDir)) {
    fs.cpSync(stageServerDir, path.join(resourcesDir, 'server'), {
      recursive: true,
    });
  }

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
  stageTranslatorCoreDir,
  stageServerDir,
  workDir,
  requireNsis = false,
}) {
  const archLabel = arch === 'arm64' ? 'arm64' : 'x64';
  const winRoot = path.join(workDir, `win-${archLabel}`);
  const appDir = path.join(winRoot, APP_NAME);
  fs.mkdirSync(appDir, { recursive: true });

  process.stdout.write(`[package] Staging Windows (${archLabel}) runtime directory...\n`);
  extractZipArchive(electronZipPath, appDir);

  fs.renameSync(path.join(appDir, 'electron.exe'), path.join(appDir, `${APP_NAME}.exe`));
  const resourcesDir = path.join(appDir, 'resources');
  fs.rmSync(path.join(resourcesDir, 'default_app.asar'), { recursive: true, force: true });
  fs.cpSync(stageAppDir, path.join(resourcesDir, 'app'), { recursive: true });
  fs.cpSync(stageGuestDir, path.join(resourcesDir, 'guest'), { recursive: true });
  if (stageTranslatorCoreDir && fs.existsSync(stageTranslatorCoreDir)) {
    fs.cpSync(stageTranslatorCoreDir, path.join(resourcesDir, 'translator-core'), {
      recursive: true,
    });
  }
  if (stageServerDir && fs.existsSync(stageServerDir)) {
    fs.cpSync(stageServerDir, path.join(resourcesDir, 'server'), {
      recursive: true,
    });
  }

  const builtArtifacts = [];

  // 1. Portable .zip archive
  const portableName = `${APP_NAME}-${APP_VERSION}-Windows-${archLabel}-Portable.zip`;
  const portablePath = path.join(OUTPUT_DIR, portableName);
  fs.rmSync(portablePath, { force: true });
  process.stdout.write(`[package] Creating ${portableName}...\n`);
  createZipArchiveFromDir(appDir, portablePath);
  builtArtifacts.push(portablePath);

  // 2. Native Windows Setup .exe installer via makensis (NSIS)
  const makensisBin = findExecutable([
    ...(process.platform === 'win32'
      ? [
          'C:\\Program Files (x86)\\NSIS\\makensis.exe',
          'C:\\Program Files\\NSIS\\makensis.exe',
        ]
      : ['/opt/homebrew/bin/makensis', '/usr/local/bin/makensis']),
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
      'VIAddVersionKey "LegalCopyright" "MIT + No Capture License (MITNC-1.1)"',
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
      `  File /r "\${SOURCE_DIR}${path.sep}*"`,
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

    const nsisContent = process.platform === 'win32' ? `\uFEFF${nsisScript}` : nsisScript;
    fs.writeFileSync(nsisScriptPath, nsisContent, 'utf8');
    process.stdout.write(`[package] Compiling ${setupName} via makensis...\n`);
    const makensisArgs =
      process.platform === 'win32' ? ['/V2', nsisScriptPath] : ['-WX', '-V2', nsisScriptPath];
    execFileSync(makensisBin, makensisArgs, { stdio: 'inherit' });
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

function computeDirectorySizeBytes(dirPath) {
  let total = 0;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) {
      continue;
    }
    if (entry.isDirectory()) {
      total += computeDirectorySizeBytes(fullPath);
    } else if (entry.isFile()) {
      total += fs.statSync(fullPath).size;
    }
  }
  return total;
}

function stripUnusedElectronLocales(localesDir) {
  if (!fs.existsSync(localesDir)) {
    return;
  }
  const keepPattern = /^(?:en(?:-US|-GB)?|zh-(?:CN|TW))\.pak$/i;
  for (const entry of fs.readdirSync(localesDir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.pak') && !keepPattern.test(entry.name)) {
      fs.rmSync(path.join(localesDir, entry.name), { force: true });
    }
  }
}

function applyLinuxRuntimePermissions(targetAppDir) {
  if (process.platform === 'win32') {
    return;
  }
  for (const binName of [APP_NAME, `${APP_NAME}.bin`]) {
    const binPath = path.join(targetAppDir, binName);
    if (fs.existsSync(binPath)) {
      fs.chmodSync(binPath, 0o755);
    }
  }
  const crashpadBin = path.join(targetAppDir, 'chrome_crashpad_handler');
  if (fs.existsSync(crashpadBin)) {
    fs.chmodSync(crashpadBin, 0o755);
  }
  const guestScriptsDir = path.join(targetAppDir, 'resources', 'guest');
  if (fs.existsSync(guestScriptsDir)) {
    for (const name of fs.readdirSync(guestScriptsDir)) {
      if (name.endsWith('.sh')) {
        fs.chmodSync(path.join(guestScriptsDir, name), 0o755);
      }
    }
  }
  const serverBundle = path.join(
    targetAppDir,
    'resources',
    'server',
    'claude-vm-server.bundle.cjs',
  );
  if (fs.existsSync(serverBundle)) {
    fs.chmodSync(serverBundle, 0o755);
  }
  const chromeSandbox = path.join(targetAppDir, 'chrome-sandbox');
  if (fs.existsSync(chromeSandbox)) {
    try {
      fs.chmodSync(chromeSandbox, 0o4755);
    } catch {
      fs.chmodSync(chromeSandbox, 0o755);
    }
  }
}

function buildLinuxPackages({
  arch,
  electronZipPath,
  stageAppDir,
  stageGuestDir,
  stageTranslatorCoreDir,
  stageServerDir,
  workDir,
  outputDir = OUTPUT_DIR,
  hostPlatform = process.platform,
}) {
  const archLabel = arch === 'arm64' ? 'arm64' : 'x64';
  const linuxRoot = path.join(workDir, `linux-${archLabel}`);
  const appDir = path.join(linuxRoot, APP_NAME);
  fs.mkdirSync(appDir, { recursive: true });

  process.stdout.write(`[package] Staging Linux (${archLabel}) runtime directory...\n`);
  extractZipArchive(electronZipPath, appDir);

  fs.renameSync(path.join(appDir, 'electron'), path.join(appDir, `${APP_NAME}.bin`));
  const linuxLauncherPath = path.join(appDir, APP_NAME);
  const linuxLauncherScript = [
    '#!/bin/sh',
    'SELF=$(readlink -f "$0" 2>/dev/null || printf "%s" "$0")',
    'HERE=${SELF%/*}',
    'EXTRA_FLAGS=""',
    'if ! unshare -Ur true >/dev/null 2>&1; then',
    '  SANDBOX_BIN="${HERE}/chrome-sandbox"',
    '  if [ ! -u "${SANDBOX_BIN}" ] || [ "$(stat -c "%u" "${SANDBOX_BIN}" 2>/dev/null || echo 1)" != "0" ]; then',
    '    EXTRA_FLAGS="--no-sandbox"',
    '  fi',
    'fi',
    `exec "\${HERE}/${APP_NAME}.bin" \${EXTRA_FLAGS} "$@"`,
    '',
  ].join('\n');
  fs.writeFileSync(linuxLauncherPath, linuxLauncherScript, 'utf8');
  stripUnusedElectronLocales(path.join(appDir, 'locales'));

  const resourcesDir = path.join(appDir, 'resources');
  fs.rmSync(path.join(resourcesDir, 'default_app.asar'), { recursive: true, force: true });
  fs.cpSync(stageAppDir, path.join(resourcesDir, 'app'), { recursive: true });
  fs.cpSync(stageGuestDir, path.join(resourcesDir, 'guest'), { recursive: true });
  if (stageTranslatorCoreDir && fs.existsSync(stageTranslatorCoreDir)) {
    fs.cpSync(stageTranslatorCoreDir, path.join(resourcesDir, 'translator-core'), {
      recursive: true,
    });
  }
  if (stageServerDir && fs.existsSync(stageServerDir)) {
    fs.cpSync(stageServerDir, path.join(resourcesDir, 'server'), {
      recursive: true,
    });
  }
  applyLinuxRuntimePermissions(appDir);

  const builtArtifacts = [];

  // 1. Portable Linux .tar.gz archive
  const tarBin = findExecutable(['/usr/bin/tar', '/bin/tar', 'tar']);
  if (!tarBin) {
    throw new Error('tar executable is required to package Linux .tar.gz archive, but was not found.');
  }
  const tarGzName = `${APP_NAME}-${APP_VERSION}-Linux-${archLabel}.tar.gz`;
  const tarGzPath = path.join(outputDir, tarGzName);
  fs.rmSync(tarGzPath, { force: true });
  process.stdout.write(`[package] Creating ${tarGzName}...\n`);
  const tarArgs =
    process.platform === 'linux'
      ? ['--owner=0', '--group=0', '-czf', tarGzPath, '-C', linuxRoot, APP_NAME]
      : ['-czf', tarGzPath, '-C', linuxRoot, APP_NAME];
  execFileSync(tarBin, tarArgs, {
    stdio: 'inherit',
    env: {
      ...process.env,
      COPYFILE_DISABLE: '1',
    },
  });
  builtArtifacts.push(tarGzPath);

  // 2. Debian/Ubuntu .deb package when dpkg-deb is available on Linux
  const dpkgDebBin =
    hostPlatform === 'linux'
      ? findExecutable(['/usr/bin/dpkg-deb', '/bin/dpkg-deb', 'dpkg-deb'])
      : null;
  if (dpkgDebBin) {
    const debName = `${APP_NAME}-${APP_VERSION}-Linux-${archLabel}.deb`;
    const debOutPath = path.join(outputDir, debName);
    fs.rmSync(debOutPath, { force: true });

    const debRoot = path.join(workDir, `deb-${archLabel}`);
    const debianMetaDir = path.join(debRoot, 'DEBIAN');
    const optAppDir = path.join(debRoot, 'opt', APP_NAME);
    const usrBinDir = path.join(debRoot, 'usr', 'bin');
    const applicationsDir = path.join(debRoot, 'usr', 'share', 'applications');
    const pixmapsDir = path.join(debRoot, 'usr', 'share', 'pixmaps');
    const hicolorAppsDir = path.join(
      debRoot,
      'usr',
      'share',
      'icons',
      'hicolor',
      '512x512',
      'apps',
    );

    for (const dir of [
      debianMetaDir,
      path.dirname(optAppDir),
      usrBinDir,
      applicationsDir,
      pixmapsDir,
      hicolorAppsDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
    }

    fs.cpSync(appDir, optAppDir, { recursive: true });
    applyLinuxRuntimePermissions(optAppDir);

    fs.symlinkSync(`/opt/${APP_NAME}/${APP_NAME}`, path.join(usrBinDir, 'claude-vm-desktop'));

    const iconPngSrc = path.join(stageAppDir, 'assets', 'icon.png');
    if (fs.existsSync(iconPngSrc)) {
      const dstPixmap = path.join(pixmapsDir, 'claude-vm.png');
      const dstHicolor = path.join(hicolorAppsDir, 'claude-vm.png');
      fs.copyFileSync(iconPngSrc, dstPixmap);
      fs.copyFileSync(iconPngSrc, dstHicolor);
      fs.chmodSync(dstPixmap, 0o644);
      fs.chmodSync(dstHicolor, 0o644);
    }

    const desktopEntry = [
      '[Desktop Entry]',
      `Name=${APP_NAME}`,
      'Comment=Anti-detect multi-profile isolation console for Claude Desktop, Claude Code, and Chromium',
      `Exec=/opt/${APP_NAME}/${APP_NAME} %U`,
      'Terminal=false',
      'Type=Application',
      'Icon=claude-vm',
      `StartupWMClass=${APP_NAME}`,
      'Categories=Development;Utility;Network;',
      '',
    ].join('\n');
    const desktopEntryPath = path.join(applicationsDir, 'claude-vm.desktop');
    fs.writeFileSync(desktopEntryPath, desktopEntry, 'utf8');
    fs.chmodSync(desktopEntryPath, 0o644);

    const installedSizeKiB = Math.max(1, Math.ceil(computeDirectorySizeBytes(debRoot) / 1024));
    const debArch = arch === 'arm64' ? 'arm64' : 'amd64';
    const controlContent = [
      'Package: claude-vm',
      `Version: ${APP_VERSION}`,
      'Section: utils',
      'Priority: optional',
      `Architecture: ${debArch}`,
      `Installed-Size: ${installedSizeKiB}`,
      'Depends: libgtk-3-0 | libgtk-3-0t64, libnotify4, libnss3, libxss1, libxtst6, xdg-utils, libatspi2.0-0 | libatspi2.0-0t64, libdrm2, libgbm1, libasound2 | libasound2t64',
      'Maintainer: Claude-VM Contributors <noreply@claudevm.local>',
      'Homepage: https://github.com/miaoyofun/claude-vm',
      'Description: Claude-VM anti-detect multi-profile isolation workbench',
      ' Anti-detect multi-profile isolation console for Claude Desktop, Claude Code,',
      ' and Chromium with fail-closed proxy enforcement and remote VPS WSS tunneling.',
      '',
    ].join('\n');
    const controlPath = path.join(debianMetaDir, 'control');
    fs.writeFileSync(controlPath, controlContent, 'utf8');
    fs.chmodSync(debianMetaDir, 0o755);
    fs.chmodSync(controlPath, 0o644);

    process.stdout.write(`[package] Building ${debName} via dpkg-deb...\n`);
    execFileSync(dpkgDebBin, ['--build', '--root-owner-group', debRoot, debOutPath], {
      stdio: 'inherit',
    });
    builtArtifacts.push(debOutPath);
  } else if (hostPlatform === 'linux') {
    process.stdout.write(
      '[package] Warning: dpkg-deb not found in PATH; skipped Linux .deb package (.tar.gz was generated).\n',
    );
  }

  // 3. Linux .AppImage when appimagetool is available in PATH
  const appimageToolBin =
    hostPlatform === 'linux'
      ? findExecutable([
          'appimagetool',
          'appimagetool-x86_64.AppImage',
          'appimagetool-aarch64.AppImage',
        ])
      : null;
  if (appimageToolBin) {
    const appImageName = `${APP_NAME}-${APP_VERSION}-Linux-${archLabel}.AppImage`;
    const appImageOutPath = path.join(outputDir, appImageName);
    fs.rmSync(appImageOutPath, { force: true });

    const appDirStage = path.join(workDir, `AppDir-${archLabel}`);
    fs.cpSync(appDir, appDirStage, { recursive: true });
    applyLinuxRuntimePermissions(appDirStage);

    const appRunPath = path.join(appDirStage, 'AppRun');
    const appRunScript = [
      '#!/bin/sh',
      'SELF=$(readlink -f "$0")',
      'HERE=${SELF%/*}',
      'export ELECTRON_FORCE_IS_PACKAGED=1',
      `exec "\${HERE}/${APP_NAME}" "$@"`,
      '',
    ].join('\n');
    fs.writeFileSync(appRunPath, appRunScript, 'utf8');
    fs.chmodSync(appRunPath, 0o755);

    const appImageDesktop = [
      '[Desktop Entry]',
      `Name=${APP_NAME}`,
      `Exec=${APP_NAME} %U`,
      'Terminal=false',
      'Type=Application',
      'Icon=claude-vm',
      `StartupWMClass=${APP_NAME}`,
      'Categories=Development;Utility;Network;',
      '',
    ].join('\n');
    const appImageDesktopPath = path.join(appDirStage, 'claude-vm.desktop');
    fs.writeFileSync(appImageDesktopPath, appImageDesktop, 'utf8');
    fs.chmodSync(appImageDesktopPath, 0o644);

    const iconPngSrc = path.join(stageAppDir, 'assets', 'icon.png');
    if (fs.existsSync(iconPngSrc)) {
      fs.copyFileSync(iconPngSrc, path.join(appDirStage, 'claude-vm.png'));
      fs.copyFileSync(iconPngSrc, path.join(appDirStage, '.DirIcon'));
    }

    process.stdout.write(`[package] Building ${appImageName} via appimagetool...\n`);
    execFileSync(appimageToolBin, [appDirStage, appImageOutPath], {
      stdio: 'inherit',
      env: {
        ...process.env,
        ARCH: arch === 'arm64' ? 'aarch64' : 'x86_64',
        APPIMAGE_EXTRACT_AND_RUN: '1',
      },
    });
    fs.chmodSync(appImageOutPath, 0o755);
    builtArtifacts.push(appImageOutPath);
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
    const { stageAppDir, stageGuestDir, stageTranslatorCoreDir, stageServerDir } =
      await stageSelfContainedAppPayload(path.join(workDir, 'payload'));
    const checksums = await fetchElectronChecksums();
    const allBuiltPaths = [];

    for (const target of targets) {
      const zipPath = await ensureElectronRuntimeZip(target, checksums);
      if (target === 'darwin-arm64' || target === 'darwin-x64') {
        const arch = target.endsWith('arm64') ? 'arm64' : 'x64';
        allBuiltPaths.push(
          ...buildMacDmg({
            arch,
            electronZipPath: zipPath,
            stageAppDir,
            stageGuestDir,
            stageTranslatorCoreDir,
            stageServerDir,
            workDir,
          }),
        );
      } else if (target === 'win32-x64' || target === 'win32-arm64') {
        const arch = target.endsWith('arm64') ? 'arm64' : 'x64';
        allBuiltPaths.push(
          ...buildWindowsPackages({
            arch,
            electronZipPath: zipPath,
            stageAppDir,
            stageGuestDir,
            stageTranslatorCoreDir,
            stageServerDir,
            workDir,
            requireNsis,
          }),
        );
      } else if (target === 'linux-x64' || target === 'linux-arm64') {
        const arch = target.endsWith('arm64') ? 'arm64' : 'x64';
        allBuiltPaths.push(
          ...buildLinuxPackages({
            arch,
            electronZipPath: zipPath,
            stageAppDir,
            stageGuestDir,
            stageTranslatorCoreDir,
            stageServerDir,
            workDir,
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

export {
  buildLinuxPackages,
  createZipArchiveFromDir,
  extractZipArchive,
  findExecutable,
  parseTargetsArg,
  stripUnusedElectronLocales,
};

const isDirectCliEntry =
  Boolean(process.argv[1]) &&
  fs.realpathSync(path.resolve(process.argv[1])) ===
    fs.realpathSync(fileURLToPath(import.meta.url));

if (isDirectCliEntry) {
  await main();
}
