import * as fs from 'node:fs';
import * as path from 'node:path';
import { MihomoInstallInfoSchema, type MihomoInstallInfo } from '@claudedeck/shared';

export const MIHOMO_RELEASES_URL = 'https://github.com/MetaCubeX/mihomo/releases/latest';

export interface GetMihomoInstallInfoOptions {
  workDir: string;
  binaryPath?: string | null;
  platform?: NodeJS.Platform;
  arch?: string;
}

function isExecutableBinarySync(candidatePath: string, platform: NodeJS.Platform): boolean {
  try {
    const stat = fs.statSync(candidatePath);
    if (!stat.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(candidatePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function resolveRecommendedAssetName(platform: NodeJS.Platform, arch: string): string {
  const normalizedArch = arch.trim().toLowerCase();

  if (platform === 'darwin') {
    if (normalizedArch === 'arm64') return 'mihomo-darwin-arm64.gz';
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-darwin-amd64-compatible.gz';
    }
    return `mihomo-darwin-${normalizedArch}.gz`;
  }

  if (platform === 'linux') {
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-linux-amd64-compatible.gz';
    }
    if (normalizedArch === 'arm64') return 'mihomo-linux-arm64.gz';
    return `mihomo-linux-${normalizedArch}.gz`;
  }

  if (platform === 'win32') {
    if (normalizedArch === 'x64' || normalizedArch === 'amd64') {
      return 'mihomo-windows-amd64-compatible.zip';
    }
    if (normalizedArch === 'arm64') return 'mihomo-windows-arm64.zip';
    return `mihomo-windows-${normalizedArch}.zip`;
  }

  const mappedArch = normalizedArch === 'x64' ? 'amd64' : normalizedArch;
  return `mihomo-${platform}-${mappedArch}.gz`;
}

export function getMihomoInstallInfo(
  options: GetMihomoInstallInfoOptions,
): MihomoInstallInfo {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const targetInstallPath = path.join(
    options.workDir,
    'bin',
    platform === 'win32' ? 'mihomo.exe' : 'mihomo',
  );

  let resolvedBinaryPath: string | null = null;
  if (options.binaryPath !== undefined) {
    resolvedBinaryPath =
      typeof options.binaryPath === 'string' && options.binaryPath.trim().length > 0
        ? options.binaryPath.trim()
        : null;
  } else if (isExecutableBinarySync(targetInstallPath, platform)) {
    resolvedBinaryPath = targetInstallPath;
  }

  return MihomoInstallInfoSchema.parse({
    installed: resolvedBinaryPath !== null,
    binaryPath: resolvedBinaryPath,
    platform,
    arch,
    recommendedAssetName: resolveRecommendedAssetName(platform, arch),
    recommendedReleaseUrl: MIHOMO_RELEASES_URL,
    targetInstallPath,
    brewCommand: platform === 'darwin' ? 'brew install mihomo' : null,
  });
}
