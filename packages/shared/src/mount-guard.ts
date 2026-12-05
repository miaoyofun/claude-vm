import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AuthorizedMountSchema, type AuthorizedMount } from './schemas.js';

export class MountSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MountSecurityError';
  }
}

const SYSTEM_FORBIDDEN_PREFIXES = [
  '/root',
  '/System',
  '/Library',
  '/etc',
  '/private/etc',
  '/private/var/db',
  '/private/var/root',
  '/private/var/log',
  '/private/var/run',
  '/var/db',
  '/var/root',
  '/var/log',
  '/var/run',
  '/var/lib',
  '/usr',
  '/bin',
  '/sbin',
  '/opt',
  '/proc',
  '/sys',
  '/dev',
  '/cores',
  '/Applications',
];

const SYSTEM_EXACT_OR_ANCESTOR_ONLY = ['/var', '/private/var', '/tmp', '/private/tmp'];

const WINDOWS_SYSTEM_FORBIDDEN_PREFIXES = [
  'C:\\Windows',
  'C:\\ProgramData',
  'C:\\Program Files',
  'C:\\Program Files (x86)',
];

function isCaseInsensitivePlatform(platform: NodeJS.Platform = process.platform): boolean {
  return platform === 'darwin' || platform === 'win32';
}

function getPathApi(platform: NodeJS.Platform = process.platform): typeof path.posix {
  return platform === 'win32' ? path.win32 : path.posix;
}

function normalizeForComparison(p: string, platform: NodeJS.Platform = process.platform): string {
  return isCaseInsensitivePlatform(platform) ? p.toLowerCase() : p;
}

function realpathSyncCanonical(targetPath: string): string {
  if (typeof fs.realpathSync.native === 'function') {
    return fs.realpathSync.native(targetPath);
  }
  return fs.realpathSync(targetPath);
}

function getSystemForbiddenPrefixes(platform: NodeJS.Platform = process.platform): readonly string[] {
  if (platform === 'win32') {
    const prefixes = [...WINDOWS_SYSTEM_FORBIDDEN_PREFIXES];
    const sysRoot = process.env.SystemRoot?.trim();
    if (sysRoot) {
      const seenLower = new Set(prefixes.map((p) => p.toLowerCase()));
      if (!seenLower.has(sysRoot.toLowerCase())) {
        prefixes.push(sysRoot);
      }
    }
    return prefixes;
  }
  return SYSTEM_FORBIDDEN_PREFIXES;
}

function normalizeNoTrailingSep(p: string, platform: NodeJS.Platform = process.platform): string {
  const pathApi = getPathApi(platform);
  const resolved = pathApi.resolve(p);
  if (resolved === pathApi.parse(resolved).root) {
    return resolved;
  }
  return resolved.replace(/[\\/]+$/, '');
}

function isSameOrParentPath(
  parentCandidate: string,
  childCandidate: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const pathApi = getPathApi(platform);
  const parent = normalizeForComparison(normalizeNoTrailingSep(parentCandidate, platform), platform);
  const child = normalizeForComparison(normalizeNoTrailingSep(childCandidate, platform), platform);
  const rel = pathApi.relative(parent, child);
  if (rel === '') return true;
  if (pathApi.isAbsolute(rel)) return false;
  if (
    rel === '..' ||
    rel.startsWith(`..${pathApi.sep}`) ||
    (platform === 'win32' && rel.startsWith('../'))
  ) {
    return false;
  }
  return true;
}

function relativeFromSameOrParent(
  parent: string,
  child: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathApi = getPathApi(platform);
  const normParent = normalizeNoTrailingSep(parent, platform);
  const normChild = normalizeNoTrailingSep(child, platform);
  if (!isCaseInsensitivePlatform(platform)) {
    return pathApi.relative(normParent, normChild);
  }
  const cmpParent = normParent.toLowerCase();
  const cmpChild = normChild.toLowerCase();
  if (cmpChild === cmpParent) return '';
  const prefix = cmpParent.endsWith(pathApi.sep) ? cmpParent : `${cmpParent}${pathApi.sep}`;
  if (cmpChild.startsWith(prefix)) {
    return normChild.slice(prefix.length);
  }
  return pathApi.relative(cmpParent, cmpChild);
}

function safeCanonicalizeExistingDir(
  targetPath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(targetPath);
  } catch {
    throw new MountSecurityError('Authorized project directory does not exist.');
  }
  if (!stat.isDirectory()) {
    throw new MountSecurityError('Authorized project path must be a directory.');
  }
  return normalizeNoTrailingSep(realpathSyncCanonical(targetPath), platform);
}

function canonicalizeOptionalDir(
  dirPath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  try {
    return normalizeNoTrailingSep(realpathSyncCanonical(dirPath), platform);
  } catch {
    return normalizeNoTrailingSep(dirPath, platform);
  }
}

export function toGuestMountPath(guestAlias: string): string {
  const parsed = AuthorizedMountSchema.shape.guestAlias.safeParse(guestAlias);
  if (!parsed.success) {
    throw new MountSecurityError(`Invalid guest project alias "${guestAlias}"`);
  }
  return path.posix.join('/workspace/projects', parsed.data);
}

export interface ValidateMountOptions {
  homeDir?: string;
  id?: string;
  platform?: NodeJS.Platform;
}

/**
 * Enforces strict project-only folder mounting / tunneling:
 * - Resolves realpath to defeat symlink aliasing.
 * - Rejects filesystem root (/), $HOME itself, ancestors of $HOME (/Users, /home),
 *   system folders, $HOME/Library, $HOME/AppData, $HOME/Applications, and ANY dot-directory
 *   under $HOME (e.g., ~/.ssh, ~/.claude, ~/.config, ~/.aws, ~/.gnupg, ~/.gemini).
 * - Rejects nested/overlapping mounts and duplicate aliases.
 */
export function validateAuthorizedMount(
  input: { hostPath: string; guestAlias: string; readOnly?: boolean },
  existingMounts: readonly AuthorizedMount[] = [],
  options: ValidateMountOptions = {},
): AuthorizedMount {
  const aliasCheck = AuthorizedMountSchema.shape.guestAlias.safeParse(input.guestAlias);
  if (!aliasCheck.success) {
    throw new MountSecurityError(
      `Invalid guest project alias "${input.guestAlias}": use letters, digits, '.', '_', or '-'`,
    );
  }

  const platform = options.platform ?? process.platform;
  const pathApi = getPathApi(platform);
  const realHostPath = safeCanonicalizeExistingDir(input.hostPath, platform);
  const rootPath = pathApi.parse(realHostPath).root;
  if (
    normalizeForComparison(realHostPath, platform) ===
    normalizeForComparison(rootPath, platform)
  ) {
    throw new MountSecurityError('Mounting filesystem root is strictly forbidden.');
  }

  const rawHome = options.homeDir ?? os.homedir();
  const realHome = canonicalizeOptionalDir(rawHome, platform);

  // 1. Block $HOME itself and any ancestor of $HOME (e.g. /Users, /home, C:\Users)
  if (isSameOrParentPath(realHostPath, realHome, platform)) {
    throw new MountSecurityError(
      'Mounting the host home directory or any of its parent directories is strictly forbidden.',
    );
  }

  // 1b. Block sibling user home directories under /Users, /home, or <drive>:\Users on win32
  const homeParent = pathApi.dirname(realHome);
  const homeParentCmp = normalizeForComparison(homeParent, platform);
  const isPosixUsersRoot =
    platform !== 'win32' &&
    (homeParentCmp === normalizeForComparison('/Users', platform) ||
      homeParentCmp === normalizeForComparison('/home', platform));
  const isWinUsersRoot =
    platform === 'win32' && /^[a-z]:[\\/]users$/i.test(homeParent);
  if (
    (isPosixUsersRoot || isWinUsersRoot) &&
    isSameOrParentPath(homeParent, realHostPath, platform) &&
    !isSameOrParentPath(realHome, realHostPath, platform)
  ) {
    throw new MountSecurityError('Mounting another user home directory is strictly forbidden.');
  }

  // 2. Block OS system directories
  for (const sysPrefix of getSystemForbiddenPrefixes(platform)) {
    const canonicalSys = canonicalizeOptionalDir(sysPrefix, platform);
    if (
      isSameOrParentPath(canonicalSys, realHostPath, platform) ||
      isSameOrParentPath(realHostPath, canonicalSys, platform)
    ) {
      throw new MountSecurityError(
        `Mounting system directory "${sysPrefix}" is strictly forbidden.`,
      );
    }
  }

  if (platform !== 'win32') {
    for (const exactOrAncestor of SYSTEM_EXACT_OR_ANCESTOR_ONLY) {
      const canonicalDir = canonicalizeOptionalDir(exactOrAncestor, platform);
      if (isSameOrParentPath(realHostPath, canonicalDir, platform)) {
        throw new MountSecurityError(
          `Mounting broad system/temp directory "${exactOrAncestor}" directly is strictly forbidden.`,
        );
      }
    }
  }
  const canonicalOsTmp = canonicalizeOptionalDir(os.tmpdir(), platform);
  if (isSameOrParentPath(realHostPath, canonicalOsTmp, platform)) {
    throw new MountSecurityError(
      'Mounting the OS temp root directory directly is strictly forbidden.',
    );
  }

  // 3. Checks specific to paths inside $HOME
  if (isSameOrParentPath(realHome, realHostPath, platform)) {
    const relFromHome = relativeFromSameOrParent(realHome, realHostPath, platform);
    const segments = relFromHome.split(pathApi.sep).filter(Boolean);
    const topSegment = segments[0] ?? '';
    const topSegmentCmp = normalizeForComparison(topSegment, platform);

    if (
      topSegmentCmp === normalizeForComparison('Library', platform) ||
      topSegmentCmp === normalizeForComparison('AppData', platform) ||
      topSegmentCmp === normalizeForComparison('Applications', platform)
    ) {
      throw new MountSecurityError(
        `Mounting "$HOME/${topSegment}" or any subdirectory inside it is strictly forbidden.`,
      );
    }

    // Reject ANY dot-directory in the path (e.g. ~/.ssh, ~/.claude, ~/.config, ~/work/.secret)
    if (segments.some((seg) => seg.startsWith('.'))) {
      throw new MountSecurityError(
        'Mounting hidden dot-directories under $HOME (such as ~/.ssh, ~/.claude, ~/.config) is strictly forbidden.',
      );
    }
  } else {
    // Even outside $HOME, reject hidden dot-segments at mount root (e.g. /data/.ssh)
    const segments = realHostPath.split(pathApi.sep).filter(Boolean);
    if (segments.some((seg) => seg.startsWith('.'))) {
      throw new MountSecurityError(
        'Mounting hidden dot-directories is strictly forbidden.',
      );
    }
  }

  // 4. Prevent duplicate aliases or overlapping/nested mounts within a profile
  for (const existing of existingMounts) {
    if (options.id && existing.id === options.id) continue;
    if (existing.guestAlias.toLowerCase() === input.guestAlias.toLowerCase()) {
      throw new MountSecurityError(`Duplicate guest project alias "${input.guestAlias}".`);
    }
    const existingReal = canonicalizeOptionalDir(existing.hostPath, platform);
    if (
      isSameOrParentPath(existingReal, realHostPath, platform) ||
      isSameOrParentPath(realHostPath, existingReal, platform)
    ) {
      throw new MountSecurityError(
        `Project path overlaps with already authorized mount "${existing.guestAlias}".`,
      );
    }
  }

  return {
    id: options.id ?? crypto.randomUUID(),
    hostPath: realHostPath,
    guestAlias: input.guestAlias,
    readOnly: Boolean(input.readOnly),
  };
}

/**
 * Resolves a relative path inside an authorized project mount and verifies
 * that neither `..` traversal nor symlinks escape the canonicalized project root.
 */
export function resolveJailedProjectPath(
  mount: AuthorizedMount,
  relativeSubpath: string,
): string {
  if (relativeSubpath.includes('\0')) {
    throw new MountSecurityError('Null byte in path is forbidden.');
  }
  const canonicalMountRoot = safeCanonicalizeExistingDir(mount.hostPath);
  const candidate = normalizeNoTrailingSep(path.resolve(canonicalMountRoot, relativeSubpath));

  if (!isSameOrParentPath(canonicalMountRoot, candidate)) {
    throw new MountSecurityError(
      `Path traversal blocked: requested path escapes project "${mount.guestAlias}".`,
    );
  }

  const relFromRoot = relativeFromSameOrParent(canonicalMountRoot, candidate);
  const queue: string[] = relFromRoot ? relFromRoot.split(path.sep).filter(Boolean) : [];

  let cur = canonicalMountRoot;
  let symlinkHops = 0;
  const MAX_SYMLINK_HOPS = 32;

  while (queue.length > 0) {
    const seg = queue.shift()!;
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      cur = path.dirname(cur);
      if (!isSameOrParentPath(canonicalMountRoot, cur)) {
        throw new MountSecurityError(
          `Path traversal blocked: requested path escapes project "${mount.guestAlias}".`,
        );
      }
      continue;
    }

    const nextCur = path.join(cur, seg);
    if (!isSameOrParentPath(canonicalMountRoot, nextCur)) {
      throw new MountSecurityError(
        `Path traversal blocked: requested path escapes project "${mount.guestAlias}".`,
      );
    }

    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(nextCur);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        const remainderCandidate = normalizeNoTrailingSep(path.resolve(nextCur, ...queue));
        if (!isSameOrParentPath(canonicalMountRoot, remainderCandidate)) {
          throw new MountSecurityError(
            `Path traversal blocked: requested path escapes project "${mount.guestAlias}".`,
          );
        }
        return remainderCandidate;
      }
      throw new MountSecurityError(`Unable to inspect path inside project "${mount.guestAlias}".`);
    }

    if (stat.isSymbolicLink()) {
      symlinkHops += 1;
      if (symlinkHops > MAX_SYMLINK_HOPS) {
        throw new MountSecurityError(`Symlink loop blocked inside project "${mount.guestAlias}".`);
      }

      let resolvedTarget: string;
      let targetExists = false;
      try {
        resolvedTarget = normalizeNoTrailingSep(realpathSyncCanonical(nextCur));
        targetExists = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'ELOOP') {
          throw new MountSecurityError(
            `Symlink loop blocked inside project "${mount.guestAlias}".`,
          );
        }
        const rawLink = fs.readlinkSync(nextCur);
        resolvedTarget = normalizeNoTrailingSep(path.resolve(path.dirname(nextCur), rawLink));
      }

      if (!isSameOrParentPath(canonicalMountRoot, resolvedTarget)) {
        throw new MountSecurityError(
          `Symlink escape blocked: path resolves outside project "${mount.guestAlias}".`,
        );
      }

      if (targetExists) {
        cur = resolvedTarget;
      } else {
        const targetRel = relativeFromSameOrParent(canonicalMountRoot, resolvedTarget);
        const targetSegments = targetRel ? targetRel.split(path.sep).filter(Boolean) : [];
        cur = canonicalMountRoot;
        queue.unshift(...targetSegments);
      }
    } else {
      cur = nextCur;
    }
  }

  const finalResolved = normalizeNoTrailingSep(cur);
  if (!isSameOrParentPath(canonicalMountRoot, finalResolved)) {
    throw new MountSecurityError(
      `Symlink escape blocked: path resolves outside project "${mount.guestAlias}".`,
    );
  }

  return finalResolved;
}
