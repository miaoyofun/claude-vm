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

function normalizeNoTrailingSep(p: string): string {
  const resolved = path.resolve(p);
  if (resolved === path.parse(resolved).root) {
    return resolved;
  }
  return resolved.replace(/[\\/]+$/, '');
}

function isSameOrParentPath(parentCandidate: string, childCandidate: string): boolean {
  const rel = path.relative(parentCandidate, childCandidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function safeCanonicalizeExistingDir(targetPath: string): string {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(targetPath);
  } catch {
    throw new MountSecurityError('Authorized project directory does not exist.');
  }
  if (!stat.isDirectory()) {
    throw new MountSecurityError('Authorized project path must be a directory.');
  }
  return normalizeNoTrailingSep(fs.realpathSync(targetPath));
}

function canonicalizeOptionalDir(dirPath: string): string {
  try {
    return normalizeNoTrailingSep(fs.realpathSync(dirPath));
  } catch {
    return normalizeNoTrailingSep(dirPath);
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

  const realHostPath = safeCanonicalizeExistingDir(input.hostPath);
  const rootPath = path.parse(realHostPath).root;
  if (realHostPath === rootPath) {
    throw new MountSecurityError('Mounting filesystem root is strictly forbidden.');
  }

  const rawHome = options.homeDir ?? os.homedir();
  const realHome = canonicalizeOptionalDir(rawHome);

  // 1. Block $HOME itself and any ancestor of $HOME (e.g. /Users, /home)
  if (isSameOrParentPath(realHostPath, realHome)) {
    throw new MountSecurityError(
      'Mounting the host home directory or any of its parent directories is strictly forbidden.',
    );
  }

  // 1b. Block sibling user home directories under /Users or /home
  const homeParent = path.dirname(realHome);
  if (
    (homeParent === '/Users' || homeParent === '/home') &&
    isSameOrParentPath(homeParent, realHostPath) &&
    !isSameOrParentPath(realHome, realHostPath)
  ) {
    throw new MountSecurityError('Mounting another user home directory is strictly forbidden.');
  }

  // 2. Block OS system directories
  for (const sysPrefix of SYSTEM_FORBIDDEN_PREFIXES) {
    const canonicalSys = canonicalizeOptionalDir(sysPrefix);
    if (
      isSameOrParentPath(canonicalSys, realHostPath) ||
      isSameOrParentPath(realHostPath, canonicalSys)
    ) {
      throw new MountSecurityError(
        `Mounting system directory "${sysPrefix}" is strictly forbidden.`,
      );
    }
  }

  for (const exactOrAncestor of SYSTEM_EXACT_OR_ANCESTOR_ONLY) {
    const canonicalDir = canonicalizeOptionalDir(exactOrAncestor);
    if (isSameOrParentPath(realHostPath, canonicalDir)) {
      throw new MountSecurityError(
        `Mounting broad system/temp directory "${exactOrAncestor}" directly is strictly forbidden.`,
      );
    }
  }
  const canonicalOsTmp = canonicalizeOptionalDir(os.tmpdir());
  if (isSameOrParentPath(realHostPath, canonicalOsTmp)) {
    throw new MountSecurityError(
      'Mounting the OS temp root directory directly is strictly forbidden.',
    );
  }

  // 3. Checks specific to paths inside $HOME
  if (isSameOrParentPath(realHome, realHostPath)) {
    const relFromHome = path.relative(realHome, realHostPath);
    const segments = relFromHome.split(path.sep).filter(Boolean);
    const topSegment = segments[0] ?? '';

    if (
      topSegment === 'Library' ||
      topSegment === 'AppData' ||
      topSegment === 'Applications'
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
    const segments = realHostPath.split(path.sep).filter(Boolean);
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
    const existingReal = canonicalizeOptionalDir(existing.hostPath);
    if (
      isSameOrParentPath(existingReal, realHostPath) ||
      isSameOrParentPath(realHostPath, existingReal)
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

  const relFromRoot = path.relative(canonicalMountRoot, candidate);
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
        resolvedTarget = normalizeNoTrailingSep(fs.realpathSync(nextCur));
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
        const targetRel = path.relative(canonicalMountRoot, resolvedTarget);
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
