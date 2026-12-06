import type { AuthorizedMount } from '@claudedeck/shared';

export type MountClientValidationPreview = Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>;

const FORBIDDEN_MOUNT_EXACT_LOWER = new Set([
  '/',
  '~',
  '$home',
  '%userprofile%',
  '/users',
  '/home',
  '/root',
  '/etc',
  '/private/etc',
  '/var',
  '/private/var',
  '/tmp',
  '/private/tmp',
  '/system',
  '/library',
  '/applications',
  '/usr',
  '/bin',
  '/sbin',
  '/opt',
  'c:',
  'c:\\',
  'c:\\users',
  'c:\\windows',
  'c:\\program files',
  'c:\\program files (x86)',
  'c:\\programdata',
]);

/**
 * Synchronous client-side pre-validation helper so the Create/Edit Profile Modal
 * shows an instant error banner when a user enters `/`, `$HOME`, `~/.ssh`, `~/.claude`,
 * system folders, or dot-directories (backed up by canonical `validateAuthorizedMount` in Main).
 * Normalizes paths case-insensitively so macOS/Windows variants like `/Users/alice/.SSH`,
 * `/Users/alice/.Claude`, or `/Users/alice/LIBRARY` are strictly rejected client-side.
 */
export function validateMountPathClientPreview(
  rawHostPath: string,
  rawAlias: string,
  existingMounts: readonly MountClientValidationPreview[] = [],
): string | null {
  const trimmedPath = rawHostPath.trim();
  const trimmedAlias = rawAlias.trim();

  if (!trimmedPath) {
    return 'Project host path is required.';
  }

  const normalized = trimmedPath === '/' ? '/' : trimmedPath.replace(/[\\/]+$/, '');
  const normalizedLower = normalized.toLowerCase();
  if (FORBIDDEN_MOUNT_EXACT_LOWER.has(normalizedLower)) {
    return `Mounting "${normalized}" (root, $HOME, or OS system root) is strictly forbidden.`;
  }

  if (
    /^~\/?$/.test(normalizedLower) ||
    /^\$home\/?$/.test(normalizedLower) ||
    /^%userprofile%[\\/]?$/.test(normalizedLower)
  ) {
    return 'Mounting $HOME directly is strictly forbidden; select a specific project directory.';
  }

  // Detect /Users/<username>, /home/<username>, or C:\Users\<username> directly (case-insensitive)
  if (
    /^\/users\/[^/]+$/.test(normalizedLower) ||
    /^\/home\/[^/]+$/.test(normalizedLower) ||
    /^[a-z]:\\users\\[^\\]+$/.test(normalizedLower)
  ) {
    return `Mounting host home directory "${normalized}" directly is strictly forbidden.`;
  }

  // Detect $HOME/Library, $HOME/AppData, $HOME/Applications (case-insensitive)
  if (
    /^(\/users\/[^/]+|\/home\/[^/]+|~|\$home|%userprofile%|[a-z]:\\users\\[^\\]+)[\\/](library|appdata|applications)(\/|$|\\)/.test(
      normalizedLower,
    )
  ) {
    return 'Mounting $HOME/Library, AppData, or Applications is strictly forbidden.';
  }

  // Detect ANY dot-directory segment case-insensitively such as ~/.ssh, ~/.SSH, ~/.claude, ~/.Claude, ~/.config
  const segments = normalizedLower.split(/[\\/]+/).filter(Boolean);
  if (segments.some((seg) => seg.startsWith('.') && seg !== '.')) {
    return 'Mounting hidden dot-directories (such as ~/.ssh, ~/.claude, ~/.config, ~/.aws) is strictly forbidden.';
  }

  if (
    /^\/(system|library|etc|private\/etc|var|private\/var|tmp|private\/tmp|usr|bin|sbin|opt|applications|proc|sys|dev|root)(\/|$)/.test(
      normalizedLower,
    ) ||
    /^[a-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/.test(normalizedLower)
  ) {
    return `Mounting OS system path "${normalized}" is strictly forbidden.`;
  }

  if (!trimmedAlias || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(trimmedAlias)) {
    return 'Guest alias must start with alphanumeric and contain only letters, digits, ".", "_", or "-".';
  }

  const candidateSlashLower = normalizedLower.replace(/\\/g, '/');
  for (const m of existingMounts) {
    if (m.guestAlias.toLowerCase() === trimmedAlias.toLowerCase()) {
      return `Duplicate guest alias "${trimmedAlias}" in this profile.`;
    }
    const existingSlashLower = m.hostPath
      .trim()
      .replace(/[\\/]+$/, '')
      .replace(/\\/g, '/')
      .toLowerCase();
    if (
      existingSlashLower === candidateSlashLower ||
      candidateSlashLower.startsWith(`${existingSlashLower}/`) ||
      existingSlashLower.startsWith(`${candidateSlashLower}/`)
    ) {
      return `Overlapping mount path with existing project "${m.guestAlias}".`;
    }
  }

  return null;
}
