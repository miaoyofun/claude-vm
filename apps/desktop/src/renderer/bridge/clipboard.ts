export class ClipboardUnavailableError extends Error {
  constructor() {
    super('Clipboard API unavailable');
    this.name = 'ClipboardUnavailableError';
  }
}

/**
 * Copies console-generated text (`claudeCodeLaunchCmd`, diagnostic JSON, `.cdeck` backups,
 * install commands) to the host OS clipboard.
 *
 * Uses the native Electron preload bridge (`window.claudedeck.writeClipboardText`) whenever
 * available so packaged `file://` builds never fail on Chromium Web Clipboard permission checks,
 * falling back to `navigator.clipboard.writeText` in browser preview / test environments.
 */
export async function copyConsoleTextToClipboard(text: string): Promise<void> {
  if (
    typeof window !== 'undefined' &&
    typeof window.claudedeck?.writeClipboardText === 'function'
  ) {
    await window.claudedeck.writeClipboardText(text);
    return;
  }
  if (
    typeof navigator === 'undefined' ||
    typeof navigator.clipboard?.writeText !== 'function'
  ) {
    throw new ClipboardUnavailableError();
  }
  await navigator.clipboard.writeText(text);
}
