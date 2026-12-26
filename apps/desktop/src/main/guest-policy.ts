import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod/v3';
import { buildChromiumFingerprintArgs } from '@claudedeck/fingerprint';
import { compileMihomoConfig } from '@claudedeck/proxy-core';
import { deriveGuestGitIdentity } from '@claudedeck/runtime-driver';
import type { Profile } from '@claudedeck/shared';
import type { GuestPolicy } from '../guest-diagnostics.js';
import type { DeckPersistedState } from './state-store.js';

const networkPolicy = z.object({
  dns: z.object({
    enable: z.literal(true),
    'use-hosts': z.literal(false),
    'use-system-hosts': z.literal(false),
    nameserver: z.array(z.string().startsWith('https://')).nonempty(),
  }),
  listeners: z.array(z.object({ port: z.number(), type: z.string(), proxy: z.string().optional() })),
  rules: z.array(z.string()),
});

function hasEncryptedDnsAndQuicPolicy(profile: Profile, state: DeckPersistedState): boolean {
  try {
    // Compile only the selected binding from the public state. No vault or network access.
    const { configObject } = compileMihomoConfig({
      nodes: state.proxyNodes,
      chains: state.proxyChains,
      profileBindings: [{ profileId: profile.id, binding: profile.proxy }],
    });
    const { listeners, rules } = networkPolicy.parse(configObject);
    const flags = buildChromiumFingerprintArgs(profile.fingerprint, {
      tz: profile.geo.resolvedTimezone ?? 'UTC',
      browserLang: profile.geo.resolvedBrowserLang,
    });
    return rules.at(-1) === 'MATCH,REJECT' && flags.includes('--disable-quic') &&
      listeners.some((listener) => listener.port === profile.proxy.dedicatedDnsPort &&
        listener.type === 'tunnel' && listener.proxy === '__dns-hijack__');
  } catch {
    return false;
  }
}

export async function inspectGuestPolicy(
  scriptsDir: string | null,
  profile: Profile,
  state: DeckPersistedState,
  mountsPassed: boolean,
): Promise<GuestPolicy> {
  const script = scriptsDir
    ? await fs.promises.readFile(path.join(scriptsDir, 'profile-netns-init.sh'), 'utf8').catch(() => '')
    : '';
  const lines = script.replaceAll('\r\n', '\n').split('\n').map((line) => line.trim());
  const helper = lines.slice(lines.indexOf('unset ELECTRON_RUN_AS_NODE'), lines.indexOf('DESKTOP_EXEC_EOF'));
  const launcher = lines.filter((line) => /^(?:nohup |exec )?claude-desktop(?:\s|$)/.test(line));
  let git = false;
  try {
    const { name, email } = deriveGuestGitIdentity(profile);
    git = /^Workspace [a-f0-9]{16}$/.test(name) && email.endsWith('@users.noreply.local') &&
      script.includes('os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW') &&
      script.includes('os.O_DIRECTORY | os.O_NOFOLLOW');
  } catch {
    // Invalid input must not disclose guest identity details in diagnostics.
  }

  return {
    desktop: launcher.length === 1 && launcher[0] === 'exec claude-desktop "$@"' &&
      helper.includes('exec claude-desktop "$@"') &&
      helper.some((line) => line.includes('! unshare -Ur true') && line.includes('! valid_suid_sandbox')) &&
      helper.includes('if [[ "${CLAUDE_DESKTOP_DISABLE_GPU}" == 1 ]]; then') &&
      !helper.some((line) => /--(?:proxy-server|user-data-dir|use-mock-keychain|password-store)/.test(line)) &&
      lines.includes('"${DESKTOP_EXEC}" &') &&
      lines.some((line) => line.startsWith('nohup "${DESKTOP_EXEC}" "\\${TARGET_URI}" ')),
    unixVnc: script.includes('-rfbunixpath "${VNC_UNIX_SOCK}" -rfbunixmode 0600 -rfbport -1') &&
      script.includes('UNIX-CONNECT:${VNC_UNIX_SOCK}') && script.includes('-SecurityTypes VncAuth') &&
      script.includes('verify_rfb_banner "${VNC_UNIX_SOCK}"') && script.includes('-nolisten tcp'),
    dmiPermissions: lines.includes('product_serial|product_uuid|board_serial|chassis_serial)') &&
      lines.includes('install -m 0400 -o root -g root "${dmi_entry}" "${DMI_SESSION_DIR}/${dmi_leaf}"') &&
      lines.includes('mount -o remount,ro,bind "${dmi_target}"'),
    git: git && mountsPassed,
    network: lines.includes("printf '127.0.0.1 localhost\\n127.0.1.1 %s\\n::1 localhost ip6-localhost ip6-loopback\\n' \"${GUEST_HOSTNAME}\" > \"${ETC_OVERLAY_DIR}/hosts\"") &&
      script.includes('cmp -s "${ETC_OVERLAY_DIR}/hosts" /etc/hosts') &&
      hasEncryptedDnsAndQuicPolicy(profile, state),
  };
}
