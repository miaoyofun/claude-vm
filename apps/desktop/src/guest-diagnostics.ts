import {
  AuthorizedMountSchema,
  GuestUsersSchema,
  SmbiosIdentitySchema,
  type Profile,
  type ProfileDiagnosticsReport,
  type RuntimeInstanceInfo,
} from '@claudedeck/shared';

export interface GuestPolicy {
  desktop: boolean;
  unixVnc: boolean;
  transport?: 'unix' | 'tcp' | null;
  dmiPermissions: boolean;
  git: boolean;
  network: boolean;
}

/** Only evaluate policy and available profile state. Never claim to inspect a running guest. */
export function guestDiagnostics(
  profile: Profile,
  profiles: readonly Profile[],
  runtime: RuntimeInstanceInfo | null,
  policy: GuestPolicy,
  preview = false,
): ProfileDiagnosticsReport['securityChecks'] {
  const { dedicatedMixedPort: mixed, dedicatedDnsPort: dns } = profile.proxy;
  const { guestUsers, machineId, hardwareUuid, smbios } = profile.fingerprint;
  const others = profiles.filter((other) => other.id !== profile.id);
  const dedicated = (port: number) => others.every(({ proxy }) =>
    port !== proxy.dedicatedMixedPort && port !== proxy.dedicatedDnsPort);
  const uniqueIds = others.every(({ fingerprint }) =>
    fingerprint.machineId !== machineId &&
    fingerprint.hardwareUuid.toLowerCase() !== hardwareUuid.toLowerCase());
  const aliases = new Map(profile.authorizedMounts.map((mount) => [mount.guestAlias, mount.readOnly]));
  const validMounts = profile.authorizedMounts.every(({ guestAlias }) =>
    AuthorizedMountSchema.shape.guestAlias.safeParse(guestAlias).success) &&
    (runtime?.status !== 'running' || (
      runtime.mountedPaths.length === aliases.size &&
      runtime.mountedPaths.every(({ guestAlias, guestPath, readOnly }) =>
        aliases.get(guestAlias) === readOnly && guestPath === `/workspace/projects/${guestAlias}`)
    ));
  const validUser = GuestUsersSchema.safeParse(guestUsers).success &&
    guestUsers.workspaceHome === `/home/${guestUsers.workspaceUser}`;
  const missingTransport = runtime?.status === 'running' && runtime.limaVmName && !policy.transport;
  const check = (id: string, label: string, passed: boolean, pass: string, fail: string) => ({
    id, label, passed, detail: (preview ? 'Preview policy. ' : 'Guest policy. ') + (passed ? pass : fail),
  });

  return [
    check('guest-cli-flags-clean', 'Desktop sandbox and GPU defaults', policy.desktop,
      'Both launch paths probe sandbox support. Recovery options can disable sandboxing or GPU acceleration.',
      'Could not verify safe Desktop launch defaults.'),
    check('vnc-unix-socket-zero-tcp', 'Private VNC transport policy',
      policy.unixVnc && mixed >= 24100 && mixed <= 28999 && dedicated(mixed) && mixed !== dns &&
        policy.transport !== 'tcp' && !missingTransport,
      policy.transport === 'unix'
        ? 'Xvnc verified a private Unix socket at startup.'
        : 'Xvnc prefers a private Unix socket. Legacy servers use a TCP fallback. Live transport is unverified.',
      policy.transport === 'tcp'
        ? 'Xvnc reported the legacy TCP fallback at startup.'
        : 'Check the dedicated proxy allocation and Unix socket startup evidence.'),
    check('guest-dmi-permissions', 'DMI permissions and unique device identifiers',
      policy.dmiPermissions && uniqueIds && SmbiosIdentitySchema.safeParse(smbios).success,
      'DMI serials and UUIDs are restricted to root. Profile machine IDs and hardware UUIDs are distinct.',
      'Check DMI file permissions, metadata and duplicate profile IDs.'),
    check('isolated-git-and-mount-paths', 'Workspace Git defaults and project mounts',
      policy.git && validUser && validMounts,
      'A new workspace gets a local Git author. Existing settings are preserved. Mounts use project aliases.',
      'Check workspace account, Git initialization and authorized project paths.'),
    check('clean-hosts-and-doh-dns', 'Loopback hosts, encrypted DNS and QUIC policy',
      policy.network && dns !== mixed && dedicated(dns),
      'Loopback-only hosts, dedicated DNS listener with DoH upstreams and Chromium QUIC disabled.',
      'Could not verify hosts isolation, dedicated encrypted DNS or Chromium QUIC policy.'),
  ];
}
