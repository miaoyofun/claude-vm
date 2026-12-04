import fs from 'node:fs';
import path from 'node:path';
import {
  computeProfileSubnetSlot,
  toGuestMountPath,
  validateAuthorizedMount,
  type AlignedGeoLocale,
  type AuthorizedMount,
  type FingerprintIdentity,
  type Profile,
} from '@claudedeck/shared';
import { stringify as stringifyYaml } from 'yaml';

export type BuildChromiumArgsFn = (
  fp: FingerprintIdentity,
  geo: { tz: string; browserLang: string },
) => string[];

export interface MaterializeBundleOptions {
  proxyGatewayIp?: string;
  hostHomeDir?: string;
  buildChromiumArgs?: BuildChromiumArgsFn;
}

export interface ProfileNetworkAllocation {
  slot: number;
  proxyGatewayIp: string;
  guestIp: string;
  gatewayCidr: string;
  guestCidr: string;
  workspaceVncDisplayNum: number;
  workspaceVncPort: number;
  browserVncDisplayNum: number;
  browserVncPort: number;
}

export interface MaterializedProfileBundle {
  bundleDir: string;
  nftablesPath: string;
  guestEnvPath: string;
  limaYamlPath: string;
  chromiumFlagsPath: string;
  launchManifestPath: string;
  bootstrapEnvPath: string;
  mountedPaths: Array<{
    guestPath: string;
    guestAlias: string;
    readOnly: boolean;
  }>;
  chromiumArgs: string[];
  slot: number;
  proxyGatewayIp: string;
  guestCidr: string;
  vncPort: number;
  browserVncPort: number;
}

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const SAFE_BOOTSTRAP_KEY_REGEX = /^[A-Z][A-Z0-9_]*$/;
const SAFE_BOOTSTRAP_VALUE_REGEX = /^[A-Za-z0-9 ._:()/+-]+$/;

export function deriveProfileNetworkAllocation(
  dedicatedMixedPort: number,
  overrideGatewayIp?: string,
): ProfileNetworkAllocation {
  const slot = computeProfileSubnetSlot(dedicatedMixedPort);
  const proxyGatewayIp = overrideGatewayIp ?? `10.200.${slot}.1`;
  const guestIp = overrideGatewayIp
    ? overrideGatewayIp.replace(/\.\d+$/, '.2')
    : `10.200.${slot}.2`;
  const workspaceVncPort = 5900 + slot * 2;
  const browserVncPort = 5900 + slot * 2 + 1;

  return {
    slot,
    proxyGatewayIp,
    guestIp,
    gatewayCidr: `${proxyGatewayIp}/30`,
    guestCidr: `${guestIp}/30`,
    workspaceVncDisplayNum: workspaceVncPort - 5900,
    workspaceVncPort,
    browserVncDisplayNum: browserVncPort - 5900,
    browserVncPort,
  };
}

function formatSafeBootstrapLine(key: string, value: string): string {
  if (!SAFE_BOOTSTRAP_KEY_REGEX.test(key)) {
    throw new Error(`Invalid bootstrap.env variable key "${key}".`);
  }
  if (
    value.includes('\0') ||
    value.includes('\r') ||
    value.includes('\n') ||
    !SAFE_BOOTSTRAP_VALUE_REGEX.test(value)
  ) {
    throw new Error(
      `Refusing to write unsafe bootstrap.env value for "${key}" containing forbidden characters.`,
    );
  }
  return `${key}=${value}`;
}

export function defaultBuildChromiumArgs(
  fp: FingerprintIdentity,
  geo: { tz: string; browserLang: string },
): string[] {
  const args: string[] = [
    `--user-data-dir=${fp.guestUsers.browserHome}/.config/chromium`,
    `--lang=${geo.browserLang}`,
    `--window-size=${fp.display.windowWidth},${fp.display.windowHeight}`,
    `--force-device-scale-factor=${fp.display.pixelRatio}`,
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--enforce-webrtc-ip-permission-check',
    '--disable-ipv6',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-sync',
  ];

  if (fp.browserPolicy.webgl === 'disabled') {
    args.push('--disable-webgl', '--disable-webgl2');
  }

  switch (fp.browserPolicy.graphicsBackend) {
    case 'swiftshader':
      args.push('--use-gl=angle', '--use-angle=swiftshader');
      break;
    case 'angle-opengl':
      args.push('--use-gl=angle', '--use-angle=gl');
      break;
    case 'angle-vulkan':
      args.push('--use-gl=angle', '--use-angle=vulkan');
      break;
    case 'auto':
      break;
  }

  if (fp.browserPolicy.canvas === 'block-readback') {
    args.push('--disable-reading-from-canvas');
  }

  return args;
}

export function renderFailClosedNftables(params: {
  proxyGatewayIp: string;
  proxyPort: number;
  dnsPort: number;
}): string {
  const { proxyGatewayIp, proxyPort, dnsPort } = params;
  if (!IPV4_REGEX.test(proxyGatewayIp)) {
    throw new Error(`Invalid IPv4 proxyGatewayIp "${proxyGatewayIp}" for nftables generation.`);
  }
  if (!Number.isInteger(proxyPort) || proxyPort < 1024 || proxyPort > 65535) {
    throw new Error(`Invalid dedicatedMixedPort "${proxyPort}" for nftables generation.`);
  }
  if (!Number.isInteger(dnsPort) || dnsPort < 1024 || dnsPort > 65535) {
    throw new Error(`Invalid dedicatedDnsPort "${dnsPort}" for nftables generation.`);
  }

  return [
    '#!/usr/sbin/nft -f',
    '# ClaudeDeck Per-Profile Fail-Closed Network Namespace Firewall',
    '# Default policy DROP across input, forward, and output in table inet (IPv4 + IPv6).',
    '',
    'flush ruleset',
    '',
    'table inet claudedeck_failclosed {',
    '  chain nat_output {',
    '    type nat hook output priority -100;',
    '',
    `    meta nfproto ipv4 udp dport 53 dnat ip to ${proxyGatewayIp}:${dnsPort}`,
    `    meta nfproto ipv4 tcp dport 53 dnat ip to ${proxyGatewayIp}:${dnsPort}`,
    '  }',
    '',
    '  chain input {',
    '    type filter hook input priority 0; policy drop;',
    '',
    '    iif "lo" accept',
    '    ct state invalid drop',
    '    meta nfproto ipv6 drop',
    '    ct state established,related accept',
    '  }',
    '',
    '  chain forward {',
    '    type filter hook forward priority 0; policy drop;',
    '  }',
    '',
    '  chain output {',
    '    type filter hook output priority 0; policy drop;',
    '',
    '    oif "lo" accept',
    '    ct state invalid drop',
    '    meta nfproto ipv6 counter drop',
    '    ct state established,related accept',
    '',
    `    ip daddr ${proxyGatewayIp} udp dport ${dnsPort} accept`,
    `    ip daddr ${proxyGatewayIp} tcp dport ${dnsPort} accept`,
    `    ip daddr ${proxyGatewayIp} tcp dport ${proxyPort} accept`,
    `    ip daddr ${proxyGatewayIp} udp dport ${proxyPort} accept`,
    '',
    '    ip daddr 0.0.0.0/0 counter drop',
    '  }',
    '}',
    '',
  ].join('\n');
}

/**
 * Materializes the per-profile isolation bundle into `<workRootDir>/runtimes/<profile.id>/`:
 * - `nftables.conf`
 * - `guest-env.json`
 * - `lima-base.yaml`
 * - `chromium-flags.json`
 * - `launch-manifest.json`
 * - `bootstrap.env`
 */
export async function materializeProfileBundle(
  workRootDir: string,
  profile: Profile,
  alignedGeo: AlignedGeoLocale,
  guestEnv: Readonly<Record<string, string>>,
  options: MaterializeBundleOptions = {},
): Promise<MaterializedProfileBundle> {
  const netAlloc = deriveProfileNetworkAllocation(
    profile.proxy.dedicatedMixedPort,
    options.proxyGatewayIp,
  );
  const {
    slot,
    proxyGatewayIp,
    gatewayCidr,
    guestCidr,
    workspaceVncDisplayNum,
    workspaceVncPort,
    browserVncDisplayNum,
    browserVncPort,
  } = netAlloc;

  const bundleDir = path.join(path.resolve(workRootDir), 'runtimes', profile.id);
  await fs.promises.mkdir(bundleDir, { recursive: true, mode: 0o700 });

  // 1. Render fail-closed nftables.conf (with DNS :53 DNAT to dedicated Mihomo DNS port)
  const nftablesContent = renderFailClosedNftables({
    proxyGatewayIp,
    proxyPort: profile.proxy.dedicatedMixedPort,
    dnsPort: profile.proxy.dedicatedDnsPort,
  });
  const nftablesPath = path.join(bundleDir, 'nftables.conf');

  // 2. Clean-room guest-env.json snapshot
  const guestEnvPath = path.join(bundleDir, 'guest-env.json');
  const guestEnvContent = `${JSON.stringify(guestEnv, null, 2)}\n`;

  // 3. Re-validate all authorized mounts via validateAuthorizedMount before writing lima-base.yaml
  const limaMounts: Array<{
    location: string;
    mountPoint: string;
    writable: boolean;
  }> = [];
  const mountedPaths: Array<{
    guestPath: string;
    guestAlias: string;
    readOnly: boolean;
  }> = [];
  const validatedMountsSoFar: AuthorizedMount[] = [];

  for (const mount of profile.authorizedMounts) {
    const validated = validateAuthorizedMount(
      {
        hostPath: mount.hostPath,
        guestAlias: mount.guestAlias,
        readOnly: mount.readOnly,
      },
      validatedMountsSoFar,
      {
        id: mount.id,
        homeDir: options.hostHomeDir,
      },
    );
    validatedMountsSoFar.push(validated);

    const guestPath = toGuestMountPath(validated.guestAlias);
    limaMounts.push({
      location: validated.hostPath,
      mountPoint: guestPath,
      writable: !validated.readOnly,
    });
    mountedPaths.push({
      guestPath,
      guestAlias: validated.guestAlias,
      readOnly: Boolean(validated.readOnly),
    });
  }

  const useVz = process.platform === 'darwin' && process.arch === 'arm64';
  const limaSpec = {
    vmType: useVz ? 'vz' : 'qemu',
    os: 'Linux',
    arch: process.arch === 'arm64' ? 'aarch64' : 'x86_64',
    images: [
      {
        location:
          'https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-arm64-daily.qcow2',
        arch: 'aarch64',
      },
      {
        location:
          'https://cloud.debian.org/images/cloud/trixie/daily/latest/debian-13-genericcloud-amd64-daily.qcow2',
        arch: 'x86_64',
      },
    ],
    cpus: 4,
    memory: '6GiB',
    disk: '32GiB',
    mountType: useVz ? 'virtiofs' : '9p',
    // Strictly project-only mounts; empty array by default (NEVER ~ or /Users)
    mounts: limaMounts,
    ssh: {
      loadDotSSHPubKeys: false,
      forwardAgent: false,
    },
    containerd: {
      system: false,
      user: false,
    },
    hostResolver: {
      enabled: false,
    },
    dns: [proxyGatewayIp],
    env: {},
  };

  const limaYamlContent = stringifyYaml(limaSpec);
  const limaYamlPath = path.join(bundleDir, 'lima-base.yaml');

  // 4. Chromium anti-leak flags
  const baseChromiumArgs = (options.buildChromiumArgs ?? defaultBuildChromiumArgs)(
    profile.fingerprint,
    {
      tz: alignedGeo.tz,
      browserLang: alignedGeo.browserLang,
    },
  );
  const proxyFlag = `--proxy-server=socks5://${proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
  const resolverFlag = '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1';
  const chromiumArgs = Array.from(
    new Set([
      proxyFlag,
      resolverFlag,
      ...baseChromiumArgs,
    ]),
  );

  const chromiumFlagsPayload = {
    executable: '/usr/bin/chromium',
    user: profile.fingerprint.guestUsers.browserUser,
    home: profile.fingerprint.guestUsers.browserHome,
    browserLang: alignedGeo.browserLang,
    acceptLanguage: alignedGeo.acceptLanguage,
    args: chromiumArgs,
  };
  const chromiumFlagsPath = path.join(bundleDir, 'chromium-flags.json');

  // 5. Guest launch-manifest.json & plain KEY=VALUE bootstrap.env (never sourced by bash)
  const shortId = profile.id.replace(/-/g, '').slice(0, 8);
  const netnsName = `cd_prof_${shortId}`;
  const profileStateDir = `/var/lib/claudedeck/${profile.id}`;

  const launchManifest = {
    profileId: profile.id,
    profileName: profile.name,
    runtimeMode: profile.runtimeMode,
    generatedAt: new Date().toISOString(),
    alignedGeo,
    network: {
      slot,
      netnsName,
      proxyGatewayIp,
      gatewayCidr,
      guestCidr,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
      workspaceVncPort,
      browserVncPort,
      failClosedNftablesPath: `${profileStateDir}/nftables.conf`,
    },
    identity: {
      hostname: profile.fingerprint.hostname,
      machineId: profile.fingerprint.machineId,
      hardwareUuid: profile.fingerprint.hardwareUuid,
      macAddress: profile.fingerprint.macAddress,
      workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
      workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
      browserUser: profile.fingerprint.guestUsers.browserUser,
      browserHome: profile.fingerprint.guestUsers.browserHome,
      audioSinkName: profile.fingerprint.audioDevice.sinkName,
      audioDescription: profile.fingerprint.audioDevice.description,
      display: profile.fingerprint.display,
    },
    mountedPaths,
    commands: {
      netnsBootstrap: [
        '/opt/claudedeck/guest/profile-netns-init.sh',
        '--env-file',
        `${profileStateDir}/bootstrap.env`,
      ],
      claudeDesktop: {
        user: profile.fingerprint.guestUsers.workspaceUser,
        cwd: '/workspace/projects',
        executable: '/usr/bin/claude-desktop',
        args: [],
        display: `:${workspaceVncDisplayNum}`,
      },
      claudeCodeCli: {
        user: profile.fingerprint.guestUsers.workspaceUser,
        cwd: mountedPaths[0]?.guestPath ?? '/workspace/projects',
        executable: `${profile.fingerprint.guestUsers.workspaceHome}/.local/bin/claudedeck-code-shell`,
        args: [],
      },
      chromium: {
        user: profile.fingerprint.guestUsers.browserUser,
        cwd: profile.fingerprint.guestUsers.browserHome,
        executable: '/usr/bin/chromium',
        args: chromiumArgs,
        display: `:${browserVncDisplayNum}`,
      },
    },
  };
  const launchManifestPath = path.join(bundleDir, 'launch-manifest.json');

  const bootstrapEntries: Array<[string, string]> = [
    ['PROFILE_ID', profile.id],
    ['NETNS_NAME', netnsName],
    ['VETH_HOST', `vh_${shortId}`],
    ['VETH_GUEST', 'eth0'],
    ['GATEWAY_CIDR', gatewayCidr],
    ['GUEST_CIDR', guestCidr],
    ['PROXY_GATEWAY_IP', proxyGatewayIp],
    ['PROXY_PORT', String(profile.proxy.dedicatedMixedPort)],
    ['DNS_PORT', String(profile.proxy.dedicatedDnsPort)],
    ['MAC_ADDRESS', profile.fingerprint.macAddress],
    ['GUEST_HOSTNAME', profile.fingerprint.hostname],
    ['MACHINE_ID', profile.fingerprint.machineId],
    ['TZ_IANA', alignedGeo.tz],
    ['POSIX_LOCALE', alignedGeo.posixLocale],
    ['BROWSER_LANG', alignedGeo.browserLang],
    ['WORKSPACE_USER', profile.fingerprint.guestUsers.workspaceUser],
    ['WORKSPACE_HOME', profile.fingerprint.guestUsers.workspaceHome],
    ['BROWSER_USER', profile.fingerprint.guestUsers.browserUser],
    ['BROWSER_HOME', profile.fingerprint.guestUsers.browserHome],
    ['AUDIO_SINK_NAME', profile.fingerprint.audioDevice.sinkName],
    ['AUDIO_SINK_DESC', profile.fingerprint.audioDevice.description],
    ['SCREEN_WIDTH', String(profile.fingerprint.display.screenWidth)],
    ['SCREEN_HEIGHT', String(profile.fingerprint.display.screenHeight)],
    ['VNC_DISPLAY', `:${workspaceVncDisplayNum}`],
    ['VNC_PORT', String(workspaceVncPort)],
    ['BROWSER_VNC_DISPLAY', `:${browserVncDisplayNum}`],
    ['BROWSER_VNC_PORT', String(browserVncPort)],
    ['NFT_CONF_PATH', `${profileStateDir}/nftables.conf`],
    ['CHROMIUM_FLAGS_PATH', `${profileStateDir}/chromium-flags.json`],
    ['PROFILE_STATE_DIR', profileStateDir],
  ];

  const bootstrapEnvLines = `${bootstrapEntries
    .map(([k, v]) => formatSafeBootstrapLine(k, v))
    .join('\n')}\n`;
  const bootstrapEnvPath = path.join(bundleDir, 'bootstrap.env');

  await Promise.all([
    fs.promises.writeFile(nftablesPath, nftablesContent, { mode: 0o600 }),
    fs.promises.writeFile(guestEnvPath, guestEnvContent, { mode: 0o600 }),
    fs.promises.writeFile(limaYamlPath, limaYamlContent, { mode: 0o600 }),
    fs.promises.writeFile(
      chromiumFlagsPath,
      `${JSON.stringify(chromiumFlagsPayload, null, 2)}\n`,
      { mode: 0o600 },
    ),
    fs.promises.writeFile(
      launchManifestPath,
      `${JSON.stringify(launchManifest, null, 2)}\n`,
      { mode: 0o600 },
    ),
    fs.promises.writeFile(bootstrapEnvPath, bootstrapEnvLines, { mode: 0o600 }),
  ]);

  return {
    bundleDir,
    nftablesPath,
    guestEnvPath,
    limaYamlPath,
    chromiumFlagsPath,
    launchManifestPath,
    bootstrapEnvPath,
    mountedPaths,
    chromiumArgs,
    slot,
    proxyGatewayIp,
    guestCidr,
    vncPort: workspaceVncPort,
    browserVncPort,
  };
}
