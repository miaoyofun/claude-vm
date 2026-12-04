import type {
  AddManualProxyInput,
  AuthorizedMount,
  ClaudeDeckBridgeApi,
  CreateProfileInput,
  EgressCheckResult,
  FingerprintIdentity,
  ImportProxyContentInput,
  Profile,
  ProfileDiagnosticsReport,
  ProxiesStateSnapshot,
  ProxyChain,
  ProxyNode,
  ProxySource,
  ResetIdentityMode,
  RuntimeInstanceInfo,
  SaveProxyChainInput,
  UpdateProfileInput,
  WorkbenchSurface,
} from '@claudedeck/shared';

const FORBIDDEN_MOUNT_EXACT = new Set([
  '/',
  '~',
  '$HOME',
  '/Users',
  '/home',
  '/root',
  '/etc',
  '/private/etc',
  '/var',
  '/private/var',
  '/tmp',
  '/private/tmp',
  '/System',
  '/Library',
  '/Applications',
  '/usr',
  '/bin',
  '/sbin',
  '/opt',
]);

/**
 * Synchronous client-side pre-validation helper so the Create/Edit Profile Modal
 * shows an instant error banner when a user enters `/`, `$HOME`, `~/.ssh`, `~/.claude`,
 * system folders, or dot-directories (backed up by canonical `validateAuthorizedMount` in Main).
 */
export function validateMountPathClientPreview(
  rawHostPath: string,
  rawAlias: string,
  existingMounts: readonly Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>[] = [],
): string | null {
  const trimmedPath = rawHostPath.trim();
  const trimmedAlias = rawAlias.trim();

  if (!trimmedPath) {
    return 'Project host path is required.';
  }

  const normalized = trimmedPath === '/' ? '/' : trimmedPath.replace(/[\\/]+$/, '');
  if (FORBIDDEN_MOUNT_EXACT.has(normalized)) {
    return `Mounting "${normalized}" (root, $HOME, or OS system root) is strictly forbidden.`;
  }

  if (/^~\/?$/.test(normalized) || /^\$HOME\/?$/i.test(normalized)) {
    return 'Mounting $HOME directly is strictly forbidden; select a specific project directory.';
  }

  // Detect /Users/<username> or /home/<username> directly (which IS $HOME!)
  if (/^\/Users\/[^/]+$/.test(normalized) || /^\/home\/[^/]+$/.test(normalized)) {
    return `Mounting host home directory "${normalized}" directly is strictly forbidden.`;
  }

  // Detect $HOME/Library, $HOME/AppData, $HOME/Applications
  if (
    /^(\/Users\/[^/]+|\/home\/[^/]+|~|\$HOME)\/(Library|AppData|Applications)(\/|$)/.test(
      normalized,
    )
  ) {
    return 'Mounting $HOME/Library, AppData, or Applications is strictly forbidden.';
  }

  // Detect ANY dot-directory segment such as ~/.ssh, ~/.claude, ~/.config, /Users/x/.ssh
  const segments = normalized.split(/[\\/]+/).filter(Boolean);
  if (segments.some((seg) => seg.startsWith('.') && seg !== '.')) {
    return 'Mounting hidden dot-directories (such as ~/.ssh, ~/.claude, ~/.config, ~/.aws) is strictly forbidden.';
  }

  if (
    /^\/(System|Library|etc|private\/etc|usr|bin|sbin|opt|Applications|proc|sys|dev)(\/|$)/.test(
      normalized,
    )
  ) {
    return `Mounting OS system path "${normalized}" is strictly forbidden.`;
  }

  if (!trimmedAlias || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(trimmedAlias)) {
    return 'Guest alias must start with alphanumeric and contain only letters, digits, ".", "_", or "-".';
  }

  for (const m of existingMounts) {
    if (m.guestAlias.toLowerCase() === trimmedAlias.toLowerCase()) {
      return `Duplicate guest alias "${trimmedAlias}" in this profile.`;
    }
    const existingNorm = m.hostPath.replace(/[\\/]+$/, '');
    if (
      existingNorm === normalized ||
      normalized.startsWith(`${existingNorm}/`) ||
      existingNorm.startsWith(`${normalized}/`)
    ) {
      return `Overlapping mount path with existing project "${m.guestAlias}".`;
    }
  }

  return null;
}

const DEMO_MODELS = [
  { vendor: 'Lenovo', model: 'ThinkPad T14 Gen 4', code: 'T14G4' },
  { vendor: 'Dell', model: 'Latitude 7440', code: 'LAT7440' },
  { vendor: 'HP', model: 'EliteBook 840 G10', code: 'ELB840' },
  { vendor: 'ASRock', model: 'B760M Pro RS', code: 'B760MRS' },
] as const;

const DEMO_AUDIO = [
  {
    vendor: 'Focusrite',
    model: 'Scarlett 2i2 4th Gen',
    sinkPrefix: 'scarlett_2i2_usb',
    description: 'Focusrite Scarlett 2i2 USB Audio',
  },
  {
    vendor: 'Steinberg',
    model: 'UR22C',
    sinkPrefix: 'steinberg_ur22c',
    description: 'Steinberg UR22C USB Audio Interface',
  },
  {
    vendor: 'Yamaha',
    model: 'AG03MK2',
    sinkPrefix: 'yamaha_ag03mk2',
    description: 'Yamaha AG03MK2 Live Streaming Mixer',
  },
] as const;

const DEMO_USERS = ['alex73', 'ryan28', 'evan41', 'noah64', 'liam52', 'owen19'] as const;

let mockSeq = 1;

function randomHex(len: number): string {
  const bytes = new Uint8Array(Math.ceil(len / 2));
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, len);
}

function randomUpperAlnum(len: number): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(len);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
}

function randomExtensionId(): string {
  const alphabet = 'abcdefghijklmnop';
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % 16]).join('');
}

function randomLaaMac(): string {
  const bytes = new Uint8Array(6);
  globalThis.crypto.getRandomValues(bytes);
  bytes[0] = (bytes[0]! & 0xfc) | 0x02;
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(':');
}

function synthesizeMockFingerprint(
  overrides?: CreateProfileInput['fingerprintOverrides'],
  preserveUsers?: FingerprintIdentity['guestUsers'],
): FingerprintIdentity {
  const idx = mockSeq++;
  const hw = DEMO_MODELS[idx % DEMO_MODELS.length]!;
  const audio = DEMO_AUDIO[idx % DEMO_AUDIO.length]!;
  const u1 = DEMO_USERS[idx % DEMO_USERS.length]!;
  const u2 = DEMO_USERS[(idx + 2) % DEMO_USERS.length]!;
  const mac1 = randomLaaMac();
  let mac2 = randomLaaMac();
  if (mac2 === mac1) {
    mac2 = `06:${mac2.slice(3)}`;
  }
  const screenWidth = overrides?.screenWidth ?? 1920;
  const screenHeight = overrides?.screenHeight ?? 1080;
  const nowIso = new Date().toISOString();

  return {
    hostname: overrides?.hostname ?? `${hw.code}-${randomUpperAlnum(6)}`,
    machineId: randomHex(32),
    hardwareUuid: globalThis.crypto.randomUUID(),
    macAddress: mac1,
    gatewayMacAddress: mac2,
    smbios: {
      vendor: hw.vendor,
      productModel: hw.model,
      systemSerial: randomUpperAlnum(12),
      boardSerial: randomUpperAlnum(12),
      chassisSerial: randomUpperAlnum(12),
    },
    guestUsers: preserveUsers ?? {
      workspaceUser: u1,
      workspaceHome: `/home/${u1}`,
      browserUser: u2,
      browserHome: `/home/${u2}`,
    },
    audioDevice: {
      vendor: audio.vendor,
      model: audio.model,
      sinkName: `${audio.sinkPrefix}_${randomHex(4)}`,
      description: audio.description,
    },
    display: {
      screenWidth,
      screenHeight,
      windowWidth: Math.min(1440, screenWidth),
      windowHeight: Math.min(900, screenHeight),
      pixelRatio: 2,
    },
    browserPolicy: {
      webgl: overrides?.webgl ?? 'native',
      canvas: overrides?.canvas ?? 'block-readback',
      graphicsBackend: overrides?.graphicsBackend ?? 'auto',
      extensionName: 'Window Layout Helper',
      extensionId: randomExtensionId(),
    },
    createdAt: nowIso,
    rotatedAt: nowIso,
  };
}

function inferMockGeoFromServer(server: string): {
  ip: string;
  cc: string;
  country: string;
  city: string;
  tz: string;
  asn: string;
} {
  const lower = server.toLowerCase();
  if (lower.includes('sg') || lower.includes('singapore')) {
    return {
      ip: '138.75.214.88',
      cc: 'SG',
      country: 'Singapore',
      city: 'Singapore',
      tz: 'Asia/Singapore',
      asn: 'AS4773 MyRepublic Residential',
    };
  }
  if (lower.includes('jp') || lower.includes('tokyo')) {
    return {
      ip: '126.186.42.19',
      cc: 'JP',
      country: 'Japan',
      city: 'Tokyo',
      tz: 'Asia/Tokyo',
      asn: 'AS17676 SoftBank BB Corp.',
    };
  }
  if (lower.includes('uk') || lower.includes('gb') || lower.includes('london')) {
    return {
      ip: '81.104.192.54',
      cc: 'GB',
      country: 'United Kingdom',
      city: 'London',
      tz: 'Europe/London',
      asn: 'AS5089 Virgin Media Limited',
    };
  }
  return {
    ip: '73.162.88.141',
    cc: 'US',
    country: 'United States',
    city: 'San Jose',
    tz: 'America/Los_Angeles',
    asn: 'AS7922 Comcast Cable Communications',
  };
}

function createInMemoryMockBridge(): ClaudeDeckBridgeApi {
  let sources: ProxySource[] = [];
  let nodes: ProxyNode[] = [];
  let chains: ProxyChain[] = [];
  let profiles: Profile[] = [];
  const runtimes = new Map<string, RuntimeInstanceInfo>();
  const lastEgressMap = new Map<string, EgressCheckResult>();

  const snapshotProxies = (): ProxiesStateSnapshot => ({
    sources: structuredClone(sources),
    nodes: structuredClone(nodes),
    chains: structuredClone(chains),
    mihomoRunning: nodes.length > 0,
    mihomoBinaryPath: '/opt/homebrew/bin/mihomo (Fallback Sandbox)',
  });

  return {
    async listProfiles() {
      return structuredClone(profiles);
    },

    async previewFingerprint() {
      return synthesizeMockFingerprint();
    },

    async createProfile(input: CreateProfileInput) {
      const mounts: AuthorizedMount[] = [];
      for (const m of input.initialMounts ?? []) {
        const err = validateMountPathClientPreview(m.hostPath, m.guestAlias, mounts);
        if (err) {
          throw new Error(err);
        }
        mounts.push({
          id: globalThis.crypto.randomUUID(),
          hostPath: m.hostPath.trim(),
          guestAlias: m.guestAlias.trim(),
          readOnly: Boolean(m.readOnly),
        });
      }

      const usedMixed = new Set(profiles.map((p) => p.proxy.dedicatedMixedPort));
      let mixedPort = 24100;
      while (usedMixed.has(mixedPort)) mixedPort++;
      const dnsPort = 34100 + (mixedPort - 24100);
      const nowIso = new Date().toISOString();

      const profile: Profile = {
        id: globalThis.crypto.randomUUID(),
        name: input.name.trim(),
        group: input.group || 'Default',
        tags: input.tags ?? [],
        notes: input.notes ?? '',
        accentColor: input.accentColor ?? '#0ea5e9',
        runtimeMode: input.runtimeMode ?? 'local-container',
        fingerprint: synthesizeMockFingerprint(input.fingerprintOverrides),
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode: input.localeMode ?? 'en_US',
          resolvedExitIp: null,
          resolvedCountryCode: null,
          resolvedCity: null,
          resolvedAsn: null,
          resolvedTimezone: null,
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'en-US',
          lastVerifiedAt: null,
        },
        proxy: {
          mode: input.proxyMode ?? 'node',
          targetId: input.proxyTargetId ?? null,
          expectedCountryCode: input.expectedCountryCode ?? null,
          dedicatedMixedPort: mixedPort,
          dedicatedDnsPort: dnsPort,
        },
        authorizedMounts: mounts,
        remoteVps: input.remoteVps
          ? {
              endpointUrl: input.remoteVps.endpointUrl,
              pinnedCertSha256: input.remoteVps.pinnedCertSha256,
              credentialSecretId: `sec_${randomHex(12)}`,
            }
          : null,
        claudeAccount: {
          email: null,
          plan: null,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      profiles = [...profiles, profile];
      return structuredClone(profile);
    },

    async updateProfile(input: UpdateProfileInput) {
      const idx = profiles.findIndex((p) => p.id === input.id);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;

      const nextProxyMode = input.proxyMode ?? existing.proxy.mode;
      const nextProxyTargetId =
        input.proxyTargetId !== undefined ? input.proxyTargetId : existing.proxy.targetId;
      const nextExpectedCountryCode =
        input.expectedCountryCode !== undefined
          ? input.expectedCountryCode
          : existing.proxy.expectedCountryCode;
      const nextLocaleMode = input.localeMode ?? existing.geo.localeMode;
      const nextRuntimeMode = input.runtimeMode ?? existing.runtimeMode;
      const remoteVpsChanging =
        input.remoteVps !== undefined &&
        ((input.remoteVps === null && existing.remoteVps !== null) ||
          (input.remoteVps !== null &&
            (existing.remoteVps === null ||
              input.remoteVps.endpointUrl !== existing.remoteVps.endpointUrl ||
              input.remoteVps.pinnedCertSha256 !== existing.remoteVps.pinnedCertSha256 ||
              Boolean(input.remoteVps.credentialToken))));

      const isRunning =
        existing.status === 'running' || runtimes.get(existing.id)?.status === 'running';
      if (
        isRunning &&
        (nextProxyMode !== existing.proxy.mode ||
          nextProxyTargetId !== existing.proxy.targetId ||
          nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
          nextLocaleMode !== existing.geo.localeMode ||
          nextRuntimeMode !== existing.runtimeMode ||
          remoteVpsChanging)
      ) {
        throw new Error(
          'Cannot modify proxy, locale, or runtime target while profile is running. Stop the profile first.',
        );
      }

      const updated: Profile = {
        ...existing,
        name: input.name ?? existing.name,
        group: input.group ?? existing.group,
        tags: input.tags ?? existing.tags,
        notes: input.notes ?? existing.notes,
        accentColor: input.accentColor ?? existing.accentColor,
        runtimeMode: nextRuntimeMode,
        geo: {
          ...existing.geo,
          localeMode: nextLocaleMode,
        },
        proxy: {
          ...existing.proxy,
          mode: nextProxyMode,
          targetId: nextProxyTargetId,
          expectedCountryCode: nextExpectedCountryCode,
        },
        remoteVps:
          input.remoteVps === null
            ? null
            : input.remoteVps
              ? {
                  endpointUrl: input.remoteVps.endpointUrl,
                  pinnedCertSha256: input.remoteVps.pinnedCertSha256,
                  credentialSecretId:
                    existing.remoteVps?.credentialSecretId ?? `sec_${randomHex(12)}`,
                }
              : existing.remoteVps,
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async deleteProfile(profileId: string) {
      runtimes.delete(profileId);
      profiles = profiles.filter((p) => p.id !== profileId);
    },

    async cloneProfile(profileId: string, newName?: string) {
      const src = profiles.find((p) => p.id === profileId);
      if (!src) throw new Error('Profile not found.');
      const usedMixed = new Set(profiles.map((p) => p.proxy.dedicatedMixedPort));
      let mixedPort = 24100;
      while (usedMixed.has(mixedPort)) mixedPort++;
      const nowIso = new Date().toISOString();

      const cloned: Profile = {
        ...structuredClone(src),
        id: globalThis.crypto.randomUUID(),
        name: newName?.trim() || `${src.name} (Clone)`,
        fingerprint: synthesizeMockFingerprint({
          webgl: src.fingerprint.browserPolicy.webgl,
          canvas: src.fingerprint.browserPolicy.canvas,
          graphicsBackend: src.fingerprint.browserPolicy.graphicsBackend,
          screenWidth: src.fingerprint.display.screenWidth,
          screenHeight: src.fingerprint.display.screenHeight,
        }),
        proxy: {
          ...src.proxy,
          dedicatedMixedPort: mixedPort,
          dedicatedDnsPort: 34100 + (mixedPort - 24100),
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      profiles = [...profiles, cloned];
      return structuredClone(cloned);
    },

    async resetProfileIdentity(profileId: string, mode: ResetIdentityMode) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      runtimes.delete(profileId);
      const nextFp = synthesizeMockFingerprint(
        {
          webgl: existing.fingerprint.browserPolicy.webgl,
          canvas: existing.fingerprint.browserPolicy.canvas,
          graphicsBackend: existing.fingerprint.browserPolicy.graphicsBackend,
        },
        mode === 'quick' ? existing.fingerprint.guestUsers : undefined,
      );
      const updated: Profile = {
        ...existing,
        fingerprint: { ...nextFp, createdAt: existing.fingerprint.createdAt },
        status: 'stopped',
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async addAuthorizedMount(profileId, mount) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      const err = validateMountPathClientPreview(
        mount.hostPath,
        mount.guestAlias,
        existing.authorizedMounts,
      );
      if (err) throw new Error(err);

      const updated: Profile = {
        ...existing,
        authorizedMounts: [
          ...existing.authorizedMounts,
          {
            id: globalThis.crypto.randomUUID(),
            hostPath: mount.hostPath.trim(),
            guestAlias: mount.guestAlias.trim(),
            readOnly: Boolean(mount.readOnly),
          },
        ],
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async removeAuthorizedMount(profileId, mountId) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      const updated: Profile = {
        ...existing,
        authorizedMounts: existing.authorizedMounts.filter((m) => m.id !== mountId),
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async pickProjectDirectory() {
      return '/workspace-host/demo-app';
    },

    async getProxiesState() {
      return snapshotProxies();
    },

    async importProxyContent(input: ImportProxyContentInput) {
      const srcId = `src_${randomHex(8)}`;
      const lines = input.contentOrUrl
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);

      const parsedNodes: ProxyNode[] = [];
      for (const line of lines) {
        const uriMatch = /^(vless|vmess|trojan|ss|hysteria2|hy2|socks5|http):\/\/(?:[^@]+@)?([^:/?#]+):(\d+)(?:[^#]*#(.+))?/i.exec(
          line,
        );
        if (uriMatch) {
          const rawProto = uriMatch[1]!.toLowerCase();
          const protocol = (rawProto === 'hy2' ? 'hysteria2' : rawProto) as ProxyNode['protocol'];
          const server = uriMatch[2]!;
          const port = Number.parseInt(uriMatch[3]!, 10);
          const name = decodeURIComponent(uriMatch[4] ?? `${protocol.toUpperCase()}-${server}`);
          parsedNodes.push({
            id: `node_${randomHex(8)}`,
            name,
            sourceId: srcId,
            protocol,
            server,
            port,
            tls: ['vless', 'trojan', 'hysteria2'].includes(protocol),
            transport: line.includes('type=ws') ? 'ws' : 'tcp',
            skipCertVerify: false,
            outboundConfig: { type: protocol, server, port },
            secretRefId: `sec_${randomHex(8)}`,
            latencyMs: 38 + (parsedNodes.length * 17) % 90,
            lastError: null,
          });
        }
      }

      if (parsedNodes.length === 0) {
        // Fallback minimal YAML / subscription simulation for standalone browser preview
        parsedNodes.push(
          {
            id: `node_${randomHex(8)}`,
            name: `${input.sourceName} · US-West Residential`,
            sourceId: srcId,
            protocol: 'vless',
            server: 'us-sjc.isp-egress.example.net',
            port: 443,
            tls: true,
            sni: 'www.cloudflare.com',
            transport: 'tcp',
            skipCertVerify: false,
            outboundConfig: { type: 'vless' },
            secretRefId: `sec_${randomHex(8)}`,
            latencyMs: 42,
            lastError: null,
          },
          {
            id: `node_${randomHex(8)}`,
            name: `${input.sourceName} · SG Transit Relay`,
            sourceId: srcId,
            protocol: 'hysteria2',
            server: 'sg-relay.edge-transit.example.net',
            port: 8443,
            tls: true,
            transport: 'udp',
            skipCertVerify: false,
            outboundConfig: { type: 'hysteria2' },
            secretRefId: `sec_${randomHex(8)}`,
            latencyMs: 29,
            lastError: null,
          },
        );
      }

      sources = [
        ...sources,
        {
          id: srcId,
          name: input.sourceName.trim(),
          kind: input.kind,
          nodeCount: parsedNodes.length,
          secretRefId: input.kind === 'subscription-url' ? `sec_${randomHex(8)}` : null,
          updatedAt: new Date().toISOString(),
        },
      ];
      nodes = [...nodes, ...parsedNodes];
      return snapshotProxies();
    },

    async addManualProxy(input: AddManualProxyInput) {
      let manualSrc = sources.find((s) => s.kind === 'manual');
      if (!manualSrc) {
        manualSrc = {
          id: 'src_manual_default',
          name: 'Manual Nodes',
          kind: 'manual',
          nodeCount: 0,
          secretRefId: null,
          updatedAt: new Date().toISOString(),
        };
        sources = [...sources, manualSrc];
      }
      const newNode: ProxyNode = {
        id: `node_${randomHex(8)}`,
        name: input.name.trim(),
        sourceId: manualSrc.id,
        protocol: input.protocol,
        server: input.server.trim(),
        port: input.port,
        tls: Boolean(input.tls),
        sni: input.sni,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: { type: input.protocol, server: input.server, port: input.port },
        secretRefId: input.password ? `sec_${randomHex(8)}` : null,
        latencyMs: 24,
        lastError: null,
      };
      nodes = [...nodes, newNode];
      manualSrc.nodeCount = nodes.filter((n) => n.sourceId === manualSrc!.id).length;
      manualSrc.updatedAt = new Date().toISOString();
      return snapshotProxies();
    },

    async deleteProxySource(sourceId: string) {
      sources = sources.filter((s) => s.id !== sourceId);
      const removedNodeIds = new Set(
        nodes.filter((n) => n.sourceId === sourceId).map((n) => n.id),
      );
      const removedChainIds = new Set(
        chains
          .filter((c) => c.hopNodeIds.some((id) => removedNodeIds.has(id)))
          .map((c) => c.id),
      );
      nodes = nodes.filter((n) => n.sourceId !== sourceId);
      chains = chains.filter((c) => !removedChainIds.has(c.id));
      profiles = profiles.map((p) => {
        const affected =
          (p.proxy.mode === 'node' && p.proxy.targetId && removedNodeIds.has(p.proxy.targetId)) ||
          (p.proxy.mode === 'chain' && p.proxy.targetId && removedChainIds.has(p.proxy.targetId));
        if (!affected) return p;
        runtimes.delete(p.id);
        return {
          ...p,
          status: p.status === 'running' ? 'stopped' : p.status,
          proxy: { ...p.proxy, targetId: null },
          updatedAt: new Date().toISOString(),
        };
      });
      return snapshotProxies();
    },

    async saveProxyChain(input: SaveProxyChainInput) {
      if (new Set(input.hopNodeIds).size !== input.hopNodeIds.length) {
        throw new Error('Proxy chain cannot contain duplicate hop nodes.');
      }
      const record: ProxyChain = {
        id: input.id ?? `chain_${randomHex(8)}`,
        name: input.name.trim(),
        hopNodeIds: [...input.hopNodeIds],
      };
      const existingIdx = chains.findIndex((c) => c.id === record.id);
      if (existingIdx >= 0) {
        chains[existingIdx] = record;
      } else {
        chains = [...chains, record];
      }
      return snapshotProxies();
    },

    async deleteProxyChain(chainId: string) {
      chains = chains.filter((c) => c.id !== chainId);
      profiles = profiles.map((p) => {
        if (p.proxy.mode === 'chain' && p.proxy.targetId === chainId) {
          runtimes.delete(p.id);
          return {
            ...p,
            status: p.status === 'running' ? 'stopped' : p.status,
            proxy: { ...p.proxy, targetId: null },
            updatedAt: new Date().toISOString(),
          };
        }
        return p;
      });
      return snapshotProxies();
    },

    async probeNodesLatency(nodeIds?: string[]) {
      const filterSet = nodeIds ? new Set(nodeIds) : null;
      nodes = nodes.map((n, i) =>
        !filterSet || filterSet.has(n.id)
          ? { ...n, latencyMs: 22 + ((i * 19 + 11) % 75), lastError: null }
          : n,
      );
      return snapshotProxies();
    },

    async verifyProfileEgress(profileId: string) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const profile = profiles[idx]!;
      const checkedAt = new Date().toISOString();

      if (!profile.proxy.targetId) {
        const failed: EgressCheckResult = {
          ok: false,
          exitIp: null,
          countryCode: null,
          countryName: null,
          city: null,
          asn: null,
          timezone: null,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs: null,
          checkedAt,
          error: 'Fail-Closed Gate: No proxy node or chain bound to profile.',
        };
        lastEgressMap.set(profileId, failed);
        profiles[idx] = { ...profile, lastError: failed.error };
        return failed;
      }

      let exitServer = 'us-sjc.isp.net';
      if (profile.proxy.mode === 'node') {
        const node = nodes.find((n) => n.id === profile.proxy.targetId);
        if (node) exitServer = node.server;
      } else {
        const chain = chains.find((c) => c.id === profile.proxy.targetId);
        const lastHopId = chain?.hopNodeIds[chain.hopNodeIds.length - 1];
        const exitNode = nodes.find((n) => n.id === lastHopId);
        if (exitNode) exitServer = exitNode.server;
      }

      const geoInfo = inferMockGeoFromServer(exitServer);
      if (
        profile.proxy.expectedCountryCode &&
        profile.proxy.expectedCountryCode !== geoInfo.cc
      ) {
        const mismatch: EgressCheckResult = {
          ok: false,
          exitIp: geoInfo.ip,
          countryCode: geoInfo.cc,
          countryName: geoInfo.country,
          city: geoInfo.city,
          asn: geoInfo.asn,
          timezone: geoInfo.tz,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs: 49,
          checkedAt,
          error: `Country mismatch: expected ${profile.proxy.expectedCountryCode}, got ${geoInfo.cc}.`,
        };
        lastEgressMap.set(profileId, mismatch);
        profiles[idx] = { ...profile, lastError: mismatch.error };
        return mismatch;
      }

      const alignedLocale =
        profile.geo.localeMode === 'auto-english-by-country' && geoInfo.cc === 'GB'
          ? 'en_GB.UTF-8'
          : 'en_US.UTF-8';
      const alignedBrowserLang = alignedLocale === 'en_GB.UTF-8' ? 'en-GB' : 'en-US';

      const okRes: EgressCheckResult = {
        ok: true,
        exitIp: geoInfo.ip,
        countryCode: geoInfo.cc,
        countryName: geoInfo.country,
        city: geoInfo.city,
        asn: geoInfo.asn,
        timezone: geoInfo.tz,
        alignedLocale,
        alignedBrowserLang,
        latencyMs: 46,
        checkedAt,
        error: null,
      };
      lastEgressMap.set(profileId, okRes);
      profiles[idx] = {
        ...profile,
        geo: {
          ...profile.geo,
          resolvedExitIp: geoInfo.ip,
          resolvedCountryCode: geoInfo.cc,
          resolvedCity: geoInfo.city,
          resolvedAsn: geoInfo.asn,
          resolvedTimezone: geoInfo.tz,
          resolvedLocale: alignedLocale,
          resolvedBrowserLang: alignedBrowserLang,
          lastVerifiedAt: checkedAt,
        },
        lastError: null,
        updatedAt: checkedAt,
      };
      return okRes;
    },

    async startProfileRuntime(profileId: string) {
      const egress = await this.verifyProfileEgress(profileId);
      const idx = profiles.findIndex((p) => p.id === profileId);
      const profile = profiles[idx]!;
      if (!egress.ok || !egress.timezone) {
        profiles[idx] = {
          ...profile,
          status: 'error',
          lastError: egress.error ?? 'Preflight egress verification failed.',
        };
        throw new Error(egress.error ?? 'Preflight egress verification failed.');
      }

      const instance: RuntimeInstanceInfo = {
        profileId,
        status: 'running',
        runtimeMode: profile.runtimeMode,
        activeSurfaces: ['claude-desktop', 'claude-code'],
        vncEndpoint: `vnc://127.0.0.1:${5900 + (idx % 50)}`,
        codeSessionId: `pty_${profileId.slice(0, 8)}`,
        tunnelConnected: profile.runtimeMode === 'remote-vps',
        appliedEnv: {
          HOME: profile.fingerprint.guestUsers.workspaceHome,
          USER: profile.fingerprint.guestUsers.workspaceUser,
          LOGNAME: profile.fingerprint.guestUsers.workspaceUser,
          SHELL: '/bin/bash',
          TZ: egress.timezone,
          LANG: egress.alignedLocale ?? 'en_US.UTF-8',
          LC_ALL: egress.alignedLocale ?? 'en_US.UTF-8',
          ALL_PROXY: `socks5h://127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
          HTTPS_PROXY: `http://127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
          NO_PROXY: '127.0.0.1,localhost',
        },
        mountedPaths: profile.authorizedMounts.map((m) => ({
          guestPath: `/workspace/projects/${m.guestAlias}`,
          guestAlias: m.guestAlias,
          readOnly: m.readOnly,
        })),
        bundleDir: `/var/lib/claudedeck/runtimes/${profileId}`,
        startedAt: new Date().toISOString(),
      };

      runtimes.set(profileId, instance);
      profiles[idx] = { ...profile, status: 'running', lastError: null };
      return structuredClone(instance);
    },

    async stopProfileRuntime(profileId: string) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const profile = profiles[idx]!;
      runtimes.delete(profileId);
      profiles[idx] = { ...profile, status: 'stopped' };
      return {
        profileId,
        status: 'stopped',
        runtimeMode: profile.runtimeMode,
        activeSurfaces: [],
        vncEndpoint: null,
        codeSessionId: null,
        tunnelConnected: false,
        appliedEnv: {},
        mountedPaths: [],
        bundleDir: null,
        startedAt: null,
      };
    },

    async openWorkbenchSurface(profileId: string, surface: WorkbenchSurface) {
      const current = runtimes.get(profileId);
      if (!current) {
        throw new Error('Profile runtime is not running.');
      }
      if (!current.activeSurfaces.includes(surface)) {
        current.activeSurfaces = [...current.activeSurfaces, surface];
      }
      return structuredClone(current);
    },

    async getRuntimeStatus(profileId: string) {
      const current = runtimes.get(profileId);
      return current ? structuredClone(current) : null;
    },

    async getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport> {
      const profile = profiles.find((p) => p.id === profileId);
      if (!profile) throw new Error('Profile not found.');
      const runtime = runtimes.get(profileId) ?? null;
      const lastEgress = lastEgressMap.get(profileId) ?? null;
      const proxyBound = Boolean(profile.proxy.targetId);
      const egressOk = Boolean(profile.geo.resolvedExitIp && profile.geo.lastVerifiedAt);
      const tzOk = Boolean(
        profile.geo.resolvedTimezone && /^en_[A-Z]{2}\.UTF-8$/.test(profile.geo.resolvedLocale),
      );

      return {
        profile: structuredClone(profile),
        runtime: runtime ? structuredClone(runtime) : null,
        lastEgress,
        securityChecks: [
          {
            id: 'proxy-bound',
            label: 'Dedicated Fail-Closed Proxy Bound (MATCH,REJECT)',
            passed: proxyBound,
            detail: proxyBound
              ? `Listener 127.0.0.1:${profile.proxy.dedicatedMixedPort} bound with MATCH,REJECT.`
              : 'No proxy bound; launch blocked.',
          },
          {
            id: 'egress-verified',
            label: 'Public Exit IP Verified via Dedicated Listener',
            passed: egressOk,
            detail: egressOk
              ? `Exit IP ${profile.geo.resolvedExitIp} (${profile.geo.resolvedCountryCode}) verified.`
              : 'Exit IP not yet verified.',
          },
          {
            id: 'tz-locale-aligned',
            label: 'Proxy Timezone & en_US.UTF-8 Locale Lock',
            passed: tzOk,
            detail: tzOk
              ? `TZ=${profile.geo.resolvedTimezone} · LANG=${profile.geo.resolvedLocale} (zero host TZ/Locale leak).`
              : 'Awaiting verified proxy exit IANA timezone.',
          },
          {
            id: 'mounts-jailed',
            label: 'Project-Only Jailed Mounts (/workspace/projects/<alias>)',
            passed: true,
            detail:
              profile.authorizedMounts.length === 0
                ? '0 host mounts exposed ($HOME and dotfiles unmounted).'
                : `${profile.authorizedMounts.length} canonicalized project mount(s) restricted to /workspace/projects/<alias>.`,
          },
          {
            id: 'env-sanitized',
            label: 'Clean-Room Environment Sanitization',
            passed: true,
            detail: `Zero host process.env inheritance — ANTHROPIC_*, SSH_*, $HOME stripped; guest HOME=${profile.fingerprint.guestUsers.workspaceHome}.`,
          },
        ],
      };
    },
  };
}

let singletonMockBridge: ClaudeDeckBridgeApi | null = null;

export function resetMockBridgeForTesting(): void {
  singletonMockBridge = null;
}

export function isMockFallbackAllowed(envOverride?: { DEV?: boolean; MODE?: string }): boolean {
  const env = envOverride ?? (import.meta as any).env;
  return Boolean(env?.DEV || env?.MODE === 'test');
}

export function isMockBridgeActive(): boolean {
  return (typeof window === 'undefined' || !window.claudedeck) && isMockFallbackAllowed();
}

export function getBridgeApi(envOverride?: { DEV?: boolean; MODE?: string }): ClaudeDeckBridgeApi {
  if (typeof window !== 'undefined' && window.claudedeck) {
    return window.claudedeck;
  }
  if (!isMockFallbackAllowed(envOverride)) {
    throw new Error(
      'ClaudeDeck Preload initialization error: window.claudedeck is unavailable in production mode.',
    );
  }
  if (!singletonMockBridge) {
    singletonMockBridge = createInMemoryMockBridge();
  }
  return singletonMockBridge;
}
