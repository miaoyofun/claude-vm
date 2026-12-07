import YAML from 'yaml';
import {
  computeProfileSubnetSlot,
  isValidIanaTimezone,
  type ProxyBinding,
  type ProxyChain,
  type ProxyNode,
} from '@claudedeck/shared';

export type CompileProfileBindingInput = Omit<
  ProxyBinding,
  'egressLockMode' | 'enableSameTzFailover' | 'standbyNodeIds'
> &
  Partial<Pick<ProxyBinding, 'egressLockMode' | 'enableSameTzFailover' | 'standbyNodeIds'>>;

export interface ProfileProxyAssignment {
  profileId: string;
  binding: CompileProfileBindingInput;
  listenAddress?: string;
  enableSameTzFailover?: boolean;
  standbyNodeIds?: readonly string[];
  primaryVerifiedCountryCode?: string | null;
  primaryVerifiedTimezone?: string | null;
}

export interface CompileMihomoParams {
  nodes: readonly ProxyNode[];
  chains: readonly ProxyChain[];
  profileBindings: ReadonlyArray<ProfileProxyAssignment>;
  listenAddress?: string;
  controlPort?: number;
  secret?: string;
}

export interface SelectSafeSameTzStandbyNodesParams {
  primaryNodeId: string;
  primaryCountryCode: string | null | undefined;
  primaryTimezone: string | null | undefined;
  candidateNodeIds: readonly string[];
  nodesById: ReadonlyMap<string, ProxyNode>;
}

export interface SelectSafeSameTzStandbyNodesResult {
  acceptedNodes: ProxyNode[];
  rejected: Array<{ nodeId: string; reason: string }>;
}

export type CompileMihomoConfigParams = CompileMihomoParams;

export interface CompileMihomoResult {
  yaml: string;
  configObject: Record<string, unknown>;
  warnings: string[];
}

export interface ProxyChainCompatibilityResult {
  valid: boolean;
  reason?: string;
}

const MIXED_PORT_START = 24100;
const MIXED_PORT_END = 28999;
const DNS_PORT_START = 34100;
const DNS_PORT_END = 38999;

const RESERVED_MIHOMO_OUTBOUNDS = new Set([
  'direct',
  'reject',
  'reject-drop',
  'pass',
  'compatible',
  'global',
  '__dns-hijack__',
  '__dns-egress__',
]);

export function allocateDedicatedPorts(
  existingBindings: ReadonlyArray<
    Pick<ProxyBinding, 'dedicatedMixedPort' | 'dedicatedDnsPort'>
  >,
): { dedicatedMixedPort: number; dedicatedDnsPort: number } {
  const usedMixed = new Set<number>();
  const usedDns = new Set<number>();
  const usedSlots = new Set<number>();

  for (const b of existingBindings) {
    usedMixed.add(b.dedicatedMixedPort);
    usedDns.add(b.dedicatedDnsPort);
    usedSlots.add(computeProfileSubnetSlot(b.dedicatedMixedPort));
  }

  if (usedSlots.size >= 250) {
    throw new Error('Exhausted isolated /30 subnet slots (max 250 concurrent profiles)');
  }

  let dedicatedMixedPort = -1;
  for (let p = MIXED_PORT_START; p <= MIXED_PORT_END; p++) {
    if (
      !usedMixed.has(p) &&
      !usedDns.has(p) &&
      !usedSlots.has(computeProfileSubnetSlot(p))
    ) {
      dedicatedMixedPort = p;
      break;
    }
  }
  if (dedicatedMixedPort === -1) {
    throw new Error(
      `Exhausted dedicated mixed port range (${MIXED_PORT_START}..${MIXED_PORT_END}).`,
    );
  }

  let dedicatedDnsPort = -1;
  for (let p = DNS_PORT_START; p <= DNS_PORT_END; p++) {
    if (!usedDns.has(p) && !usedMixed.has(p) && p !== dedicatedMixedPort) {
      dedicatedDnsPort = p;
      break;
    }
  }
  if (dedicatedDnsPort === -1) {
    throw new Error(
      `Exhausted dedicated DNS port range (${DNS_PORT_START}..${DNS_PORT_END}).`,
    );
  }

  return { dedicatedMixedPort, dedicatedDnsPort };
}

function allocateUniqueProxyName(
  desiredName: string,
  fallbackSuffix: string,
  usedNames: Set<string>,
  options?: { allowFailoverGroupPrefix?: boolean },
): string {
  const trimmed = desiredName.trim() || `proxy-${fallbackSuffix}`;
  const lower = trimmed.toLowerCase();
  const isReserved =
    RESERVED_MIHOMO_OUTBOUNDS.has(lower) ||
    (!options?.allowFailoverGroupPrefix && lower.startsWith('fg-'));
  const safeBase = isReserved ? `node-${fallbackSuffix}` : trimmed;

  if (!usedNames.has(safeBase)) {
    usedNames.add(safeBase);
    return safeBase;
  }

  let candidate = `${safeBase} (${fallbackSuffix})`;
  let counter = 2;
  while (usedNames.has(candidate)) {
    candidate = `${safeBase} (${fallbackSuffix}-${counter})`;
    counter++;
  }
  usedNames.add(candidate);
  return candidate;
}

const INLINE_PEM_CERTIFICATE_RE =
  /^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/;

const INLINE_PEM_PRIVATE_KEY_RE =
  /^-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]+PRIVATE KEY-----\s*$/;

const DISALLOWED_COMPILER_OUTBOUND_KEYS = new Set([
  'name',
  'type',
  'server',
  'port',
  'dialer-proxy',
  'interface-name',
  'routing-mark',
  'tfo',
  'mptcp',
  'ip-version',
  'ca',
  'tls',
  'skip-cert-verify',
]);

function formatListenHostPort(host: string, port: number): string {
  const trimmed = host.trim() || '127.0.0.1';
  const bracketed =
    trimmed.includes(':') && !trimmed.startsWith('[') ? `[${trimmed}]` : trimmed;
  return `${bracketed}:${port}`;
}

function buildMihomoProxyObject(
  node: ProxyNode,
  proxyName: string,
  dialerProxy?: string,
): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    name: proxyName,
    type: node.protocol,
    server: node.server,
    port: node.port,
  };

  for (const [k, v] of Object.entries(node.outboundConfig)) {
    if (DISALLOWED_COMPILER_OUTBOUND_KEYS.has(k)) {
      continue;
    }
    if (k === 'ca-str') {
      if (
        typeof v !== 'string' ||
        v.includes('\0') ||
        !INLINE_PEM_CERTIFICATE_RE.test(v.trim())
      ) {
        continue;
      }
      entry[k] = v.trim();
      continue;
    }
    if (k === 'private-key') {
      if (
        typeof v !== 'string' ||
        v.includes('\0') ||
        !INLINE_PEM_PRIVATE_KEY_RE.test(v.trim())
      ) {
        continue;
      }
      entry[k] = v.trim();
      continue;
    }
    entry[k] = v;
  }

  if (
    node.tls &&
    (node.protocol === 'vless' ||
      node.protocol === 'vmess' ||
      node.protocol === 'http' ||
      node.protocol === 'socks5' ||
      node.protocol === 'trojan' ||
      node.protocol === 'anytls')
  ) {
    entry.tls = true;
  }

  if (node.sni) {
    if (node.protocol === 'vless' || node.protocol === 'vmess') {
      if (entry.servername === undefined) {
        entry.servername = node.sni;
      }
    } else if (entry.sni === undefined) {
      entry.sni = node.sni;
    }
  }

  if (node.skipCertVerify) {
    entry['skip-cert-verify'] = true;
  }

  if (
    node.transport === 'ws' ||
    node.transport === 'grpc' ||
    node.transport === 'h2'
  ) {
    if (entry.network === undefined) {
      entry.network = node.transport;
    }
  }

  if (node.protocol === 'socks5') {
    entry.udp = node.outboundConfig.udp === true;
  } else if (entry.udp === undefined && node.protocol !== 'http' && node.protocol !== 'ssh') {
    entry.udp = true;
  }

  if (dialerProxy) {
    entry['dialer-proxy'] = dialerProxy;
  }

  return entry;
}

function isTcpOnlyProxyNode(node: ProxyNode): boolean {
  return (
    node.protocol === 'http' ||
    node.protocol === 'ssh' ||
    node.outboundConfig.udp === false
  );
}

export function validateProxyChainCompatibility(
  hops: readonly ProxyNode[],
): { valid: boolean; reason?: string } {
  if (hops.length < 2) {
    return {
      valid: false,
      reason: 'Proxy chain requires at least 2 hops.',
    };
  }

  const seenNodeIds = new Set<string>();
  let firstPrecedingTcpOnlyHop: ProxyNode | null = null;

  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i]!;
    if (seenNodeIds.has(hop.id)) {
      return {
        valid: false,
        reason: `Proxy chain contains duplicate hop node "${hop.name}" (${hop.id}), which would create a routing loop.`,
      };
    }
    seenNodeIds.add(hop.id);

    if (
      i > 0 &&
      (hop.protocol === 'hysteria2' || hop.protocol === 'tuic') &&
      firstPrecedingTcpOnlyHop !== null
    ) {
      return {
        valid: false,
        reason: `QUIC UDP-only protocol "${hop.protocol}" on hop "${hop.name}" cannot be dialed over preceding TCP-only "${firstPrecedingTcpOnlyHop.protocol}" hop "${firstPrecedingTcpOnlyHop.name}".`,
      };
    }

    if (isTcpOnlyProxyNode(hop) && firstPrecedingTcpOnlyHop === null) {
      firstPrecedingTcpOnlyHop = hop;
    }
  }

  return { valid: true };
}

function normalizeNodeEndpointKey(server: string, port: number): string {
  const cleanedHost = server.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return `${cleanedHost}:${port}`;
}

export function selectSafeSameTzStandbyNodes(
  params: SelectSafeSameTzStandbyNodesParams,
): SelectSafeSameTzStandbyNodesResult {
  const acceptedNodes: ProxyNode[] = [];
  const rejected: Array<{ nodeId: string; reason: string }> = [];

  const normPrimaryCountry =
    typeof params.primaryCountryCode === 'string'
      ? params.primaryCountryCode.trim().toUpperCase()
      : '';
  const normPrimaryTimezone =
    typeof params.primaryTimezone === 'string' ? params.primaryTimezone.trim() : '';

  if (
    !/^[A-Z]{2}$/.test(normPrimaryCountry) ||
    !normPrimaryTimezone ||
    !isValidIanaTimezone(normPrimaryTimezone)
  ) {
    const missingReason = !/^[A-Z]{2}$/.test(normPrimaryCountry)
      ? 'Primary verified country code is missing or invalid'
      : 'Primary verified IANA timezone is missing or invalid';
    for (const candidateId of params.candidateNodeIds) {
      rejected.push({ nodeId: candidateId, reason: missingReason });
    }
    return { acceptedNodes, rejected };
  }

  const seenNodeIds = new Set<string>([params.primaryNodeId]);
  const seenEndpoints = new Set<string>();
  const primaryNode = params.nodesById.get(params.primaryNodeId);
  const primaryEndpointKey = primaryNode
    ? normalizeNodeEndpointKey(primaryNode.server, primaryNode.port)
    : null;
  if (primaryEndpointKey !== null) {
    seenEndpoints.add(primaryEndpointKey);
  }

  for (const rawNodeId of params.candidateNodeIds) {
    const nodeId = rawNodeId.trim();
    if (!nodeId) {
      rejected.push({ nodeId: rawNodeId, reason: 'Empty standby node ID' });
      continue;
    }
    if (nodeId === params.primaryNodeId) {
      rejected.push({
        nodeId: rawNodeId,
        reason: 'Standby node cannot be identical to primary node',
      });
      continue;
    }
    if (seenNodeIds.has(nodeId)) {
      rejected.push({
        nodeId: rawNodeId,
        reason: 'Duplicate standby node ID',
      });
      continue;
    }

    const candidate = params.nodesById.get(nodeId);
    if (!candidate) {
      rejected.push({
        nodeId: rawNodeId,
        reason: 'Standby node not found',
      });
      continue;
    }

    const endpointKey = normalizeNodeEndpointKey(candidate.server, candidate.port);
    if (primaryEndpointKey !== null && endpointKey === primaryEndpointKey) {
      rejected.push({
        nodeId: rawNodeId,
        reason: `Standby node shares primary server:port (${endpointKey})`,
      });
      continue;
    }
    if (seenEndpoints.has(endpointKey)) {
      rejected.push({
        nodeId: rawNodeId,
        reason: `Duplicate standby server:port (${endpointKey})`,
      });
      continue;
    }

    const candCountry =
      typeof candidate.verifiedCountryCode === 'string'
        ? candidate.verifiedCountryCode.trim().toUpperCase()
        : '';
    const candTimezone =
      typeof candidate.verifiedTimezone === 'string'
        ? candidate.verifiedTimezone.trim()
        : '';

    if (!candCountry || !candTimezone || !isValidIanaTimezone(candTimezone)) {
      rejected.push({
        nodeId: rawNodeId,
        reason: 'Standby node country code or IANA timezone is unverified',
      });
      continue;
    }
    if (candCountry !== normPrimaryCountry) {
      rejected.push({
        nodeId: rawNodeId,
        reason: `Standby country "${candCountry}" does not match primary "${normPrimaryCountry}"`,
      });
      continue;
    }
    if (candTimezone !== normPrimaryTimezone) {
      rejected.push({
        nodeId: rawNodeId,
        reason: `Standby timezone "${candTimezone}" does not match primary "${normPrimaryTimezone}"`,
      });
      continue;
    }

    seenNodeIds.add(nodeId);
    seenEndpoints.add(endpointKey);
    acceptedNodes.push(candidate);
  }

  return { acceptedNodes, rejected };
}

export function compileMihomoConfig(params: CompileMihomoParams): CompileMihomoResult {
  const warnings: string[] = [];
  const usedProxyNames = new Set<string>();
  const nodeById = new Map<string, ProxyNode>();
  const nodeProxyNameById = new Map<string, string>();
  const proxies: Array<Record<string, unknown>> = [];

  for (const node of params.nodes) {
    nodeById.set(node.id, node);
    const proxyName = allocateUniqueProxyName(
      node.name,
      node.id.slice(0, 8),
      usedProxyNames,
    );
    nodeProxyNameById.set(node.id, proxyName);
    proxies.push(buildMihomoProxyObject(node, proxyName));
  }

  const chainExitProxyNameById = new Map<string, string>();
  for (const chain of params.chains) {
    if (chain.hopNodeIds.length < 2) {
      warnings.push(
        `Skipped proxy chain "${chain.name}" (${chain.id}): Proxy chain requires at least 2 hops.`,
      );
      continue;
    }
    const resolvedHops: ProxyNode[] = [];
    let missingHopId: string | null = null;
    for (const hopId of chain.hopNodeIds) {
      const hopNode = nodeById.get(hopId);
      if (!hopNode) {
        missingHopId = hopId;
        break;
      }
      resolvedHops.push(hopNode);
    }
    if (missingHopId !== null) {
      // Fail closed: never build a partial chain if any hop is missing
      warnings.push(
        `Skipped proxy chain "${chain.name}" (${chain.id}): missing hop node "${missingHopId}".`,
      );
      continue;
    }

    const compat = validateProxyChainCompatibility(resolvedHops);
    if (!compat.valid) {
      warnings.push(
        `Skipped incompatible proxy chain "${chain.name}" (${chain.id}): ${compat.reason ?? 'incompatible hop protocols'}`,
      );
      continue;
    }

    const firstHop = resolvedHops[0]!;
    let previousHopProxyName = nodeProxyNameById.get(firstHop.id)!;

    for (let k = 1; k < resolvedHops.length; k++) {
      const hopNode = resolvedHops[k]!;
      const isFinalExit = k === resolvedHops.length - 1;
      const desiredHopName = isFinalExit
        ? `chain-${chain.id}-exit`
        : `chain-${chain.id}-hop-${k}`;
      const hopProxyName = allocateUniqueProxyName(
        desiredHopName,
        `${chain.id.slice(0, 6)}-${k}`,
        usedProxyNames,
      );
      proxies.push(
        buildMihomoProxyObject(hopNode, hopProxyName, previousHopProxyName),
      );
      previousHopProxyName = hopProxyName;
    }

    chainExitProxyNameById.set(chain.id, previousHopProxyName);
  }

  const defaultListenAddress = params.listenAddress?.trim() || '127.0.0.1';
  const usedListenerNames = new Set<string>();
  const usedMixedPorts = new Set<number>();
  const usedDnsPorts = new Set<number>();
  const listeners: Array<Record<string, unknown>> = [];
  const failoverProxyGroups: Array<Record<string, unknown>> = [];
  const activeTargetSet = new Set<string>();
  const activeTargetNames: string[] = [];
  let needsDnsHijackOutbound = false;

  for (let i = 0; i < params.profileBindings.length; i++) {
    const pb = params.profileBindings[i]!;
    const { profileId, binding, listenAddress } = pb;
    const effectiveListenAddress = listenAddress?.trim() || defaultListenAddress;

    if (
      !Number.isInteger(binding.dedicatedMixedPort) ||
      binding.dedicatedMixedPort < 1024 ||
      binding.dedicatedMixedPort > 65535
    ) {
      throw new Error(
        `Invalid dedicatedMixedPort ${String(binding.dedicatedMixedPort)} for profile "${profileId}".`,
      );
    }
    if (usedMixedPorts.has(binding.dedicatedMixedPort)) {
      throw new Error(
        `Duplicate dedicatedMixedPort ${binding.dedicatedMixedPort} across profile bindings.`,
      );
    }

    if (
      !Number.isInteger(binding.dedicatedDnsPort) ||
      binding.dedicatedDnsPort < 1 ||
      binding.dedicatedDnsPort > 65535
    ) {
      throw new Error(
        `Invalid dedicatedDnsPort ${String(binding.dedicatedDnsPort)} for profile "${profileId}".`,
      );
    }
    if (usedDnsPorts.has(binding.dedicatedDnsPort)) {
      throw new Error(
        `Duplicate dedicatedDnsPort ${binding.dedicatedDnsPort} across profile bindings.`,
      );
    }
    if (
      binding.dedicatedMixedPort === binding.dedicatedDnsPort ||
      usedMixedPorts.has(binding.dedicatedDnsPort) ||
      usedDnsPorts.has(binding.dedicatedMixedPort)
    ) {
      throw new Error(
        `Port collision between dedicatedMixedPort and dedicatedDnsPort for profile "${profileId}".`,
      );
    }

    usedMixedPorts.add(binding.dedicatedMixedPort);
    usedDnsPorts.add(binding.dedicatedDnsPort);

    const sanitizedId = profileId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 8) || `p${i + 1}`;
    const baseListenerName = `listener-${sanitizedId}`;
    const listenerName = usedListenerNames.has(baseListenerName)
      ? `${baseListenerName}-${i + 1}`
      : baseListenerName;
    usedListenerNames.add(listenerName);

    const baseDnsListenerName = `dns-${sanitizedId}`;
    const dnsListenerName = usedListenerNames.has(baseDnsListenerName)
      ? `${baseDnsListenerName}-${i + 1}`
      : baseDnsListenerName;
    usedListenerNames.add(dnsListenerName);

    let resolvedTarget = 'REJECT';
    if (binding.targetId) {
      if (binding.mode === 'chain') {
        const exitName = chainExitProxyNameById.get(binding.targetId);
        if (exitName) {
          resolvedTarget = exitName;
        }
      } else {
        const proxyName = nodeProxyNameById.get(binding.targetId);
        const targetNode = nodeById.get(binding.targetId);
        if (proxyName && targetNode) {
          resolvedTarget = proxyName;

          const effectiveEnableFailover =
            pb.enableSameTzFailover ?? binding.enableSameTzFailover ?? false;
          const candidateNodeIds = pb.standbyNodeIds ?? binding.standbyNodeIds ?? [];

          if (effectiveEnableFailover && candidateNodeIds.length > 0) {
            const primaryCountryCode =
              pb.primaryVerifiedCountryCode !== undefined
                ? pb.primaryVerifiedCountryCode
                : (targetNode.verifiedCountryCode ?? null);
            const primaryTimezone =
              pb.primaryVerifiedTimezone !== undefined
                ? pb.primaryVerifiedTimezone
                : (targetNode.verifiedTimezone ?? null);

            const standbySelection = selectSafeSameTzStandbyNodes({
              primaryNodeId: targetNode.id,
              primaryCountryCode,
              primaryTimezone,
              candidateNodeIds,
              nodesById: nodeById,
            });

            for (const rej of standbySelection.rejected) {
              warnings.push(
                `Rejected standby node "${rej.nodeId}" for profile "${profileId}": ${rej.reason}.`,
              );
            }

            const acceptedStandbyProxyNames = standbySelection.acceptedNodes
              .map((n) => nodeProxyNameById.get(n.id))
              .filter((name): name is string => typeof name === 'string' && name.length > 0);

            if (acceptedStandbyProxyNames.length > 0) {
              const safeFailoverId =
                profileId.replace(/[^a-zA-Z0-9_-]/g, '') || sanitizedId;
              const failoverGroupName = allocateUniqueProxyName(
                `fg-${safeFailoverId}`,
                sanitizedId,
                usedProxyNames,
                { allowFailoverGroupPrefix: true },
              );
              failoverProxyGroups.push({
                name: failoverGroupName,
                type: 'fallback',
                proxies: [proxyName, ...acceptedStandbyProxyNames],
                url: 'https://cp.cloudflare.com/generate_204',
                interval: 60,
                lazy: false,
              });
              resolvedTarget = failoverGroupName;
            }
          }
        }
      }
    }

    // Enforce fail-closed: listener proxy must NEVER be DIRECT
    if (resolvedTarget.toUpperCase() === 'DIRECT') {
      resolvedTarget = 'REJECT';
    }

    let dnsListenerProxy = 'REJECT';
    if (resolvedTarget !== 'REJECT') {
      if (!activeTargetSet.has(resolvedTarget)) {
        activeTargetSet.add(resolvedTarget);
        activeTargetNames.push(resolvedTarget);
      }
      // Always hijack every active profile's DNS listener into Mihomo's encrypted DoH resolver
      needsDnsHijackOutbound = true;
      dnsListenerProxy = '__dns-hijack__';
    }

    listeners.push({
      name: listenerName,
      type: 'mixed',
      port: binding.dedicatedMixedPort,
      listen: effectiveListenAddress,
      udp: true,
      proxy: resolvedTarget,
    });

    listeners.push({
      name: dnsListenerName,
      type: 'tunnel',
      port: binding.dedicatedDnsPort,
      listen: effectiveListenAddress,
      network: ['tcp', 'udp'],
      target: '1.1.1.1:53',
      proxy: dnsListenerProxy,
    });
  }

  if (needsDnsHijackOutbound) {
    proxies.push({
      name: '__dns-hijack__',
      type: 'dns',
    });
  }

  const hasActiveProxyEgress = activeTargetNames.length > 0;
  const proxyGroups: Array<Record<string, unknown>> = [
    ...failoverProxyGroups,
    ...(activeTargetNames.length >= 2
      ? [
          {
            name: '__dns-egress__',
            type: 'fallback',
            proxies: activeTargetNames,
            url: 'https://cp.cloudflare.com/generate_204',
            interval: 300,
          },
        ]
      : []),
  ];

  const dnsEgressTarget =
    activeTargetNames.length >= 2
      ? '__dns-egress__'
      : activeTargetNames.length === 1
        ? activeTargetNames[0]!
        : null;

  const dnsNameservers =
    dnsEgressTarget !== null
      ? [
          `https://1.1.1.1/dns-query#${dnsEgressTarget}`,
          `https://8.8.8.8/dns-query#${dnsEgressTarget}`,
        ]
      : ['127.0.0.1'];

  const configObject: Record<string, unknown> = {
    'allow-lan': false,
    'bind-address': defaultListenAddress,
    ipv6: false,
    mode: 'rule',
    'log-level': 'warning',
    'unified-delay': true,
    'tcp-concurrent': false,
    ...(params.controlPort !== undefined
      ? { 'external-controller': formatListenHostPort('127.0.0.1', params.controlPort) }
      : {}),
    ...(params.secret !== undefined ? { secret: params.secret } : {}),
    dns: {
      enable: hasActiveProxyEgress,
      ipv6: false,
      'enhanced-mode': 'fake-ip',
      'fake-ip-range': '198.18.0.1/16',
      'use-hosts': false,
      'use-system-hosts': false,
      'respect-rules': true,
      'fallback-filter': { geoip: false },
      'default-nameserver': hasActiveProxyEgress
        ? ['1.1.1.1', '8.8.8.8', '9.9.9.9']
        : ['127.0.0.1'],
      ...(hasActiveProxyEgress
        ? {
            'proxy-server-nameserver': [
              'https://1.1.1.1/dns-query',
              'https://8.8.8.8/dns-query',
              'https://9.9.9.9/dns-query',
              'tls://1.1.1.1:853',
            ],
          }
        : {}),
      nameserver: dnsNameservers,
    },
    proxies,
    ...(proxyGroups.length > 0 ? { 'proxy-groups': proxyGroups } : {}),
    listeners,
    rules: ['DST-PORT,53,REJECT', 'MATCH,REJECT'],
  };

  const yaml = YAML.stringify(configObject);
  return { yaml, configObject, warnings };
}
