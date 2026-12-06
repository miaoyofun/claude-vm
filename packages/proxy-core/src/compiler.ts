import YAML from 'yaml';
import {
  computeProfileSubnetSlot,
  type ProxyBinding,
  type ProxyChain,
  type ProxyNode,
} from '@claudedeck/shared';

export interface CompileMihomoParams {
  nodes: readonly ProxyNode[];
  chains: readonly ProxyChain[];
  profileBindings: ReadonlyArray<{
    profileId: string;
    binding: ProxyBinding;
    listenAddress?: string;
  }>;
  listenAddress?: string;
  controlPort?: number;
  secret?: string;
}

export type CompileMihomoConfigParams = CompileMihomoParams;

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
): string {
  const trimmed = desiredName.trim() || `proxy-${fallbackSuffix}`;
  const safeBase = RESERVED_MIHOMO_OUTBOUNDS.has(trimmed.toLowerCase())
    ? `node-${fallbackSuffix}`
    : trimmed;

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

  if (entry.udp === undefined && node.protocol !== 'http' && node.protocol !== 'ssh') {
    entry.udp = true;
  }

  if (dialerProxy) {
    entry['dialer-proxy'] = dialerProxy;
  }

  return entry;
}

export function compileMihomoConfig(params: CompileMihomoParams): {
  yaml: string;
  configObject: Record<string, unknown>;
} {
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
      continue;
    }
    const resolvedHops: ProxyNode[] = [];
    let missingHop = false;
    for (const hopId of chain.hopNodeIds) {
      const hopNode = nodeById.get(hopId);
      if (!hopNode) {
        missingHop = true;
        break;
      }
      resolvedHops.push(hopNode);
    }
    if (missingHop) {
      // Fail closed: never build a partial chain if any hop is missing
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

  for (let i = 0; i < params.profileBindings.length; i++) {
    const { profileId, binding, listenAddress } = params.profileBindings[i]!;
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
        resolvedTarget = chainExitProxyNameById.get(binding.targetId) ?? 'REJECT';
      } else {
        resolvedTarget = nodeProxyNameById.get(binding.targetId) ?? 'REJECT';
      }
    }

    // Enforce fail-closed: listener proxy must NEVER be DIRECT
    if (resolvedTarget.toUpperCase() === 'DIRECT') {
      resolvedTarget = 'REJECT';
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
      proxy: resolvedTarget,
    });
  }

  const hasActiveBindings = params.profileBindings.length > 0;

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
      enable: hasActiveBindings,
      ipv6: false,
      'enhanced-mode': 'fake-ip',
      'fake-ip-range': '198.18.0.1/16',
      'use-hosts': false,
      'use-system-hosts': false,
      'respect-rules': true,
      'proxy-server-nameserver': [
        'https://1.1.1.1/dns-query',
        'https://8.8.8.8/dns-query',
        'system',
      ],
      nameserver: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    proxies,
    listeners,
    rules: ['MATCH,REJECT'],
  };

  const yaml = YAML.stringify(configObject);
  return { yaml, configObject };
}
