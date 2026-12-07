import {
  ProxyNodeSchema,
  SubscriptionQuotaInfoSchema,
  buildAutoProxyDedupKey,
  type ProxyNode,
  type SubscriptionQuotaInfo,
} from '@claudedeck/shared';

const MAX_VALID_DATE_EPOCH_MS = 8_640_000_000_000_000;
const EPOCH_MS_THRESHOLD = 100_000_000_000;

export interface ReconcileRefreshedSourceNodesParams {
  sourceId: string;
  existingSourceNodes: readonly ProxyNode[];
  incomingParsedNodes: readonly ProxyNode[];
}

export interface ReconcileRefreshedSourceNodesResult {
  mergedNodes: ProxyNode[];
  addedCount: number;
  updatedCount: number;
  removedCount: number;
  remappedSlotCount: number;
}

/**
 * Parses standard Clash / SIP008 `Subscription-Userinfo` HTTP response headers, e.g.:
 * `upload=1234; download=5678; total=107374182400; expire=1798761600`
 *
 * - Case-insensitive keys (`upload`, `download`, `total`, `expire`)
 * - Safely ignores unknown/extra tokens and malformed values
 * - Accepts `expire` in either Unix seconds or milliseconds (`<= 0` treated as no expiry)
 * - Returns `null` when no valid numeric quota/expiry field is present
 */
export function parseSubscriptionUserinfoHeader(
  headerValue: string | null | undefined,
): SubscriptionQuotaInfo | null {
  if (typeof headerValue !== 'string') {
    return null;
  }
  const stripped = headerValue.replace(/^\s*subscription-userinfo\s*:\s*/i, '').trim();
  if (!stripped) {
    return null;
  }

  let uploadBytes: number | null = null;
  let downloadBytes: number | null = null;
  let totalBytes: number | null = null;
  let expireAt: string | null = null;

  const tokens = stripped.split(/[;,]+/);
  for (const rawToken of tokens) {
    const token = rawToken.trim();
    if (!token) continue;
    const eqIndex = token.indexOf('=');
    if (eqIndex <= 0) continue;

    const key = token.slice(0, eqIndex).trim().toLowerCase();
    const rawValue = token
      .slice(eqIndex + 1)
      .trim()
      .replace(/^['"]|['"]$/g, '')
      .trim();

    if (!rawValue || !/^\d+(?:\.\d+)?$/.test(rawValue)) {
      continue;
    }
    const numeric = Number(rawValue);
    if (!Number.isFinite(numeric) || numeric < 0) {
      continue;
    }

    if (key === 'upload') {
      uploadBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(numeric));
    } else if (key === 'download') {
      downloadBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(numeric));
    } else if (key === 'total') {
      totalBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(numeric));
    } else if (key === 'expire') {
      if (numeric > 0) {
        const epochMs =
          numeric >= EPOCH_MS_THRESHOLD ? Math.trunc(numeric) : Math.trunc(numeric * 1000);
        if (epochMs > 0 && epochMs <= MAX_VALID_DATE_EPOCH_MS) {
          const dt = new Date(epochMs);
          if (!Number.isNaN(dt.getTime())) {
            expireAt = dt.toISOString();
          }
        }
      }
    }
  }

  if (
    uploadBytes === null &&
    downloadBytes === null &&
    totalBytes === null &&
    expireAt === null
  ) {
    return null;
  }

  return SubscriptionQuotaInfoSchema.parse({
    uploadBytes,
    downloadBytes,
    totalBytes,
    expireAt,
  });
}

function normalizeServerHost(server: string): string {
  return server.trim().replace(/^\[|\]$/g, '').toLowerCase();
}

function computeEndpointIdentity(node: Pick<ProxyNode, 'protocol' | 'server' | 'port'>): string {
  return `${node.protocol}|${normalizeServerHost(node.server)}|${node.port}`;
}

function computeNodeDedupKey(node: ProxyNode): string {
  if (typeof node.dedupKey === 'string' && node.dedupKey.trim().length > 0) {
    return node.dedupKey.trim();
  }
  return buildAutoProxyDedupKey({
    protocol: node.protocol,
    tls: node.tls,
    server: node.server,
    port: node.port,
    sni: node.sni,
    outboundConfig: node.outboundConfig,
  });
}

function normalizeSlotName(name: string): string {
  return name.trim().replace(/\s+/g, ' ');
}

function buildPass1MergedNode(
  sourceId: string,
  existing: ProxyNode,
  incoming: ProxyNode,
): ProxyNode {
  const sameEndpoint = computeEndpointIdentity(existing) === computeEndpointIdentity(incoming);
  return ProxyNodeSchema.parse({
    ...incoming,
    id: existing.id,
    sourceId,
    dedupKey: computeNodeDedupKey(incoming),
    secretRefId: incoming.secretRefId ?? existing.secretRefId ?? null,
    latencyMs: sameEndpoint ? (existing.latencyMs ?? null) : null,
    lastError: sameEndpoint ? (existing.lastError ?? null) : null,
    verifiedExitIp: sameEndpoint ? (existing.verifiedExitIp ?? null) : null,
    verifiedCountryCode: sameEndpoint ? (existing.verifiedCountryCode ?? null) : null,
    verifiedTimezone: sameEndpoint ? (existing.verifiedTimezone ?? null) : null,
  });
}

/**
 * Non-destructively reconciles refreshed subscription nodes against existing source nodes:
 * - **Pass 1 (Exact `dedupKey` or `protocol + server + port`)**: Preserves `existing.id`,
 *   `secretRefId`, `latencyMs`, and `verifiedExitIp`/`verifiedCountryCode`/`verifiedTimezone`
 *   (verified egress metadata is kept strictly when `protocol`, `server`, and `port` are unchanged).
 * - **Pass 2 (Unambiguous `(sourceId, trimmedName)` slot preservation)**: When a provider rotates
 *   the hostname or port of a uniquely named slot (e.g. `"US-LosAngeles-01"`), preserves
 *   `existing.id` so bound profiles do NOT lose `targetId`, while resetting `latencyMs` and
 *   all `verified*` fields to `null` to force fresh egress verification before launch.
 */
export function reconcileRefreshedSourceNodes(
  params: ReconcileRefreshedSourceNodesParams,
): ReconcileRefreshedSourceNodesResult {
  const { sourceId, incomingParsedNodes } = params;
  const scopedExisting = params.existingSourceNodes.filter((n) => n.sourceId === sourceId);

  const claimedExistingIds = new Set<string>();
  const resolvedByIndex = new Array<ProxyNode | undefined>(incomingParsedNodes.length);

  let addedCount = 0;
  let updatedCount = 0;
  let remappedSlotCount = 0;

  // Pass 1A: Exact dedupKey match
  for (let i = 0; i < incomingParsedNodes.length; i += 1) {
    const incoming = incomingParsedNodes[i]!;
    const incomingDedup = computeNodeDedupKey(incoming);
    const incomingNormName = normalizeSlotName(incoming.name);

    const candidates = scopedExisting.filter(
      (ex) => !claimedExistingIds.has(ex.id) && computeNodeDedupKey(ex) === incomingDedup,
    );
    if (candidates.length === 0) {
      continue;
    }
    const matched =
      candidates.find((ex) => normalizeSlotName(ex.name) === incomingNormName) ??
      candidates[0]!;

    claimedExistingIds.add(matched.id);
    resolvedByIndex[i] = buildPass1MergedNode(sourceId, matched, incoming);
    updatedCount += 1;
  }

  // Pass 1B: Exact protocol + server + port match (handles stripped credentials in stored state or password rotation on same host:port)
  for (let i = 0; i < incomingParsedNodes.length; i += 1) {
    if (resolvedByIndex[i] !== undefined) {
      continue;
    }
    const incoming = incomingParsedNodes[i]!;
    const incomingEndpoint = computeEndpointIdentity(incoming);
    const incomingNormName = normalizeSlotName(incoming.name);

    const candidates = scopedExisting.filter(
      (ex) =>
        !claimedExistingIds.has(ex.id) && computeEndpointIdentity(ex) === incomingEndpoint,
    );
    if (candidates.length === 0) {
      continue;
    }
    const sameNameCandidate = candidates.find(
      (ex) => normalizeSlotName(ex.name) === incomingNormName,
    );
    const matched =
      sameNameCandidate ?? (candidates.length === 1 ? candidates[0] : undefined);
    if (!matched) {
      continue;
    }

    claimedExistingIds.add(matched.id);
    resolvedByIndex[i] = buildPass1MergedNode(sourceId, matched, incoming);
    updatedCount += 1;
  }

  // Pass 2: Unambiguous (sourceId, normalizedName) slot preservation when server/port rotated
  const unclaimedExistingByName = new Map<string, ProxyNode[]>();
  for (const ex of scopedExisting) {
    if (claimedExistingIds.has(ex.id)) continue;
    const normName = normalizeSlotName(ex.name);
    if (!normName) continue;
    const list = unclaimedExistingByName.get(normName);
    if (list) {
      list.push(ex);
    } else {
      unclaimedExistingByName.set(normName, [ex]);
    }
  }

  const unmatchedIncomingIndicesByName = new Map<string, number[]>();
  for (let i = 0; i < incomingParsedNodes.length; i += 1) {
    if (resolvedByIndex[i] !== undefined) continue;
    const normName = normalizeSlotName(incomingParsedNodes[i]!.name);
    if (!normName) continue;
    const list = unmatchedIncomingIndicesByName.get(normName);
    if (list) {
      list.push(i);
    } else {
      unmatchedIncomingIndicesByName.set(normName, [i]);
    }
  }

  for (const [normName, incIndices] of unmatchedIncomingIndicesByName.entries()) {
    if (incIndices.length !== 1) continue;
    const exCandidates = unclaimedExistingByName.get(normName);
    if (!exCandidates || exCandidates.length !== 1) continue;

    const idx = incIndices[0]!;
    const incoming = incomingParsedNodes[idx]!;
    const existingSlot = exCandidates[0]!;

    claimedExistingIds.add(existingSlot.id);
    resolvedByIndex[idx] = ProxyNodeSchema.parse({
      ...incoming,
      id: existingSlot.id,
      sourceId,
      dedupKey: computeNodeDedupKey(incoming),
      secretRefId: incoming.secretRefId ?? existingSlot.secretRefId ?? null,
      latencyMs: null,
      lastError: null,
      verifiedExitIp: null,
      verifiedCountryCode: null,
      verifiedTimezone: null,
    });
    remappedSlotCount += 1;
  }

  // Pass 3: Remaining unmatched incoming nodes are genuinely new additions
  const usedIds = new Set<string>();
  for (const resolved of resolvedByIndex) {
    if (resolved) {
      usedIds.add(resolved.id);
    }
  }

  const mergedNodes: ProxyNode[] = [];
  for (let i = 0; i < incomingParsedNodes.length; i += 1) {
    const existingResolved = resolvedByIndex[i];
    if (existingResolved !== undefined) {
      mergedNodes.push(existingResolved);
      continue;
    }

    const incoming = incomingParsedNodes[i]!;
    let nextId = incoming.id;
    let suffix = 2;
    while (usedIds.has(nextId)) {
      nextId = `${incoming.id}-${suffix}`;
      suffix += 1;
    }
    usedIds.add(nextId);

    mergedNodes.push(
      ProxyNodeSchema.parse({
        ...incoming,
        id: nextId,
        sourceId,
        dedupKey: computeNodeDedupKey(incoming),
        secretRefId: incoming.secretRefId ?? null,
        latencyMs: incoming.latencyMs ?? null,
        lastError: incoming.lastError ?? null,
        verifiedExitIp: incoming.verifiedExitIp ?? null,
        verifiedCountryCode: incoming.verifiedCountryCode ?? null,
        verifiedTimezone: incoming.verifiedTimezone ?? null,
      }),
    );
    addedCount += 1;
  }

  const removedCount = scopedExisting.filter((ex) => !claimedExistingIds.has(ex.id)).length;

  return {
    mergedNodes,
    addedCount,
    updatedCount,
    removedCount,
    remappedSlotCount,
  };
}
