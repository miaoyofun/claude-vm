import type { ProxyNode } from '@claudedeck/shared';

const MAX_OUTBOUND_SECRET_DEPTH = 12;

export const SENSITIVE_OUTBOUND_KEYS = [
  'password',
  'uuid',
  'private-key',
  'private_key',
  'private-key-passphrase',
  'privateKeyPem',
  'obfs-password',
  'auth',
  'auth-str',
  'auth_str',
  'psk',
  'pre-shared-key',
  'preshared-key',
  'username',
  'user',
  'sec-websocket-protocol',
  'token',
  'plugin-raw',
  'secret',
  'passphrase',
  'authorization',
  'proxy-authorization',
  'cookie',
  'api-key',
  'apikey',
  'x-api-key',
  'short-id',
] as const;

const QUERY_STRING_SECRET_PATH_REGEX =
  /[?&](?:token|auth|key|password|secret|uuid|passphrase|credential)=/i;

const SENSITIVE_OUTBOUND_KEY_LOWER_SET = new Set<string>(
  SENSITIVE_OUTBOUND_KEYS.map((key) => key.toLowerCase()),
);

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isSensitiveOutboundKey(key: string, depth = 0): boolean {
  const lower = key.trim().toLowerCase();
  if (SENSITIVE_OUTBOUND_KEY_LOWER_SET.has(lower)) {
    return true;
  }
  if (depth >= 1 && lower === 'key') {
    return true;
  }
  return (
    lower.includes('password') ||
    lower.includes('passphrase') ||
    lower.includes('private-key') ||
    lower.includes('private_key') ||
    lower.includes('privatekey') ||
    lower.includes('preshared') ||
    lower.includes('pre-shared') ||
    lower.includes('api-key') ||
    lower.includes('api_key') ||
    lower.includes('apikey') ||
    lower === 'x-api-key' ||
    lower === 'short_id' ||
    lower === 'auth' ||
    lower.startsWith('auth_') ||
    lower.startsWith('auth-') ||
    lower.endsWith('-auth') ||
    lower.endsWith('_auth') ||
    lower === 'secret' ||
    lower.endsWith('-secret') ||
    lower.endsWith('_secret') ||
    lower === 'token' ||
    lower.endsWith('-token') ||
    lower.endsWith('_token')
  );
}

function isSensitiveTransportPathValue(key: string, value: unknown): boolean {
  if (key.trim().toLowerCase() !== 'path') {
    return false;
  }
  if (typeof value === 'string') {
    return QUERY_STRING_SECRET_PATH_REGEX.test(value);
  }
  if (Array.isArray(value)) {
    return value.some(
      (item) => typeof item === 'string' && QUERY_STRING_SECRET_PATH_REGEX.test(item),
    );
  }
  return false;
}

function cloneSafeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => cloneSafeValue(item));
  }
  if (isPlainRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) {
        continue;
      }
      out[k] = cloneSafeValue(v);
    }
    return out;
  }
  return structuredClone(value);
}

function hasNonEmptySecretValue(value: unknown): boolean {
  if (value === undefined || value === null || value === '') {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (isPlainRecord(value)) {
    return Object.keys(value).length > 0;
  }
  return true;
}

function extractArraySecrets(
  arr: unknown[],
  depth: number,
): {
  sanitizedArray: unknown[];
  secretArray: unknown[];
  hasSecrets: boolean;
  hasSanitizedValues: boolean;
} {
  if (depth >= MAX_OUTBOUND_SECRET_DEPTH) {
    if (arr.length === 0) {
      return {
        sanitizedArray: [],
        secretArray: [],
        hasSecrets: false,
        hasSanitizedValues: false,
      };
    }
    return {
      sanitizedArray: [],
      secretArray: cloneSafeValue(arr) as unknown[],
      hasSecrets: true,
      hasSanitizedValues: false,
    };
  }

  const sanitizedArray: unknown[] = [];
  const secretArray: unknown[] = [];
  let hasSecrets = false;
  let hasSanitizedValues = false;

  for (const item of arr) {
    if (isPlainRecord(item)) {
      const child = extractAndStripNodeSecrets(item, depth + 1);
      sanitizedArray.push(child.sanitizedOutbound);
      hasSanitizedValues = true;
      if (Object.keys(child.secretPayload).length > 0) {
        hasSecrets = true;
        secretArray.push(child.secretPayload);
      } else {
        secretArray.push(null);
      }
      continue;
    }

    if (Array.isArray(item)) {
      const child = extractArraySecrets(item, depth + 1);
      if (depth + 1 >= MAX_OUTBOUND_SECRET_DEPTH && item.length > 0) {
        sanitizedArray.push([]);
        secretArray.push(child.secretArray);
        hasSecrets = true;
        hasSanitizedValues = true;
      } else {
        sanitizedArray.push(child.sanitizedArray);
        hasSanitizedValues = true;
        if (child.hasSecrets) {
          hasSecrets = true;
          secretArray.push(child.secretArray);
        } else {
          secretArray.push(null);
        }
      }
      continue;
    }

    sanitizedArray.push(cloneSafeValue(item));
    hasSanitizedValues = true;
    secretArray.push(null);
  }

  return { sanitizedArray, secretArray, hasSecrets, hasSanitizedValues };
}

export function extractAndStripNodeSecrets(
  outboundConfig: Record<string, unknown>,
  depth = 0,
): {
  sanitizedOutbound: Record<string, unknown>;
  secretPayload: Record<string, unknown>;
} {
  // Fail closed beyond MAX_OUTBOUND_SECRET_DEPTH: move deep subtrees into secretPayload
  // instead of leaving uninspected keys in sanitizedOutbound / state.json.
  if (depth >= MAX_OUTBOUND_SECRET_DEPTH) {
    const secretPayload: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(outboundConfig)) {
      if (FORBIDDEN_PROTO_KEYS.has(key) || value === undefined) {
        continue;
      }
      secretPayload[key] = cloneSafeValue(value);
    }
    return { sanitizedOutbound: {}, secretPayload };
  }

  const sanitizedOutbound: Record<string, unknown> = {};
  const secretPayload: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(outboundConfig)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      continue;
    }

    if (isSensitiveOutboundKey(key, depth)) {
      if (hasNonEmptySecretValue(value)) {
        secretPayload[key] = cloneSafeValue(value);
      } else if (value === '' || Array.isArray(value) || isPlainRecord(value)) {
        sanitizedOutbound[key] = cloneSafeValue(value);
      }
      continue;
    }

    if (isSensitiveTransportPathValue(key, value)) {
      secretPayload[key] = cloneSafeValue(value);
      continue;
    }

    if (isPlainRecord(value)) {
      const origKeys = Object.keys(value);
      const child = extractAndStripNodeSecrets(value, depth + 1);
      if (Object.keys(child.secretPayload).length > 0) {
        secretPayload[key] = child.secretPayload;
      }
      if (origKeys.length === 0 || Object.keys(child.sanitizedOutbound).length > 0) {
        sanitizedOutbound[key] = child.sanitizedOutbound;
      }
      continue;
    }

    if (Array.isArray(value)) {
      const child = extractArraySecrets(value, depth + 1);
      if (child.hasSecrets) {
        secretPayload[key] = child.secretArray;
      }
      if (value.length === 0 || child.hasSanitizedValues) {
        sanitizedOutbound[key] = child.sanitizedArray;
      }
      continue;
    }

    sanitizedOutbound[key] = cloneSafeValue(value);
  }

  return { sanitizedOutbound, secretPayload };
}

function deepMergeOutboundArrays(base: unknown[], patch: unknown[], depth: number): unknown[] {
  const maxLen = Math.max(base.length, patch.length);
  const merged: unknown[] = [];

  for (let i = 0; i < maxLen; i += 1) {
    const baseElem = i < base.length ? base[i] : undefined;
    const patchElem = i < patch.length ? patch[i] : undefined;

    if (patchElem === undefined || patchElem === null) {
      if (baseElem !== undefined) {
        merged.push(cloneSafeValue(baseElem));
      }
    } else if (
      depth < MAX_OUTBOUND_SECRET_DEPTH &&
      isPlainRecord(baseElem) &&
      isPlainRecord(patchElem)
    ) {
      merged.push(deepMergeOutboundRecords(baseElem, patchElem, depth + 1));
    } else if (
      depth < MAX_OUTBOUND_SECRET_DEPTH &&
      Array.isArray(baseElem) &&
      Array.isArray(patchElem)
    ) {
      merged.push(deepMergeOutboundArrays(baseElem, patchElem, depth + 1));
    } else {
      merged.push(cloneSafeValue(patchElem));
    }
  }

  return merged;
}

export function deepMergeOutboundRecords(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  const merged: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(base)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      continue;
    }
    merged[key] = cloneSafeValue(value);
  }

  for (const [key, value] of Object.entries(patch)) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || value === undefined || value === null) {
      continue;
    }
    const existing = merged[key];
    if (depth < MAX_OUTBOUND_SECRET_DEPTH && isPlainRecord(existing) && isPlainRecord(value)) {
      merged[key] = deepMergeOutboundRecords(existing, value, depth + 1);
    } else if (depth < MAX_OUTBOUND_SECRET_DEPTH && Array.isArray(existing) && Array.isArray(value)) {
      merged[key] = deepMergeOutboundArrays(existing, value, depth + 1);
    } else {
      merged[key] = cloneSafeValue(value);
    }
  }
  return merged;
}

export interface RehydrateProxyNodeOptions {
  strict?: boolean;
}

export function rehydrateProxyNode(
  node: ProxyNode,
  getSecret: (secretRefId: string) => string | null,
  options?: RehydrateProxyNodeOptions,
): ProxyNode {
  if (!node.secretRefId) {
    return node;
  }
  const strict = options?.strict === true;
  let rawSecret: string | null;
  try {
    rawSecret = getSecret(node.secretRefId);
  } catch {
    if (strict) {
      throw new Error(
        `Proxy credentials for node "${node.name}" could not be decrypted from SecretVault; re-import the proxy node.`,
      );
    }
    return node;
  }
  if (!rawSecret) {
    if (strict) {
      throw new Error(
        `Proxy credentials for node "${node.name}" could not be decrypted from SecretVault; re-import the proxy node.`,
      );
    }
    return node;
  }
  try {
    const parsed = JSON.parse(rawSecret) as unknown;
    if (isPlainRecord(parsed)) {
      const mergedOutbound = deepMergeOutboundRecords(node.outboundConfig, parsed);
      return {
        ...node,
        outboundConfig: mergedOutbound,
      };
    }
  } catch {
    // Handled below based on strict mode
  }
  if (strict) {
    throw new Error(
      `Proxy credentials for node "${node.name}" could not be decrypted from SecretVault; re-import the proxy node.`,
    );
  }
  return node;
}
