import { describe, expect, it } from 'vitest';
import type { ProxyNode } from '@claudedeck/shared';
import {
  SENSITIVE_OUTBOUND_KEYS,
  deepMergeOutboundRecords,
  extractAndStripNodeSecrets,
  rehydrateProxyNode,
} from './proxy-secrets.js';

function makeProxyNode(overrides: Partial<ProxyNode> = {}): ProxyNode {
  return {
    id: 'node-sec-1',
    name: 'Reality-Edge',
    sourceId: 'src-1',
    protocol: 'vless',
    server: 'reality.example.net',
    port: 443,
    tls: true,
    skipCertVerify: false,
    transport: 'tcp',
    outboundConfig: {
      type: 'vless',
      server: 'reality.example.net',
      port: 443,
      'reality-opts': {
        'public-key': 'pub-key-visible-ok',
      },
    },
    secretRefId: 'sec_node_1',
    latencyMs: null,
    lastError: null,
    ...overrides,
  };
}

describe('proxy-secrets isolation & rehydration', () => {
  it('includes short-id in SENSITIVE_OUTBOUND_KEYS and strips/rehydrates Reality short-id cleanly', () => {
    expect(SENSITIVE_OUTBOUND_KEYS).toContain('short-id');

    const outbound: Record<string, unknown> = {
      type: 'vless',
      server: 'reality.example.net',
      port: 443,
      uuid: '11111111-2222-4333-8444-555555555555',
      'reality-opts': {
        'public-key': 'public-key-stays-in-sanitized',
        'short-id': 'deadbeef01234567',
      },
    };

    const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(outbound);
    expect(JSON.stringify(sanitizedOutbound)).not.toContain('deadbeef01234567');
    expect(JSON.stringify(sanitizedOutbound)).not.toContain('11111111-2222-4333-8444-555555555555');
    expect(sanitizedOutbound['reality-opts']).toEqual({
      'public-key': 'public-key-stays-in-sanitized',
    });
    expect(secretPayload).toEqual({
      uuid: '11111111-2222-4333-8444-555555555555',
      'reality-opts': {
        'short-id': 'deadbeef01234567',
      },
    });

    const node = makeProxyNode({ outboundConfig: sanitizedOutbound });
    const rehydrated = rehydrateProxyNode(node, () => JSON.stringify(secretPayload));
    expect(rehydrated.outboundConfig).toEqual(outbound);
  });

  it('handles null, missing, non-object, and corrupt vault JSON safely in rehydrateProxyNode', () => {
    const node = makeProxyNode();

    expect(rehydrateProxyNode({ ...node, secretRefId: null }, () => '{"uuid":"x"}')).toEqual({
      ...node,
      secretRefId: null,
    });
    expect(rehydrateProxyNode(node, () => null)).toEqual(node);
    expect(rehydrateProxyNode(node, () => '')).toEqual(node);
    expect(rehydrateProxyNode(node, () => '{corrupt-json')).toEqual(node);
    expect(rehydrateProxyNode(node, () => 'null')).toEqual(node);
    expect(rehydrateProxyNode(node, () => '["array-not-record"]')).toEqual(node);
    expect(rehydrateProxyNode(node, () => '"plain-string"')).toEqual(node);
    expect(rehydrateProxyNode(node, () => '42')).toEqual(node);
    expect(
      rehydrateProxyNode(node, () => {
        throw new Error('OS keychain locked');
      }),
    ).toEqual(node);
  });

  it('fails closed in strict mode when secretRefId cannot be decrypted or parsed, while allowing null secretRefId', () => {
    const node = makeProxyNode({ name: 'Tokyo-VLESS-Edge' });

    expect(
      rehydrateProxyNode({ ...node, secretRefId: null }, () => null, { strict: true }),
    ).toEqual({
      ...node,
      secretRefId: null,
    });

    const validRehydrated = rehydrateProxyNode(
      node,
      () => JSON.stringify({ uuid: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee' }),
      { strict: true },
    );
    expect(validRehydrated.outboundConfig.uuid).toBe('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee');

    const badResolvers: Array<(id: string) => string | null> = [
      () => null,
      () => '',
      () => '{truncated-json',
      () => 'null',
      () => '["not-a-record"]',
      () => {
        throw new Error('safeStorage decryption failed');
      },
    ];

    for (const badGetSecret of badResolvers) {
      expect(() => rehydrateProxyNode(node, badGetSecret, { strict: true })).toThrow(
        'Proxy credentials for node "Tokyo-VLESS-Edge" could not be decrypted from SecretVault; re-import the proxy node.',
      );
    }
  });

  it('strips and rehydrates secrets inside nested [[{ password }]] arrays', () => {
    const outbound: Record<string, unknown> = {
      type: 'custom',
      server: 'multi.example.net',
      port: 443,
      matrix: [
        [
          {
            host: 'a.example.net',
            password: 'nested-array-secret-1',
            'short-id': 'abc12345',
          },
          {
            host: 'b.example.net',
          },
        ],
        [
          'plain-tag',
          {
            token: 'nested-array-token-2',
            headers: {
              Host: 'c.example.net',
              Authorization: 'Bearer deep-array-jwt',
            },
          },
        ],
      ],
    };

    const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(outbound);
    const sanitizedStr = JSON.stringify(sanitizedOutbound);
    expect(sanitizedStr).not.toContain('nested-array-secret-1');
    expect(sanitizedStr).not.toContain('abc12345');
    expect(sanitizedStr).not.toContain('nested-array-token-2');
    expect(sanitizedStr).not.toContain('deep-array-jwt');
    expect(sanitizedOutbound.matrix).toEqual([
      [{ host: 'a.example.net' }, { host: 'b.example.net' }],
      ['plain-tag', { headers: { Host: 'c.example.net' } }],
    ]);

    const rehydrated = deepMergeOutboundRecords(
      sanitizedOutbound,
      JSON.parse(JSON.stringify(secretPayload)) as Record<string, unknown>,
    );
    expect(rehydrated).toEqual(outbound);
  });

  it('fails closed at depth >= 12 for both nested records and nested arrays', () => {
    // 1. Nested records reaching depth >= 12
    let deepObj: Record<string, unknown> = {
      password: 'deep-obj-secret',
      benign: 'must-move-to-secret-at-depth-limit',
    };
    for (let i = 0; i < 12; i += 1) {
      deepObj = { [`level_${i}`]: deepObj };
    }
    const extractedObj = extractAndStripNodeSecrets({
      type: 'vless',
      deepObj,
    });
    expect(JSON.stringify(extractedObj.sanitizedOutbound)).not.toContain('deep-obj-secret');
    expect(JSON.stringify(extractedObj.sanitizedOutbound)).not.toContain(
      'must-move-to-secret-at-depth-limit',
    );
    expect(JSON.stringify(extractedObj.secretPayload)).toContain('deep-obj-secret');

    const restoredObj = deepMergeOutboundRecords(
      extractedObj.sanitizedOutbound,
      JSON.parse(JSON.stringify(extractedObj.secretPayload)) as Record<string, unknown>,
    );
    expect(restoredObj).toEqual({ type: 'vless', deepObj });

    // 2. Nested arrays reaching depth >= 12
    let deepArr: unknown = [{ password: 'deep-arr-secret', tag: 'hidden-at-limit' }];
    for (let i = 0; i < 12; i += 1) {
      deepArr = [deepArr];
    }
    const extractedArr = extractAndStripNodeSecrets({
      type: 'vless',
      deepArr,
    });
    expect(JSON.stringify(extractedArr.sanitizedOutbound)).not.toContain('deep-arr-secret');
    expect(JSON.stringify(extractedArr.sanitizedOutbound)).not.toContain('hidden-at-limit');
    expect(JSON.stringify(extractedArr.secretPayload)).toContain('deep-arr-secret');
  });

  it('strips prototype pollution keys (__proto__, constructor, prototype) during extraction and merge', () => {
    const hostileInput = JSON.parse(
      '{"type":"trojan","__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"nested":{"__proto__":{"pollutedNested":true},"password":"pw1","safe":"ok"},"list":[{"__proto__":{"pollutedArr":true},"token":"tok1","name":"n1"}]}',
    ) as Record<string, unknown>;

    const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(hostileInput);
    expect(Object.prototype.hasOwnProperty.call(sanitizedOutbound, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(sanitizedOutbound, 'constructor')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(sanitizedOutbound, 'prototype')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(secretPayload, '__proto__')).toBe(false);

    const hostileSecret = JSON.parse(
      '{"__proto__":{"pollutedMerge":true},"constructor":{"badMerge":true},"password":"pw2"}',
    ) as Record<string, unknown>;
    const merged = deepMergeOutboundRecords(sanitizedOutbound, hostileSecret);
    expect(Object.prototype.hasOwnProperty.call(merged, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(merged, 'constructor')).toBe(false);
    expect(merged.password).toBe('pw2');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).pollutedNested).toBeUndefined();
    expect(({} as Record<string, unknown>).pollutedArr).toBeUndefined();
    expect(({} as Record<string, unknown>).pollutedMerge).toBeUndefined();
  });

  it('strips auth_str, psk/pre-shared-key, username/user, sec-websocket-protocol, nested plugin-opts.key, and query-secret transport paths cleanly', () => {
    for (const k of [
      'auth_str',
      'psk',
      'pre-shared-key',
      'preshared-key',
      'username',
      'user',
      'sec-websocket-protocol',
    ]) {
      expect(SENSITIVE_OUTBOUND_KEYS).toContain(k);
    }

    const outbound: Record<string, unknown> = {
      type: 'hysteria2',
      server: 'hy2.example.net',
      port: 443,
      auth_str: 'hy-auth-secret-1',
      auth_payload: 'hy-auth-prefix-2',
      'auth-header': 'hy-auth-dash-3',
      psk: 'wireguard-psk-secret',
      'pre-shared-key': 'ss2022-psk-secret',
      'custom-preshared-val': 'custom-psk-secret',
      username: 'socks-user-secret',
      user: 'ssh-user-secret',
      'plugin-opts': {
        mode: 'tls',
        host: 'plugin.example.net',
        key: 'nested-plugin-secret-key',
      },
      'ws-opts': {
        path: '/tunnel?ed=2048&token=ws-query-secret-999',
        headers: {
          Host: 'ws.example.net',
          'Sec-WebSocket-Protocol': 'bearer-subproto-secret',
        },
      },
      'http-opts': {
        method: 'GET',
        path: ['/v1/stream?passphrase=http-path-secret', '/health'],
        headers: {
          'User-Agent': 'Mozilla/5.0',
        },
      },
      'grpc-opts': {
        'grpc-service-name': 'public-grpc-name',
      },
      benignWs: {
        path: '/ws?ed=2048',
      },
    };

    const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(outbound);
    const sanitizedJson = JSON.stringify(sanitizedOutbound);

    expect(sanitizedJson).not.toContain('hy-auth-secret-1');
    expect(sanitizedJson).not.toContain('hy-auth-prefix-2');
    expect(sanitizedJson).not.toContain('hy-auth-dash-3');
    expect(sanitizedJson).not.toContain('wireguard-psk-secret');
    expect(sanitizedJson).not.toContain('ss2022-psk-secret');
    expect(sanitizedJson).not.toContain('custom-psk-secret');
    expect(sanitizedJson).not.toContain('socks-user-secret');
    expect(sanitizedJson).not.toContain('ssh-user-secret');
    expect(sanitizedJson).not.toContain('nested-plugin-secret-key');
    expect(sanitizedJson).not.toContain('ws-query-secret-999');
    expect(sanitizedJson).not.toContain('bearer-subproto-secret');
    expect(sanitizedJson).not.toContain('http-path-secret');

    // Benign User-Agent header and non-secret ws path (?ed=2048) remain in sanitizedOutbound
    expect(sanitizedOutbound['http-opts']).toEqual({
      method: 'GET',
      headers: { 'User-Agent': 'Mozilla/5.0' },
    });
    expect(sanitizedOutbound.benignWs).toEqual({ path: '/ws?ed=2048' });

    const rehydrated = deepMergeOutboundRecords(
      sanitizedOutbound,
      JSON.parse(JSON.stringify(secretPayload)) as Record<string, unknown>,
    );
    expect(rehydrated).toEqual(outbound);
  });
});
