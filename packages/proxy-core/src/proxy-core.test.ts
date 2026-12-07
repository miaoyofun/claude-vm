import { execFileSync } from 'node:child_process';
import * as dgram from 'node:dgram';
import * as dns from 'node:dns';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import YAML from 'yaml';
import { assertZeroHostEnvLeak, computeProfileSubnetSlot } from '@claudedeck/shared';
import {
  MihomoSidecarManager,
  allocateDedicatedPorts,
  compileMihomoConfig,
  createManualProxyNode,
  extractGeoPayload,
  parseProxyContent,
  probeNodeTcpLatency,
  validateProxyChainCompatibility,
  verifyExitThroughProxy,
  withWindowsFileLockRetry,
  type MihomoUnexpectedExitContext,
} from './index.js';
import {
  SocketByteReader,
  Socks5UpstreamAgent,
  encodeIpv6Bytes,
  parseConnectAuthority,
} from './sidecar.js';
import { redactHomeDirForDisplay } from './translator-bridge.js';
import { resolveRedirectUrl } from './verifier.js';

let nextTestPortCursor = 41_000 + (process.pid % 5_000);

async function listenOnRandomLocalPort(server: net.Server | http.Server): Promise<number> {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const candidatePort = 41_000 + ((nextTestPortCursor++ - 41_000) % 20_000);
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(candidatePort, '127.0.0.1');
      });
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        return addr.port;
      }
      throw new Error('Failed to get bound port');
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EADDRINUSE') {
        continue;
      }
      throw err;
    }
  }
  throw new Error('Exhausted safe test port candidates in 41000..60999');
}

function closeServer(server: net.Server | http.Server): Promise<void> {
  return new Promise((resolve) => {
    if ('closeAllConnections' in server && typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    server.close(() => resolve());
  });
}

async function getUnusedHighPort(): Promise<number> {
  const probe = net.createServer();
  const port = await listenOnRandomLocalPort(probe);
  await closeServer(probe);
  return port;
}

describe('@claudedeck/proxy-core', () => {
  const tempDirs: string[] = [];
  const serversToClose: Array<net.Server | http.Server> = [];
  const sidecarsToStop: MihomoSidecarManager[] = [];

  afterEach(async () => {
    for (const s of sidecarsToStop.splice(0, sidecarsToStop.length)) {
      await s.stop();
    }
    for (const srv of serversToClose.splice(0, serversToClose.length)) {
      await closeServer(srv);
    }
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  describe('parseProxyContent & createManualProxyNode', () => {
    it('parses Clash/Mihomo YAML across standard protocols and skips proprietary/loopback entries with warnings', () => {
      const yamlContent = `
proxies:
  - name: "US-VLESS-Reality"
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: "testPublicKeyXYZ"
      short-id: "01ab"
    dialer-proxy: DIRECT
  - name: "SG-Hysteria2"
    type: hysteria2
    server: 198.51.100.22
    port: 8443
    password: "hy2-secret-password"
    sni: cdn.example.com
    skip-cert-verify: true
  - name: "Nexo-Proprietary"
    type: nexo
    server: 198.51.100.99
    port: 443
  - name: "WireGuard-Unsupported"
    type: wireguard
    server: 198.51.100.100
    port: 51820
  - name: "Self-Loop-Clash"
    type: socks5
    server: 127.0.0.1
    port: 7890
`;

      const res = parseProxyContent({
        sourceId: 'src-yaml-1',
        sourceName: 'TestYAML',
        content: yamlContent,
      });

      expect(res.nodes).toHaveLength(2);
      expect(res.warnings.length).toBeGreaterThanOrEqual(3);
      expect(res.warnings.some((w) => w.includes('nexo'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('wireguard'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('7890'))).toBe(true);

      const vless = res.nodes[0]!;
      expect(vless.protocol).toBe('vless');
      expect(vless.tls).toBe(true);
      expect(vless.sni).toBe('www.microsoft.com');
      expect(vless.outboundConfig['dialer-proxy']).toBeUndefined();
      expect(vless.outboundConfig['reality-opts']).toEqual({
        'public-key': 'testPublicKeyXYZ',
        'short-id': '01ab',
      });

      const hy2 = res.nodes[1]!;
      expect(hy2.protocol).toBe('hysteria2');
      expect(hy2.transport).toBe('udp');
      expect(hy2.skipCertVerify).toBe(true);
    });

    it('parses URL-safe Base64 subscriptions containing VLESS Reality, VMess (JSON & legacy), Trojan, SS (SIP002 & legacy), Hysteria2, TUIC, AnyTLS, SOCKS5, HTTP, and SSH URIs', () => {
      const vmessJson = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: 'JP-VMess-WS',
          add: '198.51.100.31',
          port: '443',
          id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          aid: '0',
          scy: 'auto',
          net: 'ws',
          path: '/ray',
          host: 'jp.example.com',
          tls: 'tls',
          sni: 'jp.example.com',
          fp: 'firefox',
        }),
        'utf8',
      ).toString('base64');

      const vmessLegacyB64 = Buffer.from(
        'chacha20-poly1305:bbbbbbbb-cccc-4ddd-8eee-ffffffffffff@198.51.100.32:8443',
        'utf8',
      ).toString('base64');

      const ssSip002Creds = Buffer.from(
        '2022-blake3-aes-128-gcm:keyPart1:keyPart2==',
        'utf8',
      )
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');

      const ssLegacyFull = Buffer.from(
        'aes-256-gcm:myStrongPass@198.51.100.34:8388',
        'utf8',
      ).toString('base64');

      const rawUriList = [
        'vless://99999999-8888-4777-8666-555555555555@198.51.100.30:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PubKeyAbc123&sid=deadbeef&flow=xtls-rprx-vision&type=tcp#US-LA-Reality',
        `vmess://${vmessJson}`,
        `vmess://${vmessLegacyB64}?remarks=TW-VMess-Legacy&tls=1&peer=tw.example.com&obfs=websocket&path=/v2`,
        'trojan://tr%40secret!@198.51.100.33:443?sni=de.example.com&type=grpc&serviceName=trojan-grpc#DE-Frankfurt',
        `ss://${ssSip002Creds}@198.51.100.35:9001#SG-SS2022`,
        `ss://${ssLegacyFull}#HK-SS-Legacy`,
        'hy2://hy2pass@198.51.100.36:443?sni=kr.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#KR-Hy2',
        'tuic://12345678-1234-4234-8234-1234567890ab:tuicSecret@198.51.100.37:443?sni=gb.example.com&congestion_control=bbr&udp_relay_mode=native#GB-London-TUIC',
        'anytls://anytlsPass@198.51.100.38:443?sni=ca.example.com&fp=chrome#CA-Toronto-AnyTLS',
        'socks5://alice:s3cr3t@198.51.100.39:1080#NL-SOCKS5',
        'http://bob:hunter2@198.51.100.40:8080#AU-HTTP',
        'ssh://ops:sshpass@198.51.100.41:22#CH-SSH',
      ].join('\n');

      // Encode entire subscription as unpadded URL-safe Base64
      const urlSafeB64Sub = Buffer.from(rawUriList, 'utf8')
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');

      const res = parseProxyContent({
        sourceId: 'sub-b64',
        sourceName: 'GlobalSub',
        content: urlSafeB64Sub,
      });

      expect(res.warnings).toEqual([]);
      expect(res.nodes).toHaveLength(12);

      const protocols = res.nodes.map((n) => n.protocol);
      expect(protocols).toEqual([
        'vless',
        'vmess',
        'vmess',
        'trojan',
        'ss',
        'ss',
        'hysteria2',
        'tuic',
        'anytls',
        'socks5',
        'http',
        'ssh',
      ]);

      // Verify SS-2022 preserved colon inside password
      const ss2022 = res.nodes[4]!;
      expect(ss2022.outboundConfig.cipher).toBe('2022-blake3-aes-128-gcm');
      expect(ss2022.outboundConfig.password).toBe('keyPart1:keyPart2==');

      // Verify Trojan gRPC options
      const trojan = res.nodes[3]!;
      expect(trojan.transport).toBe('grpc');
      expect(trojan.outboundConfig.password).toBe('tr@secret!');
      expect(trojan.outboundConfig['grpc-opts']).toEqual({
        'grpc-service-name': 'trojan-grpc',
      });
    });

    it('creates manual proxy nodes accurately', () => {
      const manual = createManualProxyNode('manual-src', {
        name: 'Local Test HTTP Proxy',
        protocol: 'http',
        server: '127.0.0.1',
        port: 18080,
        username: 'u1',
        password: 'p1',
        tls: false,
      });

      expect(manual.protocol).toBe('http');
      expect(manual.server).toBe('127.0.0.1');
      expect(manual.port).toBe(18080);
      expect(manual.outboundConfig).toEqual({ username: 'u1', password: 'p1' });
    });

    it('strips dangerous host routing keys from YAML outbounds and enforces manual loopback & credential guards', () => {
      const yamlWithDangerousKeys = `
proxies:
  - name: "Host-Escape-Attempt"
    type: vless
    server: 203.0.113.55
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    tls: true
    servername: example.com
    interface-name: en0
    routing-mark: 666
    tfo: true
    mptcp: true
    dialer-proxy: DIRECT
`;
      const parsed = parseProxyContent({
        sourceId: 'src-sec',
        sourceName: 'SecYAML',
        content: yamlWithDangerousKeys,
      });
      expect(parsed.nodes).toHaveLength(1);
      const out = parsed.nodes[0]!.outboundConfig;
      expect(out['interface-name']).toBeUndefined();
      expect(out['routing-mark']).toBeUndefined();
      expect(out.tfo).toBeUndefined();
      expect(out.mptcp).toBeUndefined();
      expect(out['dialer-proxy']).toBeUndefined();
      expect(out.uuid).toBe('11111111-2222-4333-8444-555555555555');

      // Reject self-referential loopback ports in createManualProxyNode
      for (const [host, port] of [
        ['127.0.0.1', 7890],
        ['localhost', 9090],
        ['[::1]', 24100],
        ['127.0.0.1', 34100],
      ] as const) {
        expect(() =>
          createManualProxyNode('manual', {
            name: 'Loopback-Loop',
            protocol: 'socks5',
            server: host,
            port,
            tls: false,
          }),
        ).toThrow(/loopback/i);
      }

      // Require non-empty credentials for encrypted protocols
      for (const protocol of [
        'vless',
        'vmess',
        'trojan',
        'ss',
        'hysteria2',
        'tuic',
        'anytls',
      ] as const) {
        expect(() =>
          createManualProxyNode('manual', {
            name: `Empty-${protocol}`,
            protocol,
            server: '198.51.100.77',
            port: 443,
            tls: true,
          }),
        ).toThrow();
      }
    });

    it('enforces High Security #4 (blocks ca/private-key file paths, validates inline PEM), omits raw tls/skip-cert-verify, preserves Base64 / credentials, parses SIP002 plugins, and rejects port garbage', () => {
      const validCertPem =
        '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest\n-----END CERTIFICATE-----';
      const validKeyPem =
        '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----';

      const yamlSec = `
proxies:
  - name: "TLS-FilePath-Attack"
    type: vless
    server: 203.0.113.60
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    tls: "true"
    skip-cert-verify: "false"
    ca: "/etc/passwd"
    ca-str: "/etc/ssl/private.key"
  - name: "TLS-Valid-Inline-CA"
    type: vless
    server: 203.0.113.61
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    tls: true
    ca-str: |
      ${validCertPem.replace(/\n/g, '\n      ')}
  - name: "SSH-FilePath-Key"
    type: ssh
    server: 203.0.113.62
    port: 22
    username: ops
    private-key: "/Users/victim/.ssh/id_ed25519"
  - name: "SSH-Inline-PEM-Key"
    type: ssh
    server: 203.0.113.63
    port: 22
    username: ops
    private-key: |
      ${validKeyPem.replace(/\n/g, '\n      ')}
`;

      const res = parseProxyContent({
        sourceId: 'sec-pem',
        sourceName: 'SecPEM',
        content: yamlSec,
      });

      expect(res.nodes).toHaveLength(4);
      expect(res.warnings.some((w) => w.includes('"ca"'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('"ca-str"'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('"private-key"'))).toBe(true);

      const attackNode = res.nodes[0]!;
      expect(attackNode.tls).toBe(true);
      expect(attackNode.skipCertVerify).toBe(false);
      // Raw tls / skip-cert-verify MUST NOT leak into outboundConfig
      expect(attackNode.outboundConfig.tls).toBeUndefined();
      expect(attackNode.outboundConfig['skip-cert-verify']).toBeUndefined();
      expect(attackNode.outboundConfig.ca).toBeUndefined();
      expect(attackNode.outboundConfig['ca-str']).toBeUndefined();

      const validCaNode = res.nodes[1]!;
      expect(validCaNode.outboundConfig['ca-str']).toBe(validCertPem);

      const badSshNode = res.nodes[2]!;
      expect(badSshNode.outboundConfig['private-key']).toBeUndefined();

      const goodSshNode = res.nodes[3]!;
      expect(goodSshNode.outboundConfig['private-key']).toBe(validKeyPem);

      // Manual SSH proxy must reject file-path privateKeyPem and accept inline PEM
      expect(() =>
        createManualProxyNode('manual', {
          name: 'SSH-Path',
          protocol: 'ssh',
          server: '203.0.113.64',
          port: 22,
          username: 'ops',
          privateKeyPem: '/Users/alice/.ssh/id_rsa',
          tls: false,
        }),
      ).toThrow(/inline PEM private key/i);

      const manualSshOk = createManualProxyNode('manual', {
        name: 'SSH-Inline',
        protocol: 'ssh',
        server: '203.0.113.64',
        port: 22,
        username: 'ops',
        privateKeyPem: validKeyPem,
        tls: false,
      });
      expect(manualSshOk.outboundConfig['private-key']).toBe(validKeyPem);

      // Base64 credentials containing '/' before '@', '@' in trailing path, SIP002 ?plugin=, and port-garbage rejection
      const b64WithSlash = Buffer.from('???user:pass', 'utf8').toString('base64');
      expect(b64WithSlash).toContain('/');
      const ssCreds = Buffer.from('aes-256-gcm:sspass', 'utf8').toString('base64');

      const uriRes = parseProxyContent({
        sourceId: 'uri-edge',
        sourceName: 'UriEdge',
        content: [
          `socks5://${b64WithSlash}@198.51.100.41:1080#Socks-B64-Slash`,
          'socks5://user:pa?ss@198.51.100.51:1080?tls=1#Socks-Qmark-Pass',
          'trojan://ab/cd@198.51.100.42:443?sni=ex.com#Trojan-Slash-Pass',
          'trojan://tr?pw@198.51.100.52:443?sni=q.ex.com#Trojan-Qmark-Pass',
          'ss://aes-256-gcm:ss?pw@198.51.100.53:8388?plugin=obfs-local%3Bobfs%3Dtls#SS-Qmark-Pass',
          'http://alice:pw@198.51.100.43:8080/path@ignored#Http-At-Path',
          `ss://${ssCreds}@198.51.100.44:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com%3Bobfs-uri%3D%2Fws#SS-Obfs`,
          `ss://${ssCreds}@198.51.100.45:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bmux%3D0%3Bhost%3Dws.example.com%3Bpath%3D%2Fray#SS-V2ray`,
          'hy2://pw@198.51.100.46:443,20000-20100#Hy2-ValidHop',
          'hy2://pw@198.51.100.47:443,garbage#Hy2-BadGarbage',
          'hy2://pw@198.51.100.48:30000-20000#Hy2-ReversedRange',
          'vless://11111111-2222-4333-8444-555555555555@198.51.100.49:443,8443#VLESS-BadMultiPort',
        ].join('\n'),
      });

      const byName = new Map(uriRes.nodes.map((n) => [n.name, n]));
      expect(byName.get('Socks-B64-Slash')?.outboundConfig).toMatchObject({
        username: '???user',
        password: 'pass',
      });
      expect(byName.get('Socks-Qmark-Pass')).toMatchObject({
        protocol: 'socks5',
        tls: true,
        server: '198.51.100.51',
        port: 1080,
        outboundConfig: {
          username: 'user',
          password: 'pa?ss',
          udp: true,
        },
      });
      expect(byName.get('Trojan-Slash-Pass')?.outboundConfig.password).toBe('ab/cd');
      expect(byName.get('Trojan-Qmark-Pass')).toMatchObject({
        protocol: 'trojan',
        sni: 'q.ex.com',
        outboundConfig: {
          password: 'tr?pw',
          udp: true,
        },
      });
      expect(byName.get('SS-Qmark-Pass')?.outboundConfig).toMatchObject({
        cipher: 'aes-256-gcm',
        password: 'ss?pw',
      });
      expect(byName.get('Http-At-Path')?.outboundConfig).toEqual({
        username: 'alice',
        password: 'pw',
      });

      const ssObfs = byName.get('SS-Obfs')!;
      expect(ssObfs.outboundConfig['plugin-raw']).toBeUndefined();
      expect(ssObfs.outboundConfig.plugin).toBe('obfs');
      expect(ssObfs.outboundConfig['plugin-opts']).toEqual({
        mode: 'http',
        host: 'cdn.example.com',
        path: '/ws',
      });

      const ssV2ray = byName.get('SS-V2ray')!;
      expect(ssV2ray.outboundConfig['plugin-raw']).toBeUndefined();
      expect(ssV2ray.outboundConfig.plugin).toBe('v2ray-plugin');
      expect(ssV2ray.outboundConfig['plugin-opts']).toEqual({
        mode: 'websocket',
        tls: true,
        mux: false,
        host: 'ws.example.com',
        path: '/ray',
      });

      expect(byName.get('Hy2-ValidHop')?.outboundConfig.ports).toBe('443,20000-20100');
      expect(byName.has('Hy2-BadGarbage')).toBe(false);
      expect(byName.has('Hy2-ReversedRange')).toBe(false);
      expect(byName.has('VLESS-BadMultiPort')).toBe(false);
    });

    it('parses Webshare plain ip:port:user:pass lists with defaultProtocol (socks5/https), {remark}, [refreshUrl], and bracketed IPv6', () => {
      const webshareLines = [
        '198.51.100.10:6224:wsuser1:wspass1',
        '198.51.100.11:6225:wsuser2:wspass2',
        '198.51.100.12:6226:wsuser3:pass:with:colons',
        '198.51.100.13:6227:wsuser4:wspass4',
        '198.51.100.14:6228:wsuser5:wspass5',
      ].join('\n');

      // 1. Default protocol = socks5
      const socksRes = parseProxyContent({
        sourceId: 'src-webshare-socks5',
        sourceName: 'Webshare SOCKS5',
        content: webshareLines,
        defaultProtocol: 'socks5',
      });
      expect(socksRes.warnings).toEqual([]);
      expect(socksRes.nodes).toHaveLength(5);
      expect(socksRes.nodes[0]).toMatchObject({
        name: '198.51.100.10:6224',
        protocol: 'socks5',
        tls: false,
        server: '198.51.100.10',
        port: 6224,
        outboundConfig: {
          username: 'wsuser1',
          password: 'wspass1',
          udp: true,
        },
      });
      expect(socksRes.nodes[2]?.outboundConfig).toEqual({
        username: 'wsuser3',
        password: 'pass:with:colons',
        udp: true,
      });

      // 2. Default protocol = https -> protocol: 'http', tls: true
      const httpsRes = parseProxyContent({
        sourceId: 'src-webshare-https',
        sourceName: 'Webshare HTTPS',
        content: webshareLines,
        defaultProtocol: 'https',
      });
      expect(httpsRes.warnings).toEqual([]);
      expect(httpsRes.nodes).toHaveLength(5);
      for (const node of httpsRes.nodes) {
        expect(node.protocol).toBe('http');
        expect(node.tls).toBe(true);
        expect(node.outboundConfig.udp).toBeUndefined();
      }
      expect(httpsRes.nodes[4]).toMatchObject({
        name: '198.51.100.14:6228',
        server: '198.51.100.14',
        port: 6228,
        outboundConfig: {
          username: 'wsuser5',
          password: 'wspass5',
        },
      });

      // 3. Extended formats: {备注}, [刷新URL], IPv6, user:pass@ip:port, https://, ssh://, and loopback rejection
      const mixedLines = [
        '198.51.100.20:8000:u1:p1{美国-静态}',
        'socks5://198.51.100.21:8000[https://refresh.example/1]{自动刷新-SOCKS5}',
        'http://u2:p2@198.51.100.22:8080[https://refresh.example/2]{香港-HTTP}',
        'https://u3:p3@198.51.100.23:8443{日本-HTTPS}',
        'ssh://ops:sshpw@198.51.100.24:22[https://refresh.example/3]{德国-SSH}',
        '[2001:db8::1]:8000:u6:p6',
        'u7:p7@203.0.113.10:9000{At-Syntax}',
        '127.0.0.1:7890:loop:back',
      ].join('\n');

      const mixedRes = parseProxyContent({
        sourceId: 'src-mixed-auto',
        sourceName: 'Mixed Auto',
        content: mixedLines,
        defaultProtocol: 'socks5',
      });

      expect(mixedRes.nodes).toHaveLength(7);
      expect(mixedRes.warnings).toHaveLength(1);
      expect(mixedRes.warnings[0]).toContain('127.0.0.1:7890');

      const mixedByName = new Map(mixedRes.nodes.map((n) => [n.name, n]));
      expect(mixedByName.get('美国-静态')).toMatchObject({
        protocol: 'socks5',
        tls: false,
        server: '198.51.100.20',
        port: 8000,
        outboundConfig: { username: 'u1', password: 'p1', udp: true },
      });
      expect(mixedByName.get('自动刷新-SOCKS5')).toMatchObject({
        protocol: 'socks5',
        tls: false,
        server: '198.51.100.21',
        port: 8000,
      });
      expect(mixedByName.get('香港-HTTP')).toMatchObject({
        protocol: 'http',
        tls: false,
        server: '198.51.100.22',
        port: 8080,
        outboundConfig: { username: 'u2', password: 'p2' },
      });
      expect(mixedByName.get('日本-HTTPS')).toMatchObject({
        protocol: 'http',
        tls: true,
        server: '198.51.100.23',
        port: 8443,
        outboundConfig: { username: 'u3', password: 'p3' },
      });
      expect(mixedByName.get('德国-SSH')).toMatchObject({
        protocol: 'ssh',
        tls: false,
        server: '198.51.100.24',
        port: 22,
        outboundConfig: { username: 'ops', password: 'sshpw' },
      });
      expect(mixedByName.get('2001:db8::1:8000')).toMatchObject({
        protocol: 'socks5',
        tls: false,
        server: '2001:db8::1',
        port: 8000,
        outboundConfig: { username: 'u6', password: 'p6', udp: true },
      });
      expect(mixedByName.get('At-Syntax')).toMatchObject({
        protocol: 'socks5',
        tls: false,
        server: '203.0.113.10',
        port: 9000,
        outboundConfig: { username: 'u7', password: 'p7', udp: true },
      });
    });
  });

  describe('allocateDedicatedPorts & compileMihomoConfig fail-closed guarantees', () => {
    it('allocates non-overlapping deterministic ports starting at 24100 / 34100 and prevents /30 subnet slot collisions', () => {
      const first = allocateDedicatedPorts([]);
      expect(first).toEqual({ dedicatedMixedPort: 24100, dedicatedDnsPort: 34100 });

      const second = allocateDedicatedPorts([first]);
      expect(second).toEqual({ dedicatedMixedPort: 24101, dedicatedDnsPort: 34101 });

      // 24350 maps to /30 subnet slot 1 (identical to 24100); allocator MUST skip 24100 -> 24101 (slot 2)
      const skipCollidingSlot = allocateDedicatedPorts([
        { dedicatedMixedPort: 24350, dedicatedDnsPort: 34100 },
      ]);
      expect(skipCollidingSlot).toEqual({ dedicatedMixedPort: 24101, dedicatedDnsPort: 34101 });
      expect(computeProfileSubnetSlot(skipCollidingSlot.dedicatedMixedPort)).toBe(2);

      // Exhaust all 250 /30 subnet slots -> 251st allocation throws clear error
      const fullFleet: Array<{ dedicatedMixedPort: number; dedicatedDnsPort: number }> = [];
      for (let i = 0; i < 250; i += 1) {
        fullFleet.push(allocateDedicatedPorts(fullFleet));
      }
      expect(new Set(fullFleet.map((b) => computeProfileSubnetSlot(b.dedicatedMixedPort))).size).toBe(
        250,
      );
      expect(() => allocateDedicatedPorts(fullFleet)).toThrow(
        'Exhausted isolated /30 subnet slots (max 250 concurrent profiles)',
      );
    });

    it('compiles multi-hop dialer-proxy chains and enforces MATCH,REJECT with zero DIRECT rules or listeners', () => {
      const hop0 = createManualProxyNode('manual', {
        name: 'DIRECT', // adversarial node name attempting to collide with Mihomo DIRECT keyword
        protocol: 'socks5',
        server: '198.51.100.1',
        port: 1080,
        tls: false,
      });
      const hop1 = createManualProxyNode('manual', {
        name: 'Relay-DE',
        protocol: 'http',
        server: '198.51.100.2',
        port: 8080,
        tls: true,
        sni: 'relay.example.com',
      });
      const hop2 = createManualProxyNode('manual', {
        name: 'Exit-US',
        protocol: 'trojan',
        server: '198.51.100.3',
        port: 443,
        password: 'secret',
        tls: true,
        sni: 'exit.example.com',
      });

      const compiled = compileMihomoConfig({
        nodes: [hop0, hop1, hop2],
        chains: [
          {
            id: 'chain-3hop',
            name: 'Residential 3-Hop',
            hopNodeIds: [hop0.id, hop1.id, hop2.id],
          },
          {
            id: 'chain-broken',
            name: 'Broken Chain',
            hopNodeIds: [hop0.id, 'missing-node-id'],
          },
        ],
        profileBindings: [
          {
            profileId: '11111111-aaaa-4bbb-8ccc-000000000001',
            binding: {
              mode: 'chain',
              targetId: 'chain-3hop',
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24100,
              dedicatedDnsPort: 34100,
            },
          },
          {
            profileId: '22222222-aaaa-4bbb-8ccc-000000000002',
            binding: {
              mode: 'chain',
              targetId: 'chain-broken',
              expectedCountryCode: null,
              dedicatedMixedPort: 24101,
              dedicatedDnsPort: 34101,
            },
          },
          {
            profileId: '33333333-aaaa-4bbb-8ccc-000000000003',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: 24102,
              dedicatedDnsPort: 34102,
            },
          },
        ],
        controlPort: 29990,
        secret: 'ctrl-secret',
      });

      const parsed = YAML.parse(compiled.yaml) as Record<string, unknown>;
      expect(parsed['allow-lan']).toBe(false);
      expect(parsed['bind-address']).toBe('127.0.0.1');
      expect(parsed.ipv6).toBe(false);
      expect(parsed.rules).toEqual(['DST-PORT,53,REJECT', 'MATCH,REJECT']);

      // Verify DIRECT never appears in rules or listener proxy targets
      expect(JSON.stringify(parsed.rules)).not.toContain('DIRECT');
      const listeners = parsed.listeners as Array<Record<string, unknown>>;
      const mixedListeners = listeners.filter((l) => l.type === 'mixed');
      const dnsListeners = listeners.filter((l) => l.type === 'tunnel');
      expect(mixedListeners).toHaveLength(3);
      expect(dnsListeners).toHaveLength(3);
      expect(listeners.some((l) => l.type === 'dns')).toBe(false);
      for (const l of listeners) {
        expect(l.listen).toBe('127.0.0.1');
        expect(String(l.proxy).toUpperCase()).not.toBe('DIRECT');
      }

      // Profile 1 bound to 3-hop chain exit; Profile 2 & 3 fail closed to REJECT (both mixed and tunnel DNS listeners)
      expect(mixedListeners[0]!.proxy).toBe('chain-chain-3hop-exit');
      expect(mixedListeners[1]!.proxy).toBe('REJECT');
      expect(mixedListeners[2]!.proxy).toBe('REJECT');
      expect(dnsListeners[0]).toMatchObject({
        type: 'tunnel',
        port: 34100,
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: '__dns-hijack__',
      });
      expect(dnsListeners[1]).toMatchObject({
        type: 'tunnel',
        port: 34101,
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: 'REJECT',
      });
      expect(dnsListeners[2]).toMatchObject({
        type: 'tunnel',
        port: 34102,
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: 'REJECT',
      });

      // Verify dialer-proxy chain linkage: hop0 <- hop1 <- exit, and udp: true when outboundConfig.udp === true
      const proxies = parsed.proxies as Array<Record<string, unknown>>;
      const hop0Entry = proxies.find((p) => p.server === '198.51.100.1')!;
      expect(String(hop0Entry.name).toUpperCase()).not.toBe('DIRECT');
      expect(hop0Entry.udp).toBe(true);

      const hop1Chained = proxies.find((p) => p.name === 'chain-chain-3hop-hop-1')!;
      const hop2Exit = proxies.find((p) => p.name === 'chain-chain-3hop-exit')!;
      expect(hop1Chained.udp).toBeUndefined(); // http protocol does not set udp: true
      expect(hop2Exit.udp).toBe(true); // trojan protocol sets udp: true by default
      expect(hop1Chained['dialer-proxy']).toBe(hop0Entry.name);
      expect(hop2Exit['dialer-proxy']).toBe('chain-chain-3hop-hop-1');

      // Verify DNS FakeIP + proxy-server-nameserver leak prevention (and NO dns.listen collision!)
      const dnsCfg = parsed.dns as Record<string, unknown>;
      expect(dnsCfg.enable).toBe(true);
      expect(dnsCfg.listen).toBeUndefined();
      expect(dnsCfg['enhanced-mode']).toBe('fake-ip');
      expect(dnsCfg['respect-rules']).toBe(true);
      expect(dnsCfg['use-hosts']).toBe(false);
      expect(dnsCfg['use-system-hosts']).toBe(false);
      expect(dnsCfg['default-nameserver']).toEqual(['1.1.1.1', '8.8.8.8', '9.9.9.9']);
      expect(dnsCfg['proxy-server-nameserver']).not.toContain('system');
      expect(dnsCfg['proxy-server-nameserver']).toEqual([
        'https://1.1.1.1/dns-query',
        'https://8.8.8.8/dns-query',
        'https://9.9.9.9/dns-query',
        'tls://1.1.1.1:853',
      ]);

      // Reject duplicate dedicatedMixedPort across profile bindings
      expect(() =>
        compileMihomoConfig({
          nodes: [hop0],
          chains: [],
          profileBindings: [
            {
              profileId: '11111111-aaaa-4bbb-8ccc-000000000001',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24100,
                dedicatedDnsPort: 34100,
              },
            },
            {
              profileId: '22222222-aaaa-4bbb-8ccc-000000000002',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24100,
                dedicatedDnsPort: 34101,
              },
            },
          ],
        }),
      ).toThrow(/Duplicate dedicatedMixedPort/);

      // Reject invalid or duplicate dedicatedDnsPort and mixed/dns port collisions
      expect(() =>
        compileMihomoConfig({
          nodes: [hop0],
          chains: [],
          profileBindings: [
            {
              profileId: '11111111-aaaa-4bbb-8ccc-000000000001',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24100,
                dedicatedDnsPort: 70000,
              },
            },
          ],
        }),
      ).toThrow(/Invalid dedicatedDnsPort/);

      expect(() =>
        compileMihomoConfig({
          nodes: [hop0],
          chains: [],
          profileBindings: [
            {
              profileId: '11111111-aaaa-4bbb-8ccc-000000000001',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24100,
                dedicatedDnsPort: 34100,
              },
            },
            {
              profileId: '22222222-aaaa-4bbb-8ccc-000000000002',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24101,
                dedicatedDnsPort: 34100,
              },
            },
          ],
        }),
      ).toThrow(/Duplicate dedicatedDnsPort/);

      expect(() =>
        compileMihomoConfig({
          nodes: [hop0],
          chains: [],
          profileBindings: [
            {
              profileId: '11111111-aaaa-4bbb-8ccc-000000000001',
              binding: {
                mode: 'node',
                targetId: hop0.id,
                expectedCountryCode: null,
                dedicatedMixedPort: 24100,
                dedicatedDnsPort: 24100,
              },
            },
          ],
        }),
      ).toThrow(/Port collision/);

      // Support custom listenAddress globally and per binding, and defensively strip file-path ca/private-key
      const craftedNode = {
        ...hop0,
        outboundConfig: {
          ...hop0.outboundConfig,
          ca: '/etc/passwd',
          'ca-str': '/not/a/pem/cert',
          'private-key': '/Users/victim/.ssh/id_rsa',
          tls: 'false',
          'skip-cert-verify': 'false',
        },
      };
      const customListenCompiled = compileMihomoConfig({
        nodes: [craftedNode],
        chains: [],
        listenAddress: '10.200.1.1',
        profileBindings: [
          {
            profileId: 'aaaa1111-aaaa-4bbb-8ccc-000000000001',
            binding: {
              mode: 'node',
              targetId: craftedNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: 24100,
              dedicatedDnsPort: 34100,
            },
          },
          {
            profileId: 'bbbb2222-aaaa-4bbb-8ccc-000000000002',
            listenAddress: '10.200.2.1',
            binding: {
              mode: 'node',
              targetId: craftedNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: 24101,
              dedicatedDnsPort: 34101,
            },
          },
        ],
      });
      const customDoc = YAML.parse(customListenCompiled.yaml) as Record<string, unknown>;
      expect(customDoc['bind-address']).toBe('10.200.1.1');
      expect((customDoc.dns as Record<string, unknown>).listen).toBeUndefined();
      const customListeners = customDoc.listeners as Array<Record<string, unknown>>;
      expect(customListeners.filter((l) => l.listen === '10.200.1.1')).toHaveLength(2);
      expect(customListeners.filter((l) => l.listen === '10.200.2.1')).toHaveLength(2);
      const customProxies = customDoc.proxies as Array<Record<string, unknown>>;
      expect(customProxies[0]!.ca).toBeUndefined();
      expect(customProxies[0]!['ca-str']).toBeUndefined();
      expect(customProxies[0]!['private-key']).toBeUndefined();
      expect(customProxies[0]!.tls).toBeUndefined();
      expect(customProxies[0]!['skip-cert-verify']).toBeUndefined();
    });
  });

  describe('Live Local Proxy Bridge + verifyExitThroughProxy + probeNodeTcpLatency E2E', () => {
    it('probes TCP latency on live and unreachable ports cleanly and blocks private/SSRF targets by default', async () => {
      let connectionCount = 0;
      let resolveAccepted!: () => void;
      const acceptedOnce = new Promise<void>((r) => {
        resolveAccepted = r;
      });
      const tcpSrv = net.createServer((sock) => {
        connectionCount += 1;
        resolveAccepted();
        sock.end();
      });
      serversToClose.push(tcpSrv);
      const livePort = await listenOnRandomLocalPort(tcpSrv);

      // Default (allowPrivateTestTarget omitted / false) MUST block loopback, metadata, obfuscated IPv4, and DNS-rebinding targets
      for (const privateHost of [
        '127.0.0.1',
        'localhost',
        '[::1]',
        '169.254.169.254',
        '10.0.0.1',
        '::ffff:127.0.0.1',
        '0x7f.0.0.1',
        '0xa9.0xfe.0xa9.0xfe',
      ]) {
        const blocked = await probeNodeTcpLatency({ server: privateHost, port: livePort }, 500);
        expect(blocked).toBeNull();
      }
      await new Promise((r) => setTimeout(r, 20));
      expect(connectionCount).toBe(0);

      // DNS-pinned SSRF guard: if ANY resolved record is private, reject BEFORE dialing!
      const lookupSpy = vi
        .spyOn(dns.promises, 'lookup')
        .mockResolvedValueOnce([
          { address: '93.184.216.34', family: 4 },
          { address: '127.0.0.1', family: 4 },
        ] as unknown as dns.LookupAddress[]);
      try {
        const rebindBlocked = await probeNodeTcpLatency(
          { server: 'rebind.example.com', port: livePort },
          500,
        );
        expect(rebindBlocked).toBeNull();
        await new Promise((r) => setTimeout(r, 20));
        expect(connectionCount).toBe(0);
      } finally {
        lookupSpy.mockRestore();
      }

      // With explicit test-only allowPrivateTestTarget=true, loopback fixture probe succeeds
      const latency = await probeNodeTcpLatency(
        { server: '127.0.0.1', port: livePort },
        2000,
        { allowPrivateTestTarget: true },
      );
      expect(latency).not.toBeNull();
      expect(latency!).toBeGreaterThanOrEqual(1);
      await acceptedOnce;
      expect(connectionCount).toBe(1);

      const closedPort = await getUnusedHighPort();
      const deadLatency = await probeNodeTcpLatency(
        { server: '127.0.0.1', port: closedPort },
        500,
        { allowPrivateTestTarget: true },
      );
      expect(deadLatency).toBeNull();
    });

    it('routes HTTP & SOCKS5 egress verification strictly through MihomoSidecarManager HTTP upstream fallback bridge and enforces TZ + English locale alignment', async () => {
      let currentGeoResponse: Record<string, unknown> = {
        ip: '198.51.100.88',
        success: true,
        country: 'United States',
        country_code: 'US',
        city: 'Los Angeles',
        connection: { asn: 13335, org: 'Cloudflare' },
        timezone: { id: 'America/Los_Angeles' },
      };

      // 1. Mock GeoIP HTTP endpoint server
      const geoServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(currentGeoResponse));
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      // 2. Real local Upstream HTTP Proxy server requiring Basic Auth ("proxyuser:proxypass")
      let upstreamConnectCount = 0;
      const expectedAuthHeader = `Basic ${Buffer.from('proxyuser:proxypass').toString('base64')}`;

      const upstreamHttpProxy = http.createServer((req, res) => {
        if (req.headers['proxy-authorization'] !== expectedAuthHeader) {
          res.writeHead(407, { 'Content-Type': 'text/plain' });
          res.end('Proxy Auth Required');
          return;
        }
        upstreamConnectCount++;
        const target = new URL(req.url!);
        const proxyReq = http.request(target, { method: req.method, headers: req.headers }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 200, pRes.headers);
          pRes.pipe(res);
        });
        req.pipe(proxyReq);
      });

      upstreamHttpProxy.on('connect', (req, clientSocket, head) => {
        const sock = clientSocket as net.Socket;
        if (req.headers['proxy-authorization'] !== expectedAuthHeader) {
          sock.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
          sock.destroy();
          return;
        }
        upstreamConnectCount++;
        const [host, portStr] = (req.url ?? '').split(':');
        const targetSock = net.connect(Number(portStr), host || '127.0.0.1', () => {
          sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) targetSock.write(head);
          targetSock.pipe(sock);
          sock.pipe(targetSock);
        });
        targetSock.on('error', () => sock.destroy());
        sock.on('error', () => targetSock.destroy());
      });
      serversToClose.push(upstreamHttpProxy);
      const upstreamPort = await listenOnRandomLocalPort(upstreamHttpProxy);

      // 3. Configure MihomoSidecarManager in fallback bridge mode (no mihomo binary)
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-proxy-test-'));
      tempDirs.push(workDir);

      const sidecar = new MihomoSidecarManager({
        workDir,
        binaryPath: path.join(workDir, 'nonexistent-mihomo'),
      });
      sidecarsToStop.push(sidecar);

      const dedicatedPort = await getUnusedHighPort();
      const dedicatedDnsPort = await getUnusedHighPort();
      const httpNode = createManualProxyNode('manual', {
        name: 'Upstream-Auth-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        username: 'proxyuser',
        password: 'proxypass',
        tls: false,
      });

      const applied = await sidecar.applyConfig({
        nodes: [httpNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'aaaaaaaa-bbbb-4ccc-8ddd-111111111111',
            binding: {
              mode: 'node',
              targetId: httpNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: dedicatedPort,
              dedicatedDnsPort,
            },
          },
        ],
      });

      expect(applied.binaryPath).toBeNull();
      expect(applied.running).toBe(true);
      expect(applied.fallbackBridgePorts).toEqual([dedicatedPort]);

      // High Security #5: fallback mode MUST NOT write plaintext credentials to mihomo.yaml on disk
      expect(fs.existsSync(applied.configPath)).toBe(false);

      const endpointUrl = `http://127.0.0.1:${geoPort}/geo`;

      // 4a. E2E verify via HTTP mixed-port client
      const checkHttp = await verifyExitThroughProxy({
        mixedPort: dedicatedPort,
        proxyProtocol: 'http',
        expectedCountryCode: 'US',
        localeMode: 'en_US',
        endpointUrls: [endpointUrl],
      });

      expect(checkHttp.ok).toBe(true);
      expect(checkHttp.exitIp).toBe('198.51.100.88');
      expect(checkHttp.countryCode).toBe('US');
      expect(checkHttp.asn).toBe('AS13335');
      expect(checkHttp.timezone).toBe('America/Los_Angeles');
      expect(checkHttp.alignedLocale).toBe('en_US.UTF-8');
      expect(checkHttp.alignedBrowserLang).toBe('en-US');
      expect(upstreamConnectCount).toBe(1);

      // 4b. E2E verify via SOCKS5 mixed-port client against the SAME dedicatedMixedPort!
      currentGeoResponse = {
        ip: '203.0.113.77',
        country_code: 'GB',
        country_name: 'United Kingdom',
        city: 'London',
        timezone: 'Europe/London',
        asn: 'AS2856',
      };
      const checkSocks = await verifyExitThroughProxy({
        mixedPort: dedicatedPort,
        proxyProtocol: 'socks5',
        expectedCountryCode: 'GB',
        localeMode: 'auto-english-by-country',
        endpointUrls: [endpointUrl],
      });

      expect(checkSocks.ok).toBe(true);
      expect(checkSocks.exitIp).toBe('203.0.113.77');
      expect(checkSocks.timezone).toBe('Europe/London');
      expect(checkSocks.alignedLocale).toBe('en_GB.UTF-8');
      expect(checkSocks.alignedBrowserLang).toBe('en-GB');
      expect(upstreamConnectCount).toBe(2);

      // 4c. Country mismatch MUST reject fail-closed
      const mismatch = await verifyExitThroughProxy({
        mixedPort: dedicatedPort,
        expectedCountryCode: 'JP',
        endpointUrls: [endpointUrl],
      });
      expect(mismatch.ok).toBe(false);
      expect(mismatch.error).toContain('Exit country mismatch');

      // 4d. Non-IANA numeric timezone offset MUST reject fail-closed (preventing host TZ fallback leak)
      currentGeoResponse = {
        ip: '203.0.113.77',
        country_code: 'GB',
        timezone: '+00:00',
      };
      const badTz = await verifyExitThroughProxy({
        mixedPort: dedicatedPort,
        endpointUrls: [endpointUrl],
      });
      expect(badTz.ok).toBe(false);
      expect(badTz.error).toContain('valid IANA timezone');

      await sidecar.stop();
      expect(sidecar.isRunning()).toBe(false);
    });

    it('supports upstream SOCKS5 proxy with RFC 1929 auth in fallback bridge and fails closed for VLESS without mihomo binary', async () => {
      const geoServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            query: '198.51.100.200',
            countryCode: 'SG',
            city: 'Singapore',
            timezone: 'Asia/Singapore',
          }),
        );
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      // Minimal RFC 1928 + RFC 1929 SOCKS5 upstream test server
      const socksUpstream = net.createServer((sock) => {
        let stage: 'greet' | 'auth' | 'cmd' | 'streaming' = 'greet';
        sock.on('data', (chunk: Buffer) => {
          if (stage === 'greet') {
            expect(chunk[0]).toBe(0x05);
            stage = 'auth';
            sock.write(Buffer.from([0x05, 0x02])); // Require username/password
          } else if (stage === 'auth') {
            const uLen = chunk[1] ?? 0;
            const user = chunk.subarray(2, 2 + uLen).toString('utf8');
            const pLen = chunk[2 + uLen] ?? 0;
            const pass = chunk.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
            if (user !== 'socksuser' || pass !== 'sockspass') {
              sock.write(Buffer.from([0x01, 0x01]));
              sock.destroy();
              return;
            }
            stage = 'cmd';
            sock.write(Buffer.from([0x01, 0x00]));
          } else if (stage === 'cmd') {
            stage = 'streaming';
            const atyp = chunk[3];
            let host = '127.0.0.1';
            let portOffset = 4;
            if (atyp === 0x01) {
              host = `${chunk[4]}.${chunk[5]}.${chunk[6]}.${chunk[7]}`;
              portOffset = 8;
            } else if (atyp === 0x03) {
              const len = chunk[4] ?? 0;
              host = chunk.subarray(5, 5 + len).toString('utf8');
              portOffset = 5 + len;
            }
            const port = chunk.readUInt16BE(portOffset);
            const target = net.connect(port, host, () => {
              sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
              target.pipe(sock);
              sock.pipe(target);
            });
            target.on('error', () => sock.destroy());
          }
        });
      });
      serversToClose.push(socksUpstream);
      const socksUpstreamPort = await listenOnRandomLocalPort(socksUpstream);

      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-socks-test-'));
      tempDirs.push(workDir);

      const sidecar = new MihomoSidecarManager({
        workDir,
        binaryPath: path.join(workDir, 'missing-mihomo'),
      });
      sidecarsToStop.push(sidecar);

      const socksBridgePort = await getUnusedHighPort();
      const socksDnsPort = await getUnusedHighPort();
      const vlessClosedPort = await getUnusedHighPort();
      const vlessDnsPort = await getUnusedHighPort();

      const socksNode = createManualProxyNode('manual', {
        name: 'SG-SOCKS5',
        protocol: 'socks5',
        server: '127.0.0.1',
        port: socksUpstreamPort,
        username: 'socksuser',
        password: 'sockspass',
        tls: false,
      });
      const vlessNode = createManualProxyNode('manual', {
        name: 'US-VLESS',
        protocol: 'vless',
        server: '198.51.100.250',
        port: 443,
        username: '11111111-2222-4333-8444-555555555555',
        tls: true,
      });

      const applied = await sidecar.applyConfig({
        nodes: [socksNode, vlessNode],
        chains: [],
        profileBindings: [
          {
            profileId: '11111111-1111-4111-8111-111111111111',
            binding: {
              mode: 'node',
              targetId: socksNode.id,
              expectedCountryCode: 'SG',
              dedicatedMixedPort: socksBridgePort,
              dedicatedDnsPort: socksDnsPort,
            },
          },
          {
            profileId: '22222222-2222-4222-8222-222222222222',
            binding: {
              mode: 'node',
              targetId: vlessNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: vlessClosedPort,
              dedicatedDnsPort: vlessDnsPort,
            },
          },
        ],
      });

      // SOCKS5 profile gets local bridge; VLESS profile stays closed (fail-closed)
      expect(applied.fallbackBridgePorts).toEqual([socksBridgePort]);

      const sgEgress = await verifyExitThroughProxy({
        mixedPort: socksBridgePort,
        expectedCountryCode: 'SG',
        localeMode: 'en_US',
        endpointUrls: [`http://127.0.0.1:${geoPort}/json`],
      });
      expect(sgEgress.ok).toBe(true);
      expect(sgEgress.exitIp).toBe('198.51.100.200');
      expect(sgEgress.timezone).toBe('Asia/Singapore');
      expect(sgEgress.alignedLocale).toBe('en_US.UTF-8');

      // VLESS profile without mihomo binary MUST fail closed with actionable mihomo binary message
      const vlessEgress = await verifyExitThroughProxy({
        mixedPort: vlessClosedPort,
        endpointUrls: [`http://127.0.0.1:${geoPort}/json`],
      });
      expect(vlessEgress.ok).toBe(false);
      expect(vlessEgress.error).toContain('mihomo');
    });

    it('spawns mihomo binary with buildIsolatedHostToolEnv without leaking host process.env secrets', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-bin-test-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeMihomoPath = path.join(binDir, 'mihomo');
      const envDumpPath = path.join(workDir, 'spawned-env.json');

      const mockMixedPort = await getUnusedHighPort();
      const mockDnsPort = await getUnusedHighPort();
      const script = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
fs.writeFileSync(${JSON.stringify(envDumpPath)}, JSON.stringify(process.env), 'utf8');
const srv = net.createServer((s) => s.end());
srv.listen(${mockMixedPort}, '127.0.0.1');
`;
      await fsp.writeFile(fakeMihomoPath, script, { mode: 0o755 });
      await fsp.chmod(fakeMihomoPath, 0o755);

      const prevSecret = process.env.ANTHROPIC_API_KEY;
      process.env.ANTHROPIC_API_KEY = 'sk-ant-should-never-leak';

      try {
        const sidecar = new MihomoSidecarManager({ workDir });
        sidecarsToStop.push(sidecar);

        expect(sidecar.findBinaryPath()).toBe(fakeMihomoPath);

        const res = await sidecar.applyConfig({
          nodes: [],
          chains: [],
          profileBindings: [
            {
              profileId: '99999999-9999-4999-8999-999999999999',
              binding: {
                mode: 'node',
                targetId: null,
                expectedCountryCode: null,
                dedicatedMixedPort: mockMixedPort,
                dedicatedDnsPort: mockDnsPort,
              },
            },
          ],
        });

        expect(res.running).toBe(true);
        expect(res.binaryPath).toBe(fakeMihomoPath);
        expect(res.fallbackBridgePorts).toEqual([]);

        // Verify mihomo.yaml resides inside per-UID mode-0700 volatile os.tmpdir() runtime dir with 0600 permissions
        const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
        expect(res.configPath).toContain(
          path.join(os.tmpdir(), `claudedeck-mihomo-runtime${uidSuffix}`),
        );
        expect(res.configPath.startsWith(workDir)).toBe(false);
        const runtimeDirStat = await fsp.lstat(path.dirname(res.configPath));
        expect(runtimeDirStat.isSymbolicLink()).toBe(false);
        expect(runtimeDirStat.mode & 0o777).toBe(0o700);
        const cfgStat = await fsp.lstat(res.configPath);
        expect(cfgStat.isSymbolicLink()).toBe(false);
        expect(cfgStat.mode & 0o777).toBe(0o600);

        const dumpedRaw = await fsp.readFile(envDumpPath, 'utf8');
        const spawnedEnv = JSON.parse(dumpedRaw) as Record<string, string>;

        expect(spawnedEnv.ANTHROPIC_API_KEY).toBeUndefined();
        expect(spawnedEnv.HOME).toContain(
          path.join(os.tmpdir(), `claudedeck-mihomo-home${uidSuffix}`),
        );
        expect(spawnedEnv.HOME).not.toBe(workDir);
        expect(spawnedEnv.LANG).toBe('en_US.UTF-8');
        expect(spawnedEnv.TZ).toBe('UTC');
        // Exclude macOS CoreFoundation's OS-injected __CF_USER_TEXT_ENCODING when auditing the spawned child's env
        const auditedEnv = Object.fromEntries(
          Object.entries(spawnedEnv).filter(([k]) => k !== '__CF_USER_TEXT_ENCODING'),
        );
        expect(() =>
          assertZeroHostEnvLeak(auditedEnv, {
            hostHomeDir: os.homedir(),
          }),
        ).not.toThrow();

        // High Security #5: stop() MUST unlink mihomo.yaml so plaintext credentials never linger on disk
        await sidecar.stop();
        expect(fs.existsSync(res.configPath)).toBe(false);
      } finally {
        if (prevSecret === undefined) {
          delete process.env.ANTHROPIC_API_KEY;
        } else {
          process.env.ANTHROPIC_API_KEY = prevSecret;
        }
      }
    });

    it('blocks HTTPS->HTTP redirect downgrade and aborts oversized >256KiB GeoIP responses immediately', async () => {
      // 1. HTTPS -> HTTP downgrade must throw immediately
      expect(() =>
        resolveRedirectUrl(new URL('https://ipwho.is/'), 'http://attacker.example/json'),
      ).toThrow(/HTTPS to HTTP redirect downgrade/i);
      expect(
        resolveRedirectUrl(new URL('https://ipwho.is/'), 'https://ipapi.co/json/').href,
      ).toBe('https://ipapi.co/json/');

      // 2. Oversized > 256 KiB response body over proxy destroys request immediately
      let chunksSent = 0;
      let resolveUpstreamClosed!: () => void;
      const upstreamClosed = new Promise<void>((r) => {
        resolveUpstreamClosed = r;
      });

      const giantGeoServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        const chunk = Buffer.alloc(64 * 1024, 0x41);
        const timer = setInterval(() => {
          if (res.destroyed || chunksSent >= 100) {
            clearInterval(timer);
            if (!res.destroyed) res.end();
            return;
          }
          chunksSent += 1;
          res.write(chunk);
        }, 5);
        res.once('close', () => {
          clearInterval(timer);
          resolveUpstreamClosed();
        });
      });
      serversToClose.push(giantGeoServer);
      const giantPort = await listenOnRandomLocalPort(giantGeoServer);

      const upstreamHttpProxy = http.createServer((req, res) => {
        const target = new URL(req.url!);
        const proxyReq = http.request(target, { method: req.method }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 200, pRes.headers);
          pRes.pipe(res);
        });
        res.on('close', () => proxyReq.destroy());
        req.pipe(proxyReq);
      });
      serversToClose.push(upstreamHttpProxy);
      const proxyPort = await listenOnRandomLocalPort(upstreamHttpProxy);

      const check = await verifyExitThroughProxy({
        mixedPort: proxyPort,
        proxyProtocol: 'http',
        endpointUrls: [`http://127.0.0.1:${giantPort}/huge`],
        timeoutMs: 3000,
      });

      await upstreamClosed;
      expect(check.ok).toBe(false);
      expect(check.error).toMatch(/exceeded maximum size/i);
      expect(chunksSent).toBeLessThan(25);
    });

    it('drains >256KiB stdout/stderr without deadlock, deduplicates identical applyConfig via mutex+SHA256, times out idle bridge sockets, and rolls back partial bridge binds', async () => {
      // 1. Spawn fake mihomo emitting > 256 KiB stdout & > 64 KiB stderr + counting spawns
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-hardening-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeMihomoPath = path.join(binDir, 'mihomo');
      const spawnCounterPath = path.join(workDir, 'spawn-count.txt');
      const mockMixedPort = await getUnusedHighPort();
      const mockNoisyDnsPort = await getUnusedHighPort();

      const noisyScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const prev = fs.existsSync(${JSON.stringify(spawnCounterPath)})
  ? Number(fs.readFileSync(${JSON.stringify(spawnCounterPath)}, 'utf8'))
  : 0;
fs.writeFileSync(${JSON.stringify(spawnCounterPath)}, String(prev + 1), 'utf8');

// Write 300 KiB to stdout and 80 KiB to stderr BEFORE opening port (would deadlock if pipes weren't drained!)
const outChunk = 'O'.repeat(32768) + '\\n';
for (let i = 0; i < 10; i++) process.stdout.write(outChunk);
const errChunk = 'E'.repeat(16384) + '\\n';
for (let i = 0; i < 5; i++) process.stderr.write(errChunk);

const srv = net.createServer((s) => s.end());
srv.listen(${mockMixedPort}, '127.0.0.1');
`;
      await fsp.writeFile(fakeMihomoPath, noisyScript, { mode: 0o755 });
      await fsp.chmod(fakeMihomoPath, 0o755);

      const sidecar = new MihomoSidecarManager({ workDir });
      sidecarsToStop.push(sidecar);

      const cfg = {
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            binding: {
              mode: 'node' as const,
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mockMixedPort,
              dedicatedDnsPort: mockNoisyDnsPort,
            },
          },
        ],
      };

      // Concurrent applyConfig calls serialize via mutex, and second identical config skips respawn!
      const [r1, r2] = await Promise.all([sidecar.applyConfig(cfg), sidecar.applyConfig(cfg)]);
      expect(r1.running).toBe(true);
      expect(r2.running).toBe(true);
      const countAfterDup = Number(await fsp.readFile(spawnCounterPath, 'utf8'));
      expect(countAfterDup).toBe(1);
      expect(sidecar.getRecentStderr().length).toBeLessThanOrEqual(16 * 1024);
      expect(sidecar.getRecentStderr().length).toBeGreaterThan(0);
      await sidecar.stop();

      // 2. Fallback bridge: 10s (custom 120ms here) handshake timeout destroys idle client socket,
      //    and partial bind failure closes already-bound bridge ports!
      const bridgeWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-bridge-rb-'));
      tempDirs.push(bridgeWorkDir);
      const bridgeSidecar = new MihomoSidecarManager({
        workDir: bridgeWorkDir,
        binaryPath: path.join(bridgeWorkDir, 'no-mihomo'),
        bridgeHandshakeTimeoutMs: 120,
      });
      sidecarsToStop.push(bridgeSidecar);

      const upstreamDummy = http.createServer((_req, res) => res.end('ok'));
      serversToClose.push(upstreamDummy);
      const upstreamPort = await listenOnRandomLocalPort(upstreamDummy);

      const httpNode = createManualProxyNode('manual', {
        name: 'Bridge-Upstream',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        tls: false,
      });

      const freePort1 = await getUnusedHighPort();
      const freeDnsPort1 = await getUnusedHighPort();
      await bridgeSidecar.applyConfig({
        nodes: [httpNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            binding: {
              mode: 'node',
              targetId: httpNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: freePort1,
              dedicatedDnsPort: freeDnsPort1,
            },
          },
        ],
      });

      // Connect idle TCP socket sending 0 bytes -> must close within ~500ms due to 120ms handshake timeout
      await new Promise<void>((resolve, reject) => {
        const idleSock = net.createConnection({ host: '127.0.0.1', port: freePort1 });
        const failTimer = setTimeout(() => {
          idleSock.destroy();
          reject(new Error('Idle bridge socket was not timed out'));
        }, 1000);
        idleSock.once('close', () => {
          clearTimeout(failTimer);
          resolve();
        });
      });

      // Occupy occupiedPort2 externally so the 2nd profile fails foreign listener check;
      // verify newFreePortA is NOT left open!
      const occupiedSrv = net.createServer();
      serversToClose.push(occupiedSrv);
      const occupiedPort2 = await listenOnRandomLocalPort(occupiedSrv);
      const newFreePortA = await getUnusedHighPort();
      const newFreeDnsPortA = await getUnusedHighPort();
      const newFreeDnsPortB = await getUnusedHighPort();

      await expect(
        bridgeSidecar.applyConfig({
          nodes: [httpNode],
          chains: [],
          profileBindings: [
            {
              profileId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
              binding: {
                mode: 'node',
                targetId: httpNode.id,
                expectedCountryCode: null,
                dedicatedMixedPort: newFreePortA,
                dedicatedDnsPort: newFreeDnsPortA,
              },
            },
            {
              profileId: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
              binding: {
                mode: 'node',
                targetId: httpNode.id,
                expectedCountryCode: null,
                dedicatedMixedPort: occupiedPort2,
                dedicatedDnsPort: newFreeDnsPortB,
              },
            },
          ],
        }),
      ).rejects.toThrow(/already occupied by another host process/i);

      expect(bridgeSidecar.isRunning()).toBe(false);
      // Prove newFreePortA is NOT left open after rollback
      const portALeaked = await probeNodeTcpLatency(
        { server: '127.0.0.1', port: newFreePortA },
        300,
        { allowPrivateTestTarget: true },
      );
      expect(portALeaked).toBeNull();
    });

    it('supports win32 mihomo.exe lookup without POSIX X_OK and invokes onUnexpectedExit only on unexpected child death', async () => {
      // 1. win32 lookup checks workDir/bin/mihomo.exe without requiring POSIX +x bit
      const winWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-win-bin-'));
      tempDirs.push(winWorkDir);
      const winBinDir = path.join(winWorkDir, 'bin');
      await fsp.mkdir(winBinDir, { recursive: true });
      const winExePath = path.join(winBinDir, 'mihomo.exe');
      await fsp.writeFile(winExePath, 'stub-exe', { mode: 0o644 });

      const winSidecar = new MihomoSidecarManager({ workDir: winWorkDir });
      expect(winSidecar.findBinaryPath('win32')).toBe(winExePath);

      // 2. onUnexpectedExit fires when running mihomo crashes unexpectedly, NOT on intentional stop()
      const crashWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-crash-cb-'));
      tempDirs.push(crashWorkDir);
      const crashBinDir = path.join(crashWorkDir, 'bin');
      await fsp.mkdir(crashBinDir, { recursive: true });
      const crashBinPath = path.join(crashBinDir, 'mihomo');
      const crashPort = await getUnusedHighPort();
      const crashDnsPort = await getUnusedHighPort();

      const selfCrashScript = `#!${process.execPath}
const net = require('node:net');
let scheduled = false;
const srv = net.createServer((s) => {
  s.end();
  if (!scheduled) {
    scheduled = true;
    setTimeout(() => process.exit(42), 150);
  }
});
srv.listen(${crashPort}, '127.0.0.1');
`;
      await fsp.writeFile(crashBinPath, selfCrashScript, { mode: 0o755 });
      await fsp.chmod(crashBinPath, 0o755);

      const exitEvents: Array<{ code: number | null; signal: NodeJS.Signals | null }> = [];
      let resolveExit!: () => void;
      const exitSeen = new Promise<void>((r) => {
        resolveExit = r;
      });

      const crashSidecar = new MihomoSidecarManager({
        workDir: crashWorkDir,
        onUnexpectedExit: (code, signal) => {
          exitEvents.push({ code, signal });
          resolveExit();
        },
      });
      sidecarsToStop.push(crashSidecar);

      const res = await crashSidecar.applyConfig({
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: crashPort,
              dedicatedDnsPort: crashDnsPort,
            },
          },
        ],
      });
      expect(res.running).toBe(true);

      await exitSeen;
      expect(exitEvents).toEqual([{ code: 42, signal: null }]);
      expect(crashSidecar.isRunning()).toBe(false);

      // 3. Intentional stop() MUST NOT invoke onUnexpectedExit
      const steadyWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-steady-cb-'));
      tempDirs.push(steadyWorkDir);
      const steadyBinDir = path.join(steadyWorkDir, 'bin');
      await fsp.mkdir(steadyBinDir, { recursive: true });
      const steadyBinPath = path.join(steadyBinDir, 'mihomo');
      const steadyPort = await getUnusedHighPort();
      const steadyDnsPort = await getUnusedHighPort();

      const steadyScript = `#!${process.execPath}
const net = require('node:net');
const srv = net.createServer((s) => s.end());
srv.listen(${steadyPort}, '127.0.0.1');
`;
      await fsp.writeFile(steadyBinPath, steadyScript, { mode: 0o755 });
      await fsp.chmod(steadyBinPath, 0o755);

      let unexpectedCalledOnStop = false;
      const steadySidecar = new MihomoSidecarManager({
        workDir: steadyWorkDir,
        onUnexpectedExit: () => {
          unexpectedCalledOnStop = true;
        },
      });
      sidecarsToStop.push(steadySidecar);

      const steadyRes = await steadySidecar.applyConfig({
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: steadyPort,
              dedicatedDnsPort: steadyDnsPort,
            },
          },
        ],
      });
      expect(steadyRes.running).toBe(true);
      await steadySidecar.stop();
      expect(unexpectedCalledOnStop).toBe(false);
    });

    it('includes binary size and mtimeMs in configHash so upgrading mihomo in-place triggers a clean sidecar restart', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-upgrade-bin-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const binPath = path.join(binDir, 'mihomo');
      const versionMarkerPath = path.join(workDir, 'active-version.txt');
      const mockMixedPort = await getUnusedHighPort();
      const mockUpgradeDnsPort = await getUnusedHighPort();

      const makeFakeMihomo = (versionLabel: string, padding = '') => `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
fs.writeFileSync(${JSON.stringify(versionMarkerPath)}, ${JSON.stringify(versionLabel)}, 'utf8');
const srv = net.createServer((s) => s.end());
srv.listen(${mockMixedPort}, '127.0.0.1');
// ${padding}
`;

      await fsp.writeFile(binPath, makeFakeMihomo('v1'), { mode: 0o755 });
      await fsp.chmod(binPath, 0o755);

      const sidecar = new MihomoSidecarManager({ workDir });
      sidecarsToStop.push(sidecar);

      const identicalCfg = {
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: '12121212-1212-4121-8121-121212121212',
            binding: {
              mode: 'node' as const,
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mockMixedPort,
              dedicatedDnsPort: mockUpgradeDnsPort,
            },
          },
        ],
      };

      const resV1 = await sidecar.applyConfig(identicalCfg);
      expect(resV1.running).toBe(true);
      expect(await fsp.readFile(versionMarkerPath, 'utf8')).toBe('v1');

      // Upgrade binary in-place (different size + mtime) and call applyConfig with identical YAML
      await fsp.writeFile(binPath, makeFakeMihomo('v2', 'upgraded-mihomo-binary-payload'), {
        mode: 0o755,
      });
      await fsp.chmod(binPath, 0o755);

      const resV2 = await sidecar.applyConfig(identicalCfg);
      expect(resV2.running).toBe(true);
      expect(await fsp.readFile(versionMarkerPath, 'utf8')).toBe('v2');
      await sidecar.stop();
    });

    it('rejects premature EOF without hanging, brackets bare IPv6 proxyHost, and enforces a single wall-clock deadline in verifyExitThroughProxy', async () => {
      // 1. Raw TCP server that sends partial response headers + incomplete body then abruptly closes
      const truncatedOrigin = net.createServer((sock) => {
        sock.once('data', () => {
          sock.write(
            'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{"ip":"198.51.100.1"',
          );
          sock.destroy();
        });
      });
      serversToClose.push(truncatedOrigin);
      const truncPort = await listenOnRandomLocalPort(truncatedOrigin);

      // Forward-only HTTP proxy (rejects CONNECT with 405, forwards plain HTTP -> exercises executeHttpForwardProxyRequest)
      const forwardOnlyProxy = http.createServer((req, res) => {
        const target = new URL(req.url!);
        const pReq = http.request(target, { method: req.method }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 200, pRes.headers);
          pRes.pipe(res);
          pRes.on('aborted', () => res.destroy());
        });
        pReq.on('error', () => res.destroy());
        req.pipe(pReq);
      });
      forwardOnlyProxy.on('connect', (_req, sock) => {
        sock.write('HTTP/1.1 405 Method Not Allowed\r\n\r\n');
        sock.destroy();
      });
      serversToClose.push(forwardOnlyProxy);
      const forwardProxyPort = await listenOnRandomLocalPort(forwardOnlyProxy);

      const startEof = Date.now();
      const eofResult = await verifyExitThroughProxy({
        mixedPort: forwardProxyPort,
        proxyProtocol: 'http',
        endpointUrls: [`http://127.0.0.1:${truncPort}/geo`],
        timeoutMs: 2500,
      });
      expect(eofResult.ok).toBe(false);
      // Must settle fast on premature EOF rather than hanging until full timeout
      expect(Date.now() - startEof).toBeLessThan(2500);

      // 2. Single wall-clock deadline across redirect + fallback endpoints
      let slowHits = 0;
      const slowServer = http.createServer((req, res) => {
        slowHits += 1;
        setTimeout(() => {
          if (!res.destroyed) {
            if (req.url === '/redir') {
              res.writeHead(302, { Location: '/final' });
              res.end();
            } else {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ ip: '198.51.100.1', timezone: 'UTC' }));
            }
          }
        }, 120);
      });
      serversToClose.push(slowServer);
      const slowPort = await listenOnRandomLocalPort(slowServer);

      const deadlineStart = Date.now();
      const deadlineRes = await verifyExitThroughProxy({
        mixedPort: forwardProxyPort,
        proxyProtocol: 'http',
        endpointUrls: [
          `http://127.0.0.1:${slowPort}/redir`,
          `http://127.0.0.1:${slowPort}/fallback`,
        ],
        timeoutMs: 200,
      });
      const deadlineElapsed = Date.now() - deadlineStart;
      expect(deadlineRes.ok).toBe(false);
      expect(deadlineRes.error).toMatch(/timed out/i);
      expect(slowHits).toBeGreaterThanOrEqual(1);
      expect(deadlineElapsed).toBeLessThan(2500);

      // 3. Bare IPv6 proxyHost ('::1') is properly bracketed without ERR_INVALID_URL
      const unusedPort = await getUnusedHighPort();
      const ipv6Res = await verifyExitThroughProxy({
        proxyHost: '::1',
        mixedPort: unusedPort,
        proxyProtocol: 'http',
        endpointUrls: [`http://127.0.0.1:${truncPort}/geo`],
        timeoutMs: 500,
      });
      expect(ipv6Res.ok).toBe(false);
      expect(ipv6Res.error).not.toMatch(/ERR_INVALID_URL|Invalid URL/i);
    });

    it('hardens sidecar CONNECT/SOCKS5 authority parsing, IPv4-mapped IPv6 encoding, socks5-tls HTTP forwarding, stale mihomo.yaml cleanup, and port-ready failure handling', async () => {
      // 1. parseConnectAuthority strict validation (blocks CRLF smuggling, empty IPv6 host, out-of-range ports)
      expect(parseConnectAuthority('example.com:443')).toEqual({ host: 'example.com', port: 443 });
      expect(parseConnectAuthority('[2001:db8::1]:443')).toEqual({ host: '2001:db8::1', port: 443 });
      expect(parseConnectAuthority('[::ffff:192.0.2.1]:8443')).toEqual({
        host: '::ffff:192.0.2.1',
        port: 8443,
      });
      for (const badAuth of [
        '',
        '[]:443',
        '[::1]',
        '[::1]443',
        '[::1]:0',
        '[::1]:70000',
        '[::1]:443extra',
        'example.com:0',
        'example.com:65536',
        'example.com:443abc',
        'evil.com\r\nX-Injected: 1:443',
        'user@evil.com:443',
        'evil.com/path:443',
      ]) {
        expect(parseConnectAuthority(badAuth)).toBeNull();
      }

      // 2. encodeIpv6Bytes accurately encodes IPv4-mapped IPv6 and standard IPv6 addresses
      expect(encodeIpv6Bytes('::ffff:192.0.2.1').toString('hex')).toBe(
        '00000000000000000000ffffc0000201',
      );
      expect(encodeIpv6Bytes('0:0:0:0:0:ffff:192.0.2.1').toString('hex')).toBe(
        '00000000000000000000ffffc0000201',
      );
      expect(encodeIpv6Bytes('::1').toString('hex')).toBe(
        '00000000000000000000000000000001',
      );
      expect(encodeIpv6Bytes('2001:db8::1').toString('hex')).toBe(
        '20010db8000000000000000000000001',
      );

      // 3. Plain-HTTP forwarding through upstream SOCKS5-TLS proxy (honors tls, sni, skipCertVerify) + stale mihomo.yaml cleanup
      const certDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-sockstls-'));
      tempDirs.push(certDir);
      const keyPath = path.join(certDir, 'key.pem');
      const certPath = path.join(certDir, 'cert.pem');
      execFileSync('openssl', [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-subj',
        '/CN=socks-tls.test',
      ]);

      const geoServer = http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ip: '198.51.100.210',
            country_code: 'JP',
            timezone: 'Asia/Tokyo',
          }),
        );
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      let observedSni: string | undefined;
      const socksTlsUpstream = tls.createServer(
        {
          key: await fsp.readFile(keyPath),
          cert: await fsp.readFile(certPath),
          SNICallback: (servername, cb) => {
            observedSni = servername;
            cb(null);
          },
        },
        (sock) => {
          let stage: 'greet' | 'cmd' | 'stream' = 'greet';
          sock.on('data', (chunk: Buffer) => {
            if (stage === 'greet') {
              stage = 'cmd';
              sock.write(Buffer.from([0x05, 0x00]));
            } else if (stage === 'cmd') {
              stage = 'stream';
              const atyp = chunk[3];
              let host = '127.0.0.1';
              let portOff = 4;
              if (atyp === 0x01) {
                host = `${chunk[4]}.${chunk[5]}.${chunk[6]}.${chunk[7]}`;
                portOff = 8;
              } else if (atyp === 0x03) {
                const len = chunk[4] ?? 0;
                host = chunk.subarray(5, 5 + len).toString('utf8');
                portOff = 5 + len;
              }
              const port = chunk.readUInt16BE(portOff);
              const target = net.connect(port, host, () => {
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                target.pipe(sock);
                sock.pipe(target);
              });
              target.on('error', () => sock.destroy());
            }
          });
        },
      );
      serversToClose.push(socksTlsUpstream);
      const socksTlsPort = await listenOnRandomLocalPort(socksTlsUpstream);

      const bridgeWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-sockstls-work-'));
      tempDirs.push(bridgeWorkDir);
      // Plant a stale mihomo.yaml and verify fallback applyConfig cleans it up
      const staleYamlPath = path.join(bridgeWorkDir, 'mihomo.yaml');
      await fsp.writeFile(staleYamlPath, 'proxies:\n  - password: stale-secret\n', 'utf8');

      const bridgeSidecar = new MihomoSidecarManager({
        workDir: bridgeWorkDir,
        binaryPath: path.join(bridgeWorkDir, 'no-mihomo'),
      });
      sidecarsToStop.push(bridgeSidecar);

      const bridgePort = await getUnusedHighPort();
      const bridgeDnsPort = await getUnusedHighPort();
      const socksTlsNode = {
        ...createManualProxyNode('manual', {
          name: 'JP-SOCKS5-TLS',
          protocol: 'socks5',
          server: '127.0.0.1',
          port: socksTlsPort,
          tls: true,
          sni: 'socks-tls.test',
        }),
        skipCertVerify: true,
      };

      const appliedTls = await bridgeSidecar.applyConfig({
        nodes: [socksTlsNode],
        chains: [],
        profileBindings: [
          {
            profileId: '33333333-3333-4333-8333-333333333333',
            binding: {
              mode: 'node',
              targetId: socksTlsNode.id,
              expectedCountryCode: 'JP',
              dedicatedMixedPort: bridgePort,
              dedicatedDnsPort: bridgeDnsPort,
            },
          },
        ],
      });
      expect(appliedTls.running).toBe(true);
      expect(fs.existsSync(staleYamlPath)).toBe(false);

      // Plain-HTTP request through local bridge -> custom Socks5UpstreamAgent -> SOCKS5-over-TLS!
      const plainHttpBody = await new Promise<string>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: bridgePort,
            method: 'GET',
            path: `http://127.0.0.1:${geoPort}/geo`,
            headers: { Host: `127.0.0.1:${geoPort}` },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
          },
        );
        req.on('error', reject);
        req.end();
      });
      expect(JSON.parse(plainHttpBody)).toMatchObject({ ip: '198.51.100.210', country_code: 'JP' });
      expect(observedSni).toBe('socks-tls.test');

      // 4. Inbound SOCKS5 client with CRLF-smuggled hostname MUST be rejected cleanly
      const socksRejectCode = await new Promise<number>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: bridgePort }, () => {
          sock.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        let step = 0;
        sock.on('data', (chunk: Buffer) => {
          if (step === 0) {
            step = 1;
            const evilHost = Buffer.from('evil.com\r\nX-Smuggled: 1', 'utf8');
            sock.write(
              Buffer.concat([
                Buffer.from([0x05, 0x01, 0x00, 0x03, evilHost.length]),
                evilHost,
                Buffer.from([0x01, 0xbb]),
              ]),
            );
          } else {
            resolve(chunk[1] ?? 0xff);
            sock.destroy();
          }
        });
        sock.on('error', reject);
      });
      expect(socksRejectCode).not.toBe(0x00);

      await bridgeSidecar.stop();

      // 5. Important #12: if mihomo binary stays alive without opening its bound port,
      //    applyConfig returns running=false, does NOT cache lastAppliedHash, and cleans up process + mihomo.yaml
      const hungWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-hung-port-'));
      tempDirs.push(hungWorkDir);
      const hungBinDir = path.join(hungWorkDir, 'bin');
      await fsp.mkdir(hungBinDir, { recursive: true });
      const hungBinPath = path.join(hungBinDir, 'mihomo');
      const neverBoundPort = await getUnusedHighPort();
      const neverBoundDnsPort = await getUnusedHighPort();

      await fsp.writeFile(
        hungBinPath,
        `#!${process.execPath}\nsetInterval(() => {}, 10000);\n`,
        { mode: 0o755 },
      );
      await fsp.chmod(hungBinPath, 0o755);

      const hungSidecar = new MihomoSidecarManager({
        workDir: hungWorkDir,
        portReadyTimeoutMs: 250,
      });
      sidecarsToStop.push(hungSidecar);

      const hungCfg = {
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: '44444444-4444-4444-8444-444444444444',
            binding: {
              mode: 'node' as const,
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: neverBoundPort,
              dedicatedDnsPort: neverBoundDnsPort,
            },
          },
        ],
      };

      const hungRes1 = await hungSidecar.applyConfig(hungCfg);
      expect(hungRes1.running).toBe(false);
      expect(hungSidecar.isRunning()).toBe(false);
      expect(fs.existsSync(hungRes1.configPath)).toBe(false);

      // Second call must NOT hit stale cache returning running=true
      const hungRes2 = await hungSidecar.applyConfig(hungCfg);
      expect(hungRes2.running).toBe(false);
      expect(hungSidecar.isRunning()).toBe(false);
    });

    it('preserves active proxied TCP connections across idempotent fallback applyConfig() calls and compiles per-binding 10.200.12.1 mixed+dns listeners with MATCH,REJECT', async () => {
      // (a) Persistent echo TCP origin behind a live HTTP CONNECT upstream proxy
      const echoServer = net.createServer((sock) => {
        sock.setNoDelay(true);
        sock.on('error', () => sock.destroy());
        sock.on('data', (chunk: Buffer) => {
          sock.write(Buffer.concat([Buffer.from('ECHO:', 'ascii'), chunk]));
        });
      });
      serversToClose.push(echoServer);
      const echoPort = await listenOnRandomLocalPort(echoServer);

      const upstreamHttpProxy = http.createServer((_req, res) => {
        res.writeHead(405);
        res.end();
      });
      upstreamHttpProxy.on('connect', (req, clientSock, head) => {
        const [host, portStr] = (req.url ?? '').split(':');
        const targetPort = Number.parseInt(portStr ?? '', 10);
        const targetSock = net.connect(targetPort, host || '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) targetSock.write(head);
          targetSock.pipe(clientSock);
          clientSock.pipe(targetSock);
        });
        targetSock.on('error', () => clientSock.destroy());
        clientSock.on('error', () => targetSock.destroy());
      });
      serversToClose.push(upstreamHttpProxy);
      const upstreamPort = await listenOnRandomLocalPort(upstreamHttpProxy);

      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-idempotent-fb-'));
      tempDirs.push(workDir);
      const bridgePort = await getUnusedHighPort();
      const idempotentDnsPort = await getUnusedHighPort();

      const upstreamNode = createManualProxyNode('manual', {
        name: 'Idempotent-HTTP-Upstream',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        tls: false,
      });

      const sidecar = new MihomoSidecarManager({
        workDir,
        binaryPath: path.join(workDir, 'absent-mihomo'),
      });
      sidecarsToStop.push(sidecar);

      const cfg = {
        nodes: [upstreamNode],
        chains: [],
        profileBindings: [
          {
            profileId: '55555555-5555-4555-8555-555555555555',
            binding: {
              mode: 'node' as const,
              targetId: upstreamNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: bridgePort,
              dedicatedDnsPort: idempotentDnsPort,
            },
          },
        ],
      };

      const firstApply = await sidecar.applyConfig(cfg);
      expect(firstApply.running).toBe(true);
      expect(firstApply.binaryPath).toBeNull();
      expect(firstApply.fallbackBridgePorts).toEqual([bridgePort]);

      // Establish a live proxied TCP tunnel via HTTP CONNECT through the fallback bridge
      const tunneledSocket = net.createConnection({ host: '127.0.0.1', port: bridgePort });
      tunneledSocket.setNoDelay(true);
      let socketClosed = false;
      tunneledSocket.once('close', () => {
        socketClosed = true;
      });

      const readNextChunk = (sock: net.Socket): Promise<string> =>
        new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            sock.off('data', onData);
            sock.off('error', onErr);
            sock.off('close', onClose);
            reject(new Error('Timed out waiting for tunneled TCP data'));
          }, 3_000);
          const onData = (chunk: Buffer) => {
            cleanup();
            resolve(chunk.toString('utf8'));
          };
          const onErr = (err: Error) => {
            cleanup();
            reject(err);
          };
          const onClose = () => {
            cleanup();
            reject(new Error('Tunneled TCP socket closed unexpectedly'));
          };
          const cleanup = () => {
            clearTimeout(timer);
            sock.off('data', onData);
            sock.off('error', onErr);
            sock.off('close', onClose);
          };
          sock.once('data', onData);
          sock.once('error', onErr);
          sock.once('close', onClose);
        });

      try {
        await new Promise<void>((resolve, reject) => {
          tunneledSocket.once('connect', () => resolve());
          tunneledSocket.once('error', reject);
        });

        const connectReplyPromise = readNextChunk(tunneledSocket);
        tunneledSocket.write(
          `CONNECT 127.0.0.1:${echoPort} HTTP/1.1\r\nHost: 127.0.0.1:${echoPort}\r\n\r\n`,
        );
        const connectReply = await connectReplyPromise;
        expect(connectReply).toContain('HTTP/1.1 200 Connection Established');

        const firstEchoPromise = readNextChunk(tunneledSocket);
        tunneledSocket.write('ping-before-reapply');
        expect(await firstEchoPromise).toBe('ECHO:ping-before-reapply');

        // Re-apply identical config -> MUST short-circuit without closing the open tunneled TCP socket
        const secondApply = await sidecar.applyConfig(cfg);
        expect(secondApply.running).toBe(true);
        expect(secondApply.binaryPath).toBeNull();
        expect(secondApply.fallbackBridgePorts).toEqual([bridgePort]);
        expect(socketClosed).toBe(false);

        const secondEchoPromise = readNextChunk(tunneledSocket);
        tunneledSocket.write('ping-after-reapply');
        expect(await secondEchoPromise).toBe('ECHO:ping-after-reapply');
        expect(socketClosed).toBe(false);
      } finally {
        tunneledSocket.destroy();
      }

      // (b) Multi-profile per-binding listenAddress: '10.200.12.1' emits both mixed and dns listeners
      //     bound strictly to 10.200.12.1:<port> with fail-closed MATCH,REJECT and zero DIRECT rules
      const gwNode = createManualProxyNode('manual', {
        name: 'US-Gateway-Node',
        protocol: 'trojan',
        server: '198.51.100.88',
        port: 443,
        password: 'gw-secret-password',
        tls: true,
        sni: 'gw.example.com',
      });

      const compiledGw = compileMihomoConfig({
        nodes: [gwNode],
        chains: [],
        profileBindings: [
          {
            profileId: '66666666-6666-4666-8666-666666666612',
            listenAddress: '10.200.12.1',
            binding: {
              mode: 'node',
              targetId: gwNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24111,
              dedicatedDnsPort: 34111,
            },
          },
          {
            profileId: '77777777-7777-4777-8777-777777777713',
            listenAddress: '10.200.13.1',
            binding: {
              mode: 'node',
              targetId: gwNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24112,
              dedicatedDnsPort: 34112,
            },
          },
        ],
      });

      const parsedGw = YAML.parse(compiledGw.yaml) as Record<string, unknown>;
      expect(parsedGw.rules).toEqual(['DST-PORT,53,REJECT', 'MATCH,REJECT']);
      expect(JSON.stringify(parsedGw.rules)).not.toContain('DIRECT');
      expect((parsedGw.dns as Record<string, unknown>).listen).toBeUndefined();
      expect((parsedGw.dns as Record<string, unknown>).nameserver).toEqual([
        'https://1.1.1.1/dns-query#US-Gateway-Node',
        'https://8.8.8.8/dns-query#US-Gateway-Node',
      ]);

      const gwListeners = parsedGw.listeners as Array<Record<string, unknown>>;
      const slot12Mixed = gwListeners.find(
        (l) => l.type === 'mixed' && l.listen === '10.200.12.1' && l.port === 24111,
      );
      const slot12Dns = gwListeners.find(
        (l) => l.type === 'tunnel' && l.listen === '10.200.12.1' && l.port === 34111,
      );
      const slot13Mixed = gwListeners.find(
        (l) => l.type === 'mixed' && l.listen === '10.200.13.1' && l.port === 24112,
      );
      const slot13Dns = gwListeners.find(
        (l) => l.type === 'tunnel' && l.listen === '10.200.13.1' && l.port === 34112,
      );

      expect(slot12Mixed).toMatchObject({
        type: 'mixed',
        listen: '10.200.12.1',
        port: 24111,
        udp: true,
        proxy: 'US-Gateway-Node',
      });
      expect(slot12Dns).toMatchObject({
        type: 'tunnel',
        listen: '10.200.12.1',
        port: 34111,
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: '__dns-hijack__',
      });
      expect(slot13Mixed).toMatchObject({
        type: 'mixed',
        listen: '10.200.13.1',
        port: 24112,
        udp: true,
        proxy: 'US-Gateway-Node',
      });
      expect(slot13Dns).toMatchObject({
        type: 'tunnel',
        listen: '10.200.13.1',
        port: 34112,
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: '__dns-hijack__',
      });
      for (const listener of gwListeners) {
        expect(String(listener.proxy).toUpperCase()).not.toBe('DIRECT');
      }
    });

    it('Socks5UpstreamAgent.destroy() and TLS handshake timeout abort in-flight TLS handshakes cleanly without leaking sockets', async () => {
      // 1. Stalled target server: accepts TCP and receives TLS ClientHello without ever replying ServerHello
      const targetSockets = new Set<net.Socket>();
      let onClientHello!: (sock: net.Socket) => void;
      let clientHelloPromise = new Promise<net.Socket>((resolve) => {
        onClientHello = resolve;
      });

      const stalledTargetServer = net.createServer((sock) => {
        targetSockets.add(sock);
        sock.on('error', () => sock.destroy());
        sock.once('close', () => targetSockets.delete(sock));
        sock.once('data', () => {
          onClientHello(sock);
        });
      });
      serversToClose.push(stalledTargetServer);
      const stalledTargetPort = await listenOnRandomLocalPort(stalledTargetServer);

      // 2. Minimal live SOCKS5 upstream server bridging into stalledTargetServer
      const socksRelaySockets = new Set<net.Socket>();
      const socksUpstreamServer = net.createServer((clientSock) => {
        socksRelaySockets.add(clientSock);
        clientSock.on('error', () => clientSock.destroy());
        clientSock.once('close', () => socksRelaySockets.delete(clientSock));

        let phase: 'greeting' | 'connect' | 'piping' = 'greeting';
        let buf = Buffer.alloc(0);

        const onData = (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          if (phase === 'greeting') {
            if (buf.length < 2) return;
            const nmethods = buf[1] ?? 0;
            if (buf.length < 2 + nmethods) return;
            buf = buf.subarray(2 + nmethods);
            phase = 'connect';
            clientSock.write(Buffer.from([0x05, 0x00]));
          }
          if (phase === 'connect') {
            if (buf.length < 10) return;
            const atyp = buf[3];
            let reqLen = 10;
            if (atyp === 0x03) {
              const dLen = buf[4] ?? 0;
              reqLen = 4 + 1 + dLen + 2;
            }
            if (buf.length < reqLen) return;
            const targetPort = buf.readUInt16BE(reqLen - 2);
            const remainder = buf.subarray(reqLen);
            phase = 'piping';
            clientSock.off('data', onData);

            const targetSock = net.connect(targetPort, '127.0.0.1', () => {
              clientSock.write(
                Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]),
              );
              if (remainder.length > 0) targetSock.write(remainder);
              clientSock.pipe(targetSock);
              targetSock.pipe(clientSock);
            });
            socksRelaySockets.add(targetSock);
            targetSock.once('close', () => socksRelaySockets.delete(targetSock));
            targetSock.on('error', () => {
              clientSock.destroy();
              targetSock.destroy();
            });
            clientSock.once('close', () => targetSock.destroy());
          }
        };
        clientSock.on('data', onData);
      });
      serversToClose.push(socksUpstreamServer);
      const socksUpstreamPort = await listenOnRandomLocalPort(socksUpstreamServer);

      const socksNode = createManualProxyNode('manual', {
        name: 'Stalled-TLS-SOCKS5',
        protocol: 'socks5',
        server: '127.0.0.1',
        port: socksUpstreamPort,
        tls: false,
      });

      try {
        // Case A: destroy() immediately aborts an in-flight TLS handshake and closes all tracked sockets
        const activeSockets = new Set<net.Socket>();
        const agent = new Socks5UpstreamAgent(
          socksNode,
          '127.0.0.1',
          stalledTargetPort,
          true,
          10_000,
          activeSockets,
        );

        const connectResultPromise = new Promise<Error | null>((resolve) => {
          agent.createConnection({}, (err) => {
            resolve(err);
          });
        });

        const serverTargetSock = await clientHelloPromise;
        const targetSockClosed = new Promise<void>((resolve) => {
          if (serverTargetSock.destroyed) {
            resolve();
            return;
          }
          serverTargetSock.once('close', () => resolve());
        });
        expect(activeSockets.size).toBeGreaterThanOrEqual(1);

        const destroyStartedAt = Date.now();
        agent.destroy();

        const connectErr = await connectResultPromise;
        await targetSockClosed;

        expect(Date.now() - destroyStartedAt).toBeLessThan(2_500);
        expect(connectErr).toBeInstanceOf(Error);
        expect(connectErr?.message).toMatch(/destroyed/i);
        expect(activeSockets.size).toBe(0);
        expect(targetSockets.size).toBe(0);

        // Case B: TLS handshake timeout aborts stalled TLS handshake automatically and cleans up sockets
        clientHelloPromise = new Promise<net.Socket>((resolve) => {
          onClientHello = resolve;
        });
        const timeoutActiveSockets = new Set<net.Socket>();
        const timeoutAgent = new Socks5UpstreamAgent(
          socksNode,
          '127.0.0.1',
          stalledTargetPort,
          true,
          180,
          timeoutActiveSockets,
        );

        const timeoutErrPromise = new Promise<Error | null>((resolve) => {
          timeoutAgent.createConnection({}, (err) => {
            resolve(err);
          });
        });

        const timeoutTargetSock = await clientHelloPromise;
        const timeoutTargetClosed = new Promise<void>((resolve) => {
          if (timeoutTargetSock.destroyed) {
            resolve();
            return;
          }
          timeoutTargetSock.once('close', () => resolve());
        });

        const timeoutErr = await timeoutErrPromise;
        await timeoutTargetClosed;
        timeoutAgent.destroy();

        expect(timeoutErr).toBeInstanceOf(Error);
        expect(timeoutErr?.message).toMatch(/TLS handshake.*timed out/i);
        expect(timeoutActiveSockets.size).toBe(0);
        expect(targetSockets.size).toBe(0);
      } finally {
        for (const s of targetSockets) s.destroy();
        for (const s of socksRelaySockets) s.destroy();
      }
    });

    it('detects foreign TCP listeners before spawning mihomo, sweeps leftover .yaml files on init/stop with zero-overwrite, and bridges TCP+UDP DNS over fallback proxy/chain (with fail-closed REJECT)', async () => {
      // 1. Crash-recovery sweep on constructor + foreign listener detection in binary mode
      const binWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-foreign-bin-'));
      tempDirs.push(binWorkDir);
      const leftoverWorkYaml = path.join(binWorkDir, 'leftover-crash.yaml');
      await fsp.writeFile(leftoverWorkYaml, 'proxies:\n  - password: crash-secret\n', 'utf8');

      const binDir = path.join(binWorkDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBinPath = path.join(binDir, 'mihomo');
      const spawnedMarker = path.join(binWorkDir, 'was-spawned.txt');
      await fsp.writeFile(
        fakeBinPath,
        `#!${process.execPath}\nrequire('node:fs').writeFileSync(${JSON.stringify(spawnedMarker)}, '1');\nsetInterval(() => {}, 5000);\n`,
        { mode: 0o755 },
      );
      await fsp.chmod(fakeBinPath, 0o755);

      const binSidecar = new MihomoSidecarManager({ workDir: binWorkDir });
      sidecarsToStop.push(binSidecar);
      // Constructor must have swept leftover .yaml immediately
      expect(fs.existsSync(leftoverWorkYaml)).toBe(false);

      const foreignServer = net.createServer((s) => s.end());
      serversToClose.push(foreignServer);
      const foreignPort = await listenOnRandomLocalPort(foreignServer);
      const cleanPort = await getUnusedHighPort();

      await expect(
        binSidecar.applyConfig({
          nodes: [],
          chains: [],
          profileBindings: [
            {
              profileId: '90909090-9090-4909-8909-909090909090',
              binding: {
                mode: 'node',
                targetId: null,
                expectedCountryCode: null,
                dedicatedMixedPort: cleanPort,
                dedicatedDnsPort: foreignPort,
              },
            },
          ],
        }),
      ).rejects.toThrow(`Port ${foreignPort} is already occupied by another host process`);
      expect(fs.existsSync(spawnedMarker)).toBe(false);

      // 2. Fallback TCP + UDP DNS bridge over 2-hop HTTP CONNECT chain + fail-closed REJECT DNS
      let dnsTargetHits = 0;
      const mockDnsOverTcpServer = net.createServer((sock) => {
        let buf = Buffer.alloc(0);
        sock.on('error', () => sock.destroy());
        sock.on('data', (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          while (buf.length >= 2) {
            const qLen = buf.readUInt16BE(0);
            if (buf.length < 2 + qLen) break;
            const query = buf.subarray(2, 2 + qLen);
            buf = buf.subarray(2 + qLen);
            dnsTargetHits += 1;
            // Build synthetic DNS response echoing transaction ID (first 2 bytes) + 'DNS_OK'
            const txId = query.subarray(0, 2);
            const respPayload = Buffer.concat([txId, Buffer.from('DNS_OK', 'ascii')]);
            const respHead = Buffer.allocUnsafe(2);
            respHead.writeUInt16BE(respPayload.length, 0);
            sock.write(Buffer.concat([respHead, respPayload]));
          }
        });
      });
      serversToClose.push(mockDnsOverTcpServer);
      const mockDnsPort = await listenOnRandomLocalPort(mockDnsOverTcpServer);

      const makeConnectRelayServer = () => {
        const srv = http.createServer((_req, res) => {
          res.writeHead(405);
          res.end();
        });
        srv.on('connect', (req, clientSock, head) => {
          const [host, portStr] = (req.url ?? '').split(':');
          const targetSock = net.connect(Number(portStr), host || '127.0.0.1', () => {
            clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            if (head.length > 0) targetSock.write(head);
            targetSock.pipe(clientSock);
            clientSock.pipe(targetSock);
          });
          targetSock.on('error', () => clientSock.destroy());
          clientSock.on('error', () => targetSock.destroy());
        });
        serversToClose.push(srv);
        return srv;
      };

      const hop1Port = await listenOnRandomLocalPort(makeConnectRelayServer());
      const hop2Port = await listenOnRandomLocalPort(makeConnectRelayServer());

      const hop1Node = createManualProxyNode('manual', {
        name: 'DNS-Chain-Hop1',
        protocol: 'http',
        server: '127.0.0.1',
        port: hop1Port,
        tls: false,
      });
      const hop2Node = createManualProxyNode('manual', {
        name: 'DNS-Chain-Hop2',
        protocol: 'http',
        server: '127.0.0.1',
        port: hop2Port,
        tls: false,
      });

      const dnsWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-fb-dns-'));
      tempDirs.push(dnsWorkDir);
      const fbSidecar = new MihomoSidecarManager({
        workDir: dnsWorkDir,
        binaryPath: path.join(dnsWorkDir, 'no-mihomo'),
        fallbackDnsTarget: { host: '127.0.0.1', port: mockDnsPort },
        bridgeHandshakeTimeoutMs: 2_000,
      });
      sidecarsToStop.push(fbSidecar);

      const activeMixedPort = await getUnusedHighPort();
      const activeDnsPort = await getUnusedHighPort();
      const rejectMixedPort = await getUnusedHighPort();
      const rejectDnsPort = await getUnusedHighPort();

      const fbRes = await fbSidecar.applyConfig({
        nodes: [hop1Node, hop2Node],
        chains: [
          {
            id: 'dns-chain-2hop',
            name: 'DNS 2-Hop Chain',
            hopNodeIds: [hop1Node.id, hop2Node.id],
          },
        ],
        profileBindings: [
          {
            profileId: 'a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1',
            binding: {
              mode: 'chain',
              targetId: 'dns-chain-2hop',
              expectedCountryCode: 'US',
              dedicatedMixedPort: activeMixedPort,
              dedicatedDnsPort: activeDnsPort,
            },
          },
          {
            profileId: 'b2b2b2b2-b2b2-4b2b-8b2b-b2b2b2b2b2b2',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: rejectMixedPort,
              dedicatedDnsPort: rejectDnsPort,
            },
          },
        ],
      });

      expect(fbRes.running).toBe(true);
      expect(fbRes.fallbackBridgePorts).toEqual([activeMixedPort]);

      // 2a. UDP DNS query to activeDnsPort -> tunneled via 2-hop HTTP CONNECT DNS-over-TCP!
      const udpReply = await new Promise<Buffer>((resolve, reject) => {
        const client = dgram.createSocket('udp4');
        const timer = setTimeout(() => {
          client.close();
          reject(new Error('Timed out waiting for fallback UDP DNS reply'));
        }, 2_000);
        client.once('message', (msg) => {
          clearTimeout(timer);
          client.close();
          resolve(msg);
        });
        client.once('error', (err) => {
          clearTimeout(timer);
          client.close();
          reject(err);
        });
        const dnsQuery = Buffer.from([0xab, 0xcd, 0x01, 0x00, 0x00, 0x01]);
        client.send(dnsQuery, activeDnsPort, '127.0.0.1');
      });
      expect(udpReply.subarray(0, 2)).toEqual(Buffer.from([0xab, 0xcd]));
      expect(udpReply.subarray(2).toString('ascii')).toBe('DNS_OK');
      expect(dnsTargetHits).toBe(1);

      // 2b. TCP DNS query to activeDnsPort -> tunneled via 2-hop HTTP CONNECT!
      const tcpReply = await new Promise<Buffer>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: activeDnsPort }, () => {
          const payload = Buffer.from([0x12, 0x34, 0x01, 0x00]);
          const frame = Buffer.allocUnsafe(2 + payload.length);
          frame.writeUInt16BE(payload.length, 0);
          payload.copy(frame, 2);
          sock.write(frame);
        });
        let acc = Buffer.alloc(0);
        sock.on('data', (chunk: Buffer) => {
          acc = Buffer.concat([acc, chunk]);
          if (acc.length >= 2) {
            const len = acc.readUInt16BE(0);
            if (acc.length >= 2 + len) {
              sock.destroy();
              resolve(acc.subarray(2, 2 + len));
            }
          }
        });
        sock.on('error', reject);
      });
      expect(tcpReply.subarray(0, 2)).toEqual(Buffer.from([0x12, 0x34]));
      expect(tcpReply.subarray(2).toString('ascii')).toBe('DNS_OK');
      expect(dnsTargetHits).toBe(2);

      // 2c. REJECT DNS port must fail closed immediately (TCP closes with 0 bytes; UDP drops with 0 upstream hits)
      const rejectTcpBytes = await new Promise<number>((resolve) => {
        let bytes = 0;
        const sock = net.createConnection({ host: '127.0.0.1', port: rejectDnsPort }, () => {
          sock.write(Buffer.from([0x00, 0x04, 0xde, 0xad, 0x01, 0x00]));
        });
        sock.on('data', (c: Buffer) => {
          bytes += c.length;
        });
        sock.once('error', () => resolve(bytes));
        sock.once('close', () => resolve(bytes));
      });
      expect(rejectTcpBytes).toBe(0);

      await new Promise<void>((resolve) => {
        const client = dgram.createSocket('udp4');
        client.send(Buffer.from([0xde, 0xad, 0x01, 0x00]), rejectDnsPort, '127.0.0.1', () => {
          setTimeout(() => {
            client.close();
            resolve();
          }, 80);
        });
      });
      expect(dnsTargetHits).toBe(2);

      // 2d. Stopping sidecar closes TCP+UDP DNS ports cleanly so they can be rebound immediately
      await fbSidecar.stop();
      const rebindCheck = net.createServer();
      serversToClose.push(rebindCheck);
      await new Promise<void>((resolve, reject) => {
        rebindCheck.once('error', reject);
        rebindCheck.listen(activeDnsPort, '127.0.0.1', () => resolve());
      });

      // 3. When mihomo binary is absent and ONLY fail-closed REJECT DNS bridges exist (no HTTP/SOCKS5 mixed bridges),
      //    applyConfig().running and sidecar.isRunning() MUST return false across initial & idempotent calls,
      //    and ensureSecurePrivateDir rejects symlinked workDir/runtime directories fail-closed.
      const rejectOnlyWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-reject-only-'));
      tempDirs.push(rejectOnlyWorkDir);
      const rejectOnlySidecar = new MihomoSidecarManager({
        workDir: rejectOnlyWorkDir,
        binaryPath: path.join(rejectOnlyWorkDir, 'no-mihomo'),
      });
      sidecarsToStop.push(rejectOnlySidecar);

      const onlyRejectMixedPort = await getUnusedHighPort();
      const onlyRejectDnsPort = await getUnusedHighPort();
      const rejectOnlyCfg = {
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'c3c3c3c3-c3c3-4c3c-8c3c-c3c3c3c3c3c3',
            binding: {
              mode: 'node' as const,
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: onlyRejectMixedPort,
              dedicatedDnsPort: onlyRejectDnsPort,
            },
          },
        ],
      };

      const rejectApply1 = await rejectOnlySidecar.applyConfig(rejectOnlyCfg);
      expect(rejectApply1.running).toBe(false);
      expect(rejectApply1.fallbackBridgePorts).toEqual([]);
      expect(rejectOnlySidecar.isRunning()).toBe(false);

      const rejectApply2 = await rejectOnlySidecar.applyConfig(rejectOnlyCfg);
      expect(rejectApply2.running).toBe(false);
      expect(rejectOnlySidecar.isRunning()).toBe(false);
      await rejectOnlySidecar.stop();

      // Reject symlinked workDir in ensureSecurePrivateDir
      const realTargetDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-sym-real-'));
      tempDirs.push(realTargetDir);
      const symlinkContainer = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-sym-wrap-'));
      tempDirs.push(symlinkContainer);
      const symlinkWorkDir = path.join(symlinkContainer, 'work-link');
      await fsp.symlink(realTargetDir, symlinkWorkDir);
      const symBinPath = path.join(realTargetDir, 'fake-mihomo');
      await fsp.writeFile(symBinPath, `#!${process.execPath}\nprocess.exit(0);\n`, { mode: 0o755 });
      await fsp.chmod(symBinPath, 0o755);

      const symSidecar = new MihomoSidecarManager({
        workDir: symlinkWorkDir,
        binaryPath: symBinPath,
      });
      sidecarsToStop.push(symSidecar);
      await expect(
        symSidecar.applyConfig({
          nodes: [],
          chains: [],
          profileBindings: [],
        }),
      ).rejects.toThrow(/Insecure runtime directory/i);

      // Verify fallback HTTP/CONNECT 502 error bodies never leak upstream proxy server/port
      const deadUpstreamPort = await getUnusedHighPort();
      const redactMixedPort = await getUnusedHighPort();
      const redactDnsPort = await getUnusedHighPort();
      const redactWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-redact-502-'));
      tempDirs.push(redactWorkDir);
      const redactSidecar = new MihomoSidecarManager({
        workDir: redactWorkDir,
        binaryPath: path.join(redactWorkDir, 'missing-mihomo-bin'),
      });
      sidecarsToStop.push(redactSidecar);

      const deadHttpNode = createManualProxyNode('manual', {
        name: 'Secret-Upstream-Proxy',
        protocol: 'http',
        server: '127.0.0.1',
        port: deadUpstreamPort,
        tls: false,
      });
      await redactSidecar.applyConfig({
        nodes: [deadHttpNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'd4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4',
            binding: {
              mode: 'node',
              targetId: deadHttpNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: redactMixedPort,
              dedicatedDnsPort: redactDnsPort,
            },
          },
        ],
      });

      const http502Body = await new Promise<string>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: redactMixedPort,
            method: 'GET',
            path: 'http://example.com/test',
          },
          (res) => {
            let chunks = '';
            res.setEncoding('utf8');
            res.on('data', (c: string) => {
              chunks += c;
            });
            res.on('end', () => {
              expect(res.statusCode).toBe(502);
              resolve(chunks);
            });
          },
        );
        req.on('error', reject);
        req.end();
      });
      expect(http502Body).toBe('Bad Gateway: upstream proxy connection failed');
      expect(http502Body).not.toContain(String(deadUpstreamPort));
      expect(http502Body).not.toContain('127.0.0.1');
      await redactSidecar.stop();
    });

    it('fails over cleanly across multiple GeoIP endpoints on HTTP 502/429 and reconciles fallback bridges incrementally without dropping unchanged profile listeners', async () => {
      // 1. Multi-provider GeoIP failover (502 -> 429 -> 200 geojs payload)
      const geoServer = http.createServer((req, res) => {
        if (req.url === '/fail-502') {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
          res.end('Bad Gateway');
          return;
        }
        if (req.url === '/fail-429') {
          res.writeHead(429, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: true, reason: 'RateLimited' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ip: '198.51.100.89',
            country: 'United States',
            country_code: 'US',
            organization: 'AS5650 Example ISP',
            timezone: 'America/New_York',
          }),
        );
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      const upstreamHttpProxy = http.createServer((req, res) => {
        const targetUrl = new URL(req.url ?? `http://127.0.0.1:${geoPort}/ok`);
        const upstreamReq = http.request(targetUrl, { method: req.method }, (upstreamRes) => {
          res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
          upstreamRes.pipe(res);
        });
        upstreamReq.on('error', () => {
          res.writeHead(502);
          res.end('upstream error');
        });
        req.pipe(upstreamReq);
      });
      upstreamHttpProxy.on('connect', (req, clientSock, head) => {
        const [host, portStr] = (req.url ?? '').split(':');
        const targetSock = net.connect(Number(portStr), host, () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) targetSock.write(head);
          targetSock.pipe(clientSock);
          clientSock.pipe(targetSock);
        });
        targetSock.on('error', () => clientSock.destroy());
        clientSock.on('error', () => targetSock.destroy());
      });
      serversToClose.push(upstreamHttpProxy);
      const upstreamPort = await listenOnRandomLocalPort(upstreamHttpProxy);

      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-incremental-bridge-'));
      tempDirs.push(workDir);
      const sidecar = new MihomoSidecarManager({
        workDir,
        binaryPath: path.join(workDir, 'nonexistent-mihomo'),
      });
      sidecarsToStop.push(sidecar);

      const nodeA = createManualProxyNode('manual', {
        name: 'Node-A',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        tls: false,
      });
      const nodeB = createManualProxyNode('manual', {
        name: 'Node-B',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
        tls: false,
      });

      const mixedA = await getUnusedHighPort();
      const dnsA = await getUnusedHighPort();
      const mixedB = await getUnusedHighPort();
      const dnsB = await getUnusedHighPort();

      await sidecar.applyConfig({
        nodes: [nodeA, nodeB],
        chains: [],
        profileBindings: [
          {
            profileId: '11111111-1111-4111-8111-111111111111',
            binding: {
              mode: 'node',
              targetId: nodeA.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedA,
              dedicatedDnsPort: dnsA,
            },
          },
        ],
      });

      // Open a persistent CONNECT tunnel on mixedA BEFORE adding profile B
      const holdServer = net.createServer((sock) => {
        sock.on('data', (chunk) => sock.write(chunk));
      });
      serversToClose.push(holdServer);
      const holdPort = await listenOnRandomLocalPort(holdServer);

      const liveTunnelSock = await new Promise<net.Socket>((resolve, reject) => {
        const sock = net.connect(mixedA, '127.0.0.1', () => {
          sock.write(`CONNECT 127.0.0.1:${holdPort} HTTP/1.1\r\nHost: 127.0.0.1:${holdPort}\r\n\r\n`);
        });
        let headerBuf = '';
        const onData = (chunk: Buffer) => {
          headerBuf += chunk.toString('utf8');
          if (headerBuf.includes('\r\n\r\n')) {
            sock.off('data', onData);
            if (headerBuf.startsWith('HTTP/1.1 200')) resolve(sock);
            else reject(new Error(`Unexpected CONNECT response: ${headerBuf}`));
          }
        };
        sock.on('data', onData);
        sock.once('error', reject);
      });

      try {
        let tunnelDropped = false;
        liveTunnelSock.once('close', () => {
          tunnelDropped = true;
        });

        // Add profile B -> must NOT tear down or disrupt mixedA's live tunnel!
        await sidecar.applyConfig({
          nodes: [nodeA, nodeB],
          chains: [],
          profileBindings: [
            {
              profileId: '11111111-1111-4111-8111-111111111111',
              binding: {
                mode: 'node',
                targetId: nodeA.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedA,
                dedicatedDnsPort: dnsA,
              },
            },
            {
              profileId: '22222222-2222-4222-8222-222222222222',
              binding: {
                mode: 'node',
                targetId: nodeB.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedB,
                dedicatedDnsPort: dnsB,
              },
            },
          ],
        });

        expect(tunnelDropped).toBe(false);
        const echoReply = await new Promise<string>((resolve, reject) => {
          liveTunnelSock.once('data', (chunk) => resolve(chunk.toString('utf8')));
          liveTunnelSock.once('error', reject);
          liveTunnelSock.write('PING_STILL_ALIVE');
        });
        expect(echoReply).toBe('PING_STILL_ALIVE');

        // Verify multi-endpoint GeoIP failover on mixedB (502 -> 429 -> 200)
        const egress = await verifyExitThroughProxy({
          mixedPort: mixedB,
          expectedCountryCode: 'US',
          endpointUrls: [
            `http://127.0.0.1:${geoPort}/fail-502`,
            `http://127.0.0.1:${geoPort}/fail-429`,
            `http://127.0.0.1:${geoPort}/ok`,
          ],
        });
        expect(egress.ok).toBe(true);
        expect(egress.exitIp).toBe('198.51.100.89');
        expect(egress.countryCode).toBe('US');
        expect(egress.timezone).toBe('America/New_York');
        expect(egress.asn).toBe('AS5650 Example ISP');
      } finally {
        liveTunnelSock.destroy();
        await sidecar.stop();
      }
    });

    it('survives slow/hanging GeoIP providers #1 & #2 via #3, normalizes nil/bogon/string-error payloads without ZodError, and prefers IPv4 with fallback in probeNodeTcpLatency', async () => {
      const geoHits: string[] = [];
      const hangingResponses: http.ServerResponse[] = [];

      const geoServer = http.createServer((req, res) => {
        geoHits.push(req.url ?? '');
        if (req.url === '/hang-1' || req.url === '/hang-2') {
          // Never respond -> simulates blackholed ipwho.is & ipinfo.io
          hangingResponses.push(res);
          return;
        }
        if (req.url === '/geojs-ok') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ip: '198.51.100.77',
              country: 'United States',
              country_code: 'US',
              asn: 'nil',
              organization_name: 'Cloudflare Warp Org',
              timezone: 'America/Chicago',
            }),
          );
          return;
        }
        if (req.url === '/nil-country') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ip: '198.51.100.78',
              country: 'nil',
              country_code: 'nil',
              city: 'Unknown',
              asn: 'Unknown',
              timezone: 'America/New_York',
            }),
          );
          return;
        }
        if (req.url === '/usa-3letter') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ip: '198.51.100.79',
              country_code: 'USA',
              country: 'N/A',
              timezone: 'America/Denver',
            }),
          );
          return;
        }
        if (req.url === '/bogon') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ip: '127.0.0.1', bogon: true }));
          return;
        }
        if (req.url === '/string-error') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Monthly quota exceeded' }));
          return;
        }
        if (req.url === '/explicit-de') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ip: '198.51.100.80',
              country_code: 'DE',
              timezone: 'Europe/Berlin',
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      const forwardProxy = http.createServer((req, res) => {
        const targetUrl = new URL(req.url ?? '/', `http://127.0.0.1:${geoPort}`);
        const pReq = http.request(targetUrl, { method: req.method }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 502, pRes.headers);
          pRes.pipe(res);
        });
        pReq.on('error', () => {
          if (!res.headersSent) res.writeHead(502);
          res.end();
        });
        res.on('close', () => pReq.destroy());
        req.pipe(pReq);
      });
      forwardProxy.on('connect', (req, clientSock, head) => {
        const [host, portStr] = (req.url ?? '').split(':');
        const targetSock = net.connect(Number(portStr), host || '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) targetSock.write(head);
          targetSock.pipe(clientSock);
          clientSock.pipe(targetSock);
        });
        targetSock.on('error', () => clientSock.destroy());
        clientSock.on('error', () => targetSock.destroy());
      });
      serversToClose.push(forwardProxy);
      const proxyPort = await listenOnRandomLocalPort(forwardProxy);

      try {
        // 1. Slow/hanging endpoints #1 & #2 MUST NOT starve endpoint #3 (get.geojs.io)
        const slowFailover = await verifyExitThroughProxy({
          mixedPort: proxyPort,
          expectedCountryCode: 'US',
          timeoutMs: 1200,
          endpointUrls: [
            `http://127.0.0.1:${geoPort}/hang-1`,
            `http://127.0.0.1:${geoPort}/hang-2`,
            `http://127.0.0.1:${geoPort}/geojs-ok`,
            `http://127.0.0.1:${geoPort}/nil-country`,
          ],
        });
        expect(slowFailover.ok).toBe(true);
        expect(slowFailover.exitIp).toBe('198.51.100.77');
        expect(slowFailover.countryCode).toBe('US');
        expect(slowFailover.asn).toBe('Cloudflare Warp Org');
        expect(slowFailover.timezone).toBe('America/Chicago');

        // 2. bogon: true, string error, country_code: "nil", and "USA" failover cleanly when expectedCountryCode='US'
        const bogonNilFailover = await verifyExitThroughProxy({
          mixedPort: proxyPort,
          expectedCountryCode: 'US',
          endpointUrls: [
            `http://127.0.0.1:${geoPort}/bogon`,
            `http://127.0.0.1:${geoPort}/string-error`,
            `http://127.0.0.1:${geoPort}/nil-country`,
            `http://127.0.0.1:${geoPort}/usa-3letter`,
            `http://127.0.0.1:${geoPort}/geojs-ok`,
          ],
        });
        expect(bogonNilFailover.ok).toBe(true);
        expect(bogonNilFailover.countryCode).toBe('US');

        // 3. Without expectedCountryCode, country_code: "nil" normalizes to null (no ZodError!)
        const nilNoExpected = await verifyExitThroughProxy({
          mixedPort: proxyPort,
          localeMode: 'en_US',
          endpointUrls: [`http://127.0.0.1:${geoPort}/nil-country`],
        });
        expect(nilNoExpected.ok).toBe(true);
        expect(nilNoExpected.countryCode).toBeNull();
        expect(nilNoExpected.city).toBeNull();
        expect(nilNoExpected.asn).toBeNull();
        expect(nilNoExpected.timezone).toBe('America/New_York');

        // 4. Explicit 2-letter country mismatch ('DE' !== 'US') still fails closed immediately without hitting fallback
        geoHits.length = 0;
        const explicitMismatch = await verifyExitThroughProxy({
          mixedPort: proxyPort,
          expectedCountryCode: 'US',
          endpointUrls: [
            `http://127.0.0.1:${geoPort}/explicit-de`,
            `http://127.0.0.1:${geoPort}/geojs-ok`,
          ],
        });
        expect(explicitMismatch.ok).toBe(false);
        expect(explicitMismatch.countryCode).toBe('DE');
        expect(geoHits).toEqual(['/explicit-de']);
      } finally {
        for (const r of hangingResponses) {
          r.destroy();
        }
      }

      // 5. probeNodeTcpLatency prefers IPv4 over IPv6 and falls back across resolved records
      const connectAttempts: Array<{ host?: string; port?: number; family?: number }> = [];
      const lookupSpy = vi
        .spyOn(dns.promises, 'lookup')
        .mockResolvedValueOnce([
          { address: '2001:db8::1', family: 6 },
          { address: '203.0.113.10', family: 4 },
          { address: '203.0.113.11', family: 4 },
        ] as unknown as dns.LookupAddress[]);

      try {
        const latencyMs = await probeNodeTcpLatency(
          { server: 'dualstack.example.com', port: 443 },
          1500,
          {
            connectImpl: (opts) => {
              const tcpOpts = opts as net.TcpNetConnectOpts;
              connectAttempts.push({
                host: tcpOpts.host,
                port: tcpOpts.port,
                family: tcpOpts.family,
              });
              const fakeSock = new net.Socket();
              queueMicrotask(() => {
                if (tcpOpts.host === '203.0.113.11') {
                  fakeSock.emit('connect');
                } else {
                  fakeSock.emit('error', new Error('ECONNREFUSED'));
                }
              });
              return fakeSock;
            },
          },
        );
        expect(latencyMs).not.toBeNull();
        // Tried IPv4 records first (203.0.113.10 failed -> fell back to 203.0.113.11 -> succeeded before touching IPv6!)
        expect(connectAttempts.map((a) => a.host)).toEqual([
          '203.0.113.10',
          '203.0.113.11',
        ]);
        expect(connectAttempts[0]?.family).toBe(4);
      } finally {
        lookupSpy.mockRestore();
      }
    });

    it('reconciles per-profile Mihomo instances incrementally, preserves running Profile A on Profile B port-conflict or startup crash, and guards SocketByteReader on ended sockets', async () => {
      // 1. SocketByteReader safety when socket has already emitted 'end' with buffered remainder
      const serverChunks: Buffer[] = [];
      let resolveHalfClosed!: () => void;
      const halfClosedDone = new Promise<void>((r) => {
        resolveHalfClosed = r;
      });
      const halfCloseServer = net.createServer((srvSock) => {
        srvSock.write(Buffer.from('PARTIAL_DATA', 'ascii'));
        srvSock.end();
        srvSock.on('data', (c) => serverChunks.push(c));
        srvSock.once('close', () => resolveHalfClosed());
      });
      serversToClose.push(halfCloseServer);
      const halfClosePort = await listenOnRandomLocalPort(halfCloseServer);

      await new Promise<void>((resolve, reject) => {
        const clientSock = net.createConnection({ host: '127.0.0.1', port: halfClosePort });
        const reader = new SocketByteReader(clientSock);
        // Attempt to read more bytes than server sent before FIN
        void reader
          .readExact(64, 1000)
          .then(() => reject(new Error('Expected premature socket close error')))
          .catch((err: unknown) => {
            try {
              expect(String(err)).toMatch(/closed prematurely/i);
              expect(clientSock.readableEnded).toBe(true);
              // Neither detachAndUnshiftRemainder() nor detachOnly() may throw ERR_STREAM_UNSHIFT_AFTER_END_EVENT!
              expect(() => reader.detachAndUnshiftRemainder()).not.toThrow();
              expect(() => reader.detachOnly()).not.toThrow();
              clientSock.destroy();
              resolve();
            } catch (assertErr) {
              clientSock.destroy();
              reject(assertErr);
            }
          });
      });
      await halfClosedDone;
      expect(serverChunks).toEqual([]);

      // 2. Per-profile isolated Mihomo binary reconciliation + foreign port-conflict & crash resilience
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-incremental-bin-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeMihomoPath = path.join(binDir, 'mihomo');

      const mixedA = await getUnusedHighPort();
      const dnsA = await getUnusedHighPort();
      const crashMixedB = await getUnusedHighPort();
      const crashDnsB = await getUnusedHighPort();
      const healthyMixedB = await getUnusedHighPort();
      const healthyDnsB = await getUnusedHighPort();

      // Fake mihomo parses `port: <N>` lines from `-f <configPath>` and opens TCP echo servers on each mixed port
      // (unless port === crashMixedB, where it writes actionable stderr and exits 1!)
      const multiInstanceScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';
const portMatches = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)].map((m) => Number(m[1]));
if (portMatches.includes(${crashMixedB})) {
  process.stderr.write('FATAL: mock mihomo failed to initialize outbound on port ${crashMixedB}\\n');
  process.exit(1);
}
for (const p of portMatches) {
  const srv = net.createServer((sock) => {
    sock.on('data', (chunk) => sock.write(chunk));
  });
  srv.listen(p, '127.0.0.1');
}
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeMihomoPath, multiInstanceScript, { mode: 0o755 });
      await fsp.chmod(fakeMihomoPath, 0o755);

      const sidecar = new MihomoSidecarManager({
        workDir,
        portReadyTimeoutMs: 1_500,
      });
      sidecarsToStop.push(sidecar);

      const bindingA = {
        profileId: 'aaaa0000-0000-4000-8000-000000000001',
        binding: {
          mode: 'node' as const,
          targetId: null,
          expectedCountryCode: null,
          dedicatedMixedPort: mixedA,
          dedicatedDnsPort: dnsA,
        },
      };

      const resA = await sidecar.applyConfig({
        nodes: [],
        chains: [],
        profileBindings: [bindingA],
      });
      expect(resA.running).toBe(true);
      const pidA = sidecar.getPid();
      expect(pidA).not.toBeNull();

      // Open a persistent TCP socket to Profile A's mihomo listener
      const liveSockA = await new Promise<net.Socket>((resolve, reject) => {
        const s = net.createConnection({ host: '127.0.0.1', port: mixedA }, () => resolve(s));
        s.once('error', reject);
      });

      try {
        let sockADropped = false;
        liveSockA.once('close', () => {
          sockADropped = true;
        });

        // 2a. Foreign port collision on new Profile B MUST throw WITHOUT killing Profile A!
        const foreignSrv = net.createServer((s) => s.end());
        serversToClose.push(foreignSrv);
        const foreignPort = await listenOnRandomLocalPort(foreignSrv);
        const freeDnsForForeign = await getUnusedHighPort();

        await expect(
          sidecar.applyConfig({
            nodes: [],
            chains: [],
            profileBindings: [
              bindingA,
              {
                profileId: 'bbbb0000-0000-4000-8000-000000000002',
                binding: {
                  mode: 'node',
                  targetId: null,
                  expectedCountryCode: null,
                  dedicatedMixedPort: foreignPort,
                  dedicatedDnsPort: freeDnsForForeign,
                },
              },
            ],
          }),
        ).rejects.toThrow(`Port ${foreignPort} is already occupied by another host process`);

        expect(sidecar.isRunning()).toBe(true);
        expect(sidecar.getPid()).toBe(pidA);
        expect(sockADropped).toBe(false);

        // 2b. Startup crash on new Profile B MUST throw Error including recentStderr WITHOUT killing Profile A!
        await expect(
          sidecar.applyConfig({
            nodes: [],
            chains: [],
            profileBindings: [
              bindingA,
              {
                profileId: 'cccc0000-0000-4000-8000-000000000003',
                binding: {
                  mode: 'node',
                  targetId: null,
                  expectedCountryCode: null,
                  dedicatedMixedPort: crashMixedB,
                  dedicatedDnsPort: crashDnsB,
                },
              },
            ],
          }),
        ).rejects.toThrow(/FATAL: mock mihomo failed to initialize outbound/);

        expect(sidecar.isRunning()).toBe(true);
        expect(sidecar.getPid()).toBe(pidA);
        expect(sockADropped).toBe(false);

        // 2c. Adding healthy Profile B succeeds incrementally while Profile A keeps exact same PID & open socket!
        const resAB = await sidecar.applyConfig({
          nodes: [],
          chains: [],
          profileBindings: [
            bindingA,
            {
              profileId: 'dddd0000-0000-4000-8000-000000000004',
              binding: {
                mode: 'node',
                targetId: null,
                expectedCountryCode: null,
                dedicatedMixedPort: healthyMixedB,
                dedicatedDnsPort: healthyDnsB,
              },
            },
          ],
        });
        expect(resAB.running).toBe(true);
        expect(sidecar.getPid()).toBe(pidA);
        expect(sockADropped).toBe(false);

        const echoFromA = await new Promise<string>((resolve, reject) => {
          liveSockA.once('data', (c) => resolve(c.toString('utf8')));
          liveSockA.once('error', reject);
          liveSockA.write('PROFILE_A_UNINTERRUPTED');
        });
        expect(echoFromA).toBe('PROFILE_A_UNINTERRUPTED');

        // Verify Profile B's port is also live
        const bLatency = await probeNodeTcpLatency(
          { server: '127.0.0.1', port: healthyMixedB },
          1000,
          { allowPrivateTestTarget: true },
        );
        expect(bLatency).not.toBeNull();

        // 2d. Removing Profile B stops Profile B cleanly while keeping Profile A untouched
        await sidecar.applyConfig({
          nodes: [],
          chains: [],
          profileBindings: [bindingA],
        });
        expect(sidecar.isRunning()).toBe(true);
        expect(sidecar.getPid()).toBe(pidA);
        expect(sockADropped).toBe(false);
      } finally {
        liveSockA.destroy();
        await sidecar.stop();
      }

      // 3. Fallback mode endpointsToProbe skips unbound/VLESS mixed ports (only probes desired fallback specs)
      //    and connectViaUpstreamHops shares a single deadlineMs across all hops
      const fbWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-fb-probe-deadline-'));
      tempDirs.push(fbWorkDir);
      const foreignMixedForUnbound = net.createServer((s) => s.end());
      serversToClose.push(foreignMixedForUnbound);
      const occupiedUnboundMixedPort = await listenOnRandomLocalPort(foreignMixedForUnbound);
      const unboundDnsPort = await getUnusedHighPort();

      const slowHopServer = net.createServer((sock) => {
        // Accepts TCP, delays 110ms before replying 200 to CONNECT so 2 hops (220ms) exceed 180ms single deadline
        sock.once('data', () => {
          setTimeout(() => {
            if (!sock.destroyed) {
              sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            }
          }, 110);
        });
      });
      serversToClose.push(slowHopServer);
      const slowHopPort = await listenOnRandomLocalPort(slowHopServer);

      const hopA = createManualProxyNode('manual', {
        name: 'Slow-Hop-A',
        protocol: 'http',
        server: '127.0.0.1',
        port: slowHopPort,
        tls: false,
      });
      const hopB = createManualProxyNode('manual', {
        name: 'Slow-Hop-B',
        protocol: 'http',
        server: '127.0.0.1',
        port: slowHopPort,
        tls: false,
      });

      const chainMixedPort = await getUnusedHighPort();
      const chainDnsPort = await getUnusedHighPort();
      const fbSidecar = new MihomoSidecarManager({
        workDir: fbWorkDir,
        binaryPath: path.join(fbWorkDir, 'absent-mihomo'),
        bridgeHandshakeTimeoutMs: 180,
      });
      sidecarsToStop.push(fbSidecar);

      const fbApplied = await fbSidecar.applyConfig({
        nodes: [hopA, hopB],
        chains: [{ id: 'slow-2hop', name: 'Slow 2-Hop', hopNodeIds: [hopA.id, hopB.id] }],
        profileBindings: [
          {
            profileId: 'eeee0000-0000-4000-8000-000000000005',
            binding: {
              mode: 'node',
              targetId: null, // unbound -> not in desiredMixedSpecs!
              expectedCountryCode: null,
              dedicatedMixedPort: occupiedUnboundMixedPort,
              dedicatedDnsPort: unboundDnsPort,
            },
          },
          {
            profileId: 'ffff0000-0000-4000-8000-000000000006',
            binding: {
              mode: 'chain',
              targetId: 'slow-2hop',
              expectedCountryCode: null,
              dedicatedMixedPort: chainMixedPort,
              dedicatedDnsPort: chainDnsPort,
            },
          },
        ],
      });
      expect(fbApplied.running).toBe(true);
      expect(fbApplied.fallbackBridgePorts).toEqual([chainMixedPort]);

      // Dialing through 2 slow hops (110ms + 110ms > 180ms total budget) must fail within single deadline
      const chainStart = Date.now();
      const chainConnectStatus = await new Promise<string>((resolve) => {
        const s = net.createConnection({ host: '127.0.0.1', port: chainMixedPort }, () => {
          s.write('CONNECT 198.51.100.1:80 HTTP/1.1\r\nHost: 198.51.100.1:80\r\n\r\n');
        });
        let data = '';
        s.on('data', (c) => {
          data += c.toString('utf8');
        });
        s.once('close', () => resolve(data));
        s.once('error', () => resolve(data));
      });
      expect(Date.now() - chainStart).toBeLessThan(2500);
      expect(chainConnectStatus).not.toContain('200 Connection Established');
      await fbSidecar.stop();
    });

    it('enforces Wave 1C compiler DNS anti-leak, TCP-only :53 __dns-hijack__, and chain compatibility validation', () => {
      const httpNode = createManualProxyNode('manual', {
        name: 'TCP-Only-HTTP',
        protocol: 'http',
        server: '198.51.100.10',
        port: 8080,
        tls: false,
      });
      const sshNode = createManualProxyNode('manual', {
        name: 'TCP-Only-SSH',
        protocol: 'ssh',
        server: '198.51.100.11',
        port: 22,
        username: 'ops',
        password: 'pw',
        tls: false,
      });
      const socksNode = createManualProxyNode('manual', {
        name: 'UDP-SOCKS5',
        protocol: 'socks5',
        server: '198.51.100.12',
        port: 1080,
        tls: false,
      });
      const hy2Node = createManualProxyNode('manual', {
        name: 'QUIC-Hy2',
        protocol: 'hysteria2',
        server: '198.51.100.13',
        port: 443,
        password: 'hy2pw',
        tls: true,
      });
      const tuicNode = createManualProxyNode('manual', {
        name: 'QUIC-TUIC',
        protocol: 'tuic',
        server: '198.51.100.14',
        port: 443,
        username: '11111111-2222-4333-8444-555555555555',
        password: 'tuicpw',
        tls: true,
      });

      // 1. validateProxyChainCompatibility checks
      expect(validateProxyChainCompatibility([])).toMatchObject({ valid: false });
      expect(validateProxyChainCompatibility([socksNode])).toMatchObject({ valid: false });
      expect(validateProxyChainCompatibility([socksNode, socksNode])).toMatchObject({
        valid: false,
        reason: expect.stringMatching(/duplicate/i),
      });
      expect(validateProxyChainCompatibility([httpNode, hy2Node])).toMatchObject({
        valid: false,
        reason: expect.stringMatching(/hysteria2.*http/i),
      });
      expect(validateProxyChainCompatibility([sshNode, tuicNode])).toMatchObject({
        valid: false,
        reason: expect.stringMatching(/tuic.*ssh/i),
      });
      expect(validateProxyChainCompatibility([httpNode, socksNode, hy2Node])).toMatchObject({
        valid: false,
        reason: expect.stringMatching(/hysteria2.*http/i),
      });
      expect(validateProxyChainCompatibility([socksNode, hy2Node])).toEqual({ valid: true });
      expect(validateProxyChainCompatibility([hy2Node, httpNode])).toEqual({ valid: true });

      // 2. Single-profile TCP-only binding tags dns.nameserver with #target and routes dns listener via __dns-hijack__
      const singleHttpCompiled = compileMihomoConfig({
        nodes: [httpNode],
        chains: [],
        profileBindings: [
          {
            profileId: '11111111-1111-4111-8111-000000000001',
            binding: {
              mode: 'node',
              targetId: httpNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24120,
              dedicatedDnsPort: 34120,
            },
          },
        ],
      });
      const httpDoc = YAML.parse(singleHttpCompiled.yaml) as Record<string, unknown>;
      const httpDns = httpDoc.dns as Record<string, unknown>;
      expect(httpDns['proxy-server-nameserver']).not.toContain('system');
      expect(httpDns['default-nameserver']).toEqual(['1.1.1.1', '8.8.8.8', '9.9.9.9']);
      expect(httpDns.nameserver).toEqual([
        'https://1.1.1.1/dns-query#TCP-Only-HTTP',
        'https://8.8.8.8/dns-query#TCP-Only-HTTP',
      ]);
      const httpProxies = httpDoc.proxies as Array<Record<string, unknown>>;
      expect(httpProxies).toContainEqual({ name: '__dns-hijack__', type: 'dns' });
      const httpListeners = httpDoc.listeners as Array<Record<string, unknown>>;
      expect(httpListeners.find((l) => l.type === 'mixed')?.proxy).toBe('TCP-Only-HTTP');
      expect(httpListeners.find((l) => l.type === 'tunnel')).toMatchObject({
        name: 'dns-11111111',
        type: 'tunnel',
        port: 34120,
        listen: '127.0.0.1',
        network: ['tcp', 'udp'],
        target: '1.1.1.1:53',
        proxy: '__dns-hijack__',
      });

      // 3. Single-profile SOCKS5 binding ALSO hijacks DNS via __dns-hijack__ to encrypted DoH (zero plaintext :53 egress)
      const singleUdpCompiled = compileMihomoConfig({
        nodes: [socksNode],
        chains: [],
        profileBindings: [
          {
            profileId: '22222222-2222-4222-8222-000000000002',
            binding: {
              mode: 'node',
              targetId: socksNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24121,
              dedicatedDnsPort: 34121,
            },
          },
        ],
      });
      const udpDoc = YAML.parse(singleUdpCompiled.yaml) as Record<string, unknown>;
      expect((udpDoc.dns as Record<string, unknown>).nameserver).toEqual([
        'https://1.1.1.1/dns-query#UDP-SOCKS5',
        'https://8.8.8.8/dns-query#UDP-SOCKS5',
      ]);
      expect((udpDoc.dns as Record<string, unknown>)['fallback-filter']).toEqual({ geoip: false });
      expect(udpDoc.proxies as Array<Record<string, unknown>>).toContainEqual({
        name: '__dns-hijack__',
        type: 'dns',
      });
      expect(
        (udpDoc.listeners as Array<Record<string, unknown>>).find((l) => l.type === 'tunnel')
          ?.proxy,
      ).toBe('__dns-hijack__');

      // 4. Incompatible QUIC-over-TCP chain in compileMihomoConfig emits structured warning and fails closed to REJECT
      const badChainCompiled = compileMihomoConfig({
        nodes: [httpNode, hy2Node],
        chains: [
          {
            id: 'bad-quic-over-http',
            name: 'Invalid Hy2 over HTTP',
            hopNodeIds: [httpNode.id, hy2Node.id],
          },
        ],
        profileBindings: [
          {
            profileId: '33333333-3333-4333-8333-000000000003',
            binding: {
              mode: 'chain',
              targetId: 'bad-quic-over-http',
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24122,
              dedicatedDnsPort: 34122,
            },
          },
        ],
      });
      expect(badChainCompiled.warnings).toHaveLength(1);
      expect(badChainCompiled.warnings[0]).toMatch(/hysteria2.*http/i);
      const badChainDoc = YAML.parse(badChainCompiled.yaml) as Record<string, unknown>;
      for (const l of badChainDoc.listeners as Array<Record<string, unknown>>) {
        expect(l.proxy).toBe('REJECT');
      }
      expect((badChainDoc.dns as Record<string, unknown>).enable).toBe(false);
      expect((badChainDoc.dns as Record<string, unknown>).nameserver).toEqual(['127.0.0.1']);
    });

    it('passes scoped MihomoUnexpectedExitContext and wipes per-instance dataDir on unexpected crash', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-exit-ctx-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBinPath = path.join(binDir, 'mihomo');

      const mixedA = await getUnusedHighPort();
      const dnsA = await getUnusedHighPort();
      const mixedB = await getUnusedHighPort();
      const dnsB = await getUnusedHighPort();
      const dataDirRecordPath = path.join(workDir, 'b-datadir.txt');

      const crashScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const dIdx = process.argv.indexOf('-d');
const fIdx = process.argv.indexOf('-f');
const dataDir = dIdx !== -1 ? process.argv[dIdx + 1] : '';
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';
const portMatches = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)].map((m) => Number(m[1]));
if (dataDir) {
  fs.writeFileSync(path.join(dataDir, 'cache.db'), 'state');
}
for (const p of portMatches) {
  const srv = net.createServer((sock) => {
    sock.end();
    if (p === ${mixedB}) {
      process.stderr.write('PANIC: profile-B fatal crash on port ${mixedB}\\n');
      setTimeout(() => process.exit(77), 60);
    }
  });
  srv.listen(p, '127.0.0.1');
}
if (portMatches.includes(${mixedB})) {
  fs.writeFileSync(${JSON.stringify(dataDirRecordPath)}, dataDir, 'utf8');
}
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBinPath, crashScript, { mode: 0o755 });
      await fsp.chmod(fakeBinPath, 0o755);

      const events: Array<{
        code: number | null;
        signal: NodeJS.Signals | null;
        context?: MihomoUnexpectedExitContext;
      }> = [];
      let resolveCrash!: () => void;
      const crashPromise = new Promise<void>((r) => {
        resolveCrash = r;
      });

      const sidecar = new MihomoSidecarManager({
        workDir,
        onUnexpectedExit: (code, signal, context) => {
          events.push({ code, signal, context });
          resolveCrash();
        },
      });
      sidecarsToStop.push(sidecar);

      const profileAId = 'aaaa1111-1111-4111-8111-00000000000a';
      const profileBId = 'bbbb2222-2222-4222-8222-00000000000b';
      await sidecar.applyConfig({
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: profileAId,
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedA,
              dedicatedDnsPort: dnsA,
            },
          },
          {
            profileId: profileBId,
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedB,
              dedicatedDnsPort: dnsB,
            },
          },
        ],
      });

      const bDataDir = await fsp.readFile(dataDirRecordPath, 'utf8');
      expect(fs.existsSync(bDataDir)).toBe(true);

      // Trigger crash ONLY on Profile B by connecting once more to mixedB
      await new Promise<void>((resolve) => {
        const s = net.createConnection({ host: '127.0.0.1', port: mixedB }, () => {
          s.end();
          resolve();
        });
        s.on('error', () => resolve());
      });

      await crashPromise;
      expect(events).toHaveLength(1);
      expect(events[0]?.code).toBe(77);
      expect(events[0]?.signal).toBeNull();
      expect(events[0]?.context).toEqual({
        profileId: profileBId,
        mixedPort: mixedB,
        dnsPort: dnsB,
        recentStderr: expect.stringContaining(`PANIC: profile-B fatal crash on port ${mixedB}`),
      });

      // Wait briefly for async dataDir rm cleanup and verify Profile A remains running
      const deadline = Date.now() + 2000;
      while (fs.existsSync(bDataDir) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(fs.existsSync(bDataDir)).toBe(false);
      expect(sidecar.isRunning()).toBe(true);
      await sidecar.stop();
    });

    it('hardens parser for commented Base64 subs, YAML protocol validation, httpupgrade, xhttp/splithttp rejection, Reality spx, vmess grpc serviceName, hy2 & tuic params', () => {
      // 1. Base64 subscription preceded by '# profile-web-page-url: https://...' comments
      const rawSubBody = [
        'vless://11111111-2222-4333-8444-555555555555@198.51.100.60:443?security=reality&sni=www.cloudflare.com&pbk=PubKey123&sid=abcd&spx=%2Fspider%2Fv1&type=httpupgrade&path=%2Fup&host=cdn.example.com#VLESS-HttpUpgrade-SPX',
        'vless://11111111-2222-4333-8444-555555555555@198.51.100.61:443?security=tls&type=xhttp&path=%2Fxhttp#VLESS-Unsupported-XHTTP',
        'hy2://hy2pw@198.51.100.62:443?mport=20000:30000,35000&obfs-password=salamander-secret&hop-interval=45&upmbps=80&downmbps=300&pinSHA256=sha256/AA:BB:CC:DD#Hy2-Full-Params',
        'tuic://12345678-1234-4234-8234-1234567890ab:tuicpw@198.51.100.63:443?disable_sni=1&reduce_rtt=1#TUIC-Flags',
      ].join('\n');
      const commentedB64Sub = [
        '# profile-title: base64:VGVzdA==',
        '# profile-web-page-url: https://portal.example.com/sub',
        '# subscription-userinfo: upload=1; download=2; total=100; expire=1900000000',
        Buffer.from(rawSubBody, 'utf8').toString('base64'),
      ].join('\n');

      const subRes = parseProxyContent({
        sourceId: 'sub-commented-b64',
        sourceName: 'CommentedB64',
        content: commentedB64Sub,
      });
      expect(subRes.nodes).toHaveLength(3);
      expect(subRes.warnings.some((w) => /xhttp/i.test(w))).toBe(true);

      const vlessUp = subRes.nodes.find((n) => n.name === 'VLESS-HttpUpgrade-SPX')!;
      expect(vlessUp.transport).toBe('ws');
      expect(vlessUp.outboundConfig.network).toBe('ws');
      expect(vlessUp.outboundConfig['ws-opts']).toEqual({
        path: '/up',
        headers: { Host: 'cdn.example.com' },
        'v2ray-http-upgrade': true,
      });
      expect(vlessUp.outboundConfig['reality-opts']).toEqual({
        'public-key': 'PubKey123',
        'short-id': 'abcd',
        'spider-x': '/spider/v1',
      });

      const hy2Full = subRes.nodes.find((n) => n.name === 'Hy2-Full-Params')!;
      expect(hy2Full.outboundConfig).toMatchObject({
        password: 'hy2pw',
        obfs: 'salamander',
        'obfs-password': 'salamander-secret',
        ports: '20000-30000,35000',
        'hop-interval': 45,
        up: '80 Mbps',
        down: '300 Mbps',
        fingerprint: 'AA:BB:CC:DD',
      });

      const tuicFlags = subRes.nodes.find((n) => n.name === 'TUIC-Flags')!;
      expect(tuicFlags.outboundConfig).toMatchObject({
        'disable-sni': true,
        'reduce-rtt': true,
      });

      // 2. VMess JSON grpc serviceName, httpupgrade, and splithttp rejection + invalid spx rejection
      const vmessGrpcB64 = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: 'VMess-gRPC-Svc',
          add: '198.51.100.70',
          port: '443',
          id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          net: 'grpc',
          serviceName: 'custom-grpc-gun',
          tls: 'tls',
          sni: 'grpc.example.com',
        }),
        'utf8',
      ).toString('base64');
      const vmessHttpUpgradeB64 = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: 'VMess-HttpUpgrade',
          add: '198.51.100.71',
          port: '443',
          id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          net: 'httpupgrade',
          path: '/vmess-up',
          host: 'up.example.com',
          tls: 'tls',
        }),
        'utf8',
      ).toString('base64');
      const vmessSplitHttpB64 = Buffer.from(
        JSON.stringify({
          v: '2',
          ps: 'VMess-SplitHTTP',
          add: '198.51.100.72',
          port: '443',
          id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          net: 'splithttp',
          tls: 'tls',
        }),
        'utf8',
      ).toString('base64');

      const vmessRes = parseProxyContent({
        sourceId: 'vmess-edge',
        sourceName: 'VMessEdge',
        content: [
          `vmess://${vmessGrpcB64}`,
          `vmess://${vmessHttpUpgradeB64}`,
          `vmess://${vmessSplitHttpB64}`,
          'vless://11111111-2222-4333-8444-555555555555@198.51.100.73:443?security=reality&pbk=PubKey123&spx=relative-no-slash#VLESS-Bad-SPX',
        ].join('\n'),
      });
      expect(vmessRes.nodes).toHaveLength(3);
      expect(vmessRes.warnings.some((w) => /splithttp/i.test(w))).toBe(true);
      expect(vmessRes.warnings.some((w) => /spider-x/i.test(w))).toBe(true);
      expect(vmessRes.nodes[0]?.outboundConfig['grpc-opts']).toEqual({
        'grpc-service-name': 'custom-grpc-gun',
      });
      expect(vmessRes.nodes[1]?.transport).toBe('ws');
      expect(vmessRes.nodes[1]?.outboundConfig['ws-opts']).toEqual({
        path: '/vmess-up',
        headers: { Host: 'up.example.com' },
        'v2ray-http-upgrade': true,
      });
      expect(
        (vmessRes.nodes[2]?.outboundConfig['reality-opts'] as Record<string, unknown>)[
          'spider-x'
        ],
      ).toBeUndefined();

      // 3. parseYamlProxyEntries required per-protocol field validation
      const invalidYaml = `
proxies:
  - name: "Bad-VLESS-NoUUID"
    type: vless
    server: 198.51.100.80
    port: 443
  - name: "Bad-VMess-EmptyUUID"
    type: vmess
    server: 198.51.100.81
    port: 443
    uuid: "   "
  - name: "Bad-SS-NoCipher"
    type: ss
    server: 198.51.100.82
    port: 8388
    password: "secret"
  - name: "Bad-SS-NoPass"
    type: ss
    server: 198.51.100.83
    port: 8388
    cipher: aes-256-gcm
  - name: "Bad-Trojan-NoPass"
    type: trojan
    server: 198.51.100.84
    port: 443
  - name: "Bad-Hy2-NoPass"
    type: hysteria2
    server: 198.51.100.85
    port: 443
  - name: "Bad-AnyTLS-NoPass"
    type: anytls
    server: 198.51.100.86
    port: 443
  - name: "Bad-TUIC-NoCreds"
    type: tuic
    server: 198.51.100.87
    port: 443
  - name: "Bad-TUIC-UUIDWithoutPass"
    type: tuic
    server: 198.51.100.88
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
  - name: "Bad-VLESS-SplitHTTP"
    type: vless
    server: 198.51.100.89
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    network: splithttp
  - name: "Good-TUIC-Token"
    type: tuic
    server: 198.51.100.90
    port: 443
    token: "v4-token"
  - name: "Good-TUIC-EmptyPassDefined"
    type: tuic
    server: 198.51.100.91
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    password: ""
`;
      const yamlValidationRes = parseProxyContent({
        sourceId: 'yaml-val',
        sourceName: 'YamlVal',
        content: invalidYaml,
      });
      expect(yamlValidationRes.nodes.map((n) => n.name)).toEqual([
        'Good-TUIC-Token',
        'Good-TUIC-EmptyPassDefined',
      ]);
      expect(yamlValidationRes.warnings).toHaveLength(10);
    });

    it('rejects private exit IPs by default in verifier and supports verifySocks5Handshake probe (no-auth & RFC 1929)', async () => {
      // 1. Unit check on extractGeoPayload
      for (const forbiddenIp of [
        '127.0.0.1',
        '10.0.0.5',
        '172.16.0.1',
        '192.168.1.1',
        '100.64.0.10',
        '169.254.169.254',
        '::1',
        '::ffff:10.0.0.1',
      ]) {
        expect(() =>
          extractGeoPayload(
            JSON.stringify({ ip: forbiddenIp, country_code: 'US', timezone: 'America/New_York' }),
          ),
        ).toThrow(/forbidden private or reserved exit IP/i);
      }
      expect(
        extractGeoPayload(
          JSON.stringify({ ip: '10.0.0.5', country_code: 'US', timezone: 'America/New_York' }),
          { allowPrivateExitIp: true },
        ).exitIp,
      ).toBe('10.0.0.5');

      // 2. E2E GeoIP server + HTTP-only proxy vs mixed HTTP+SOCKS5 fallback bridge + authenticated SOCKS5 proxy
      const geoServer = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (req.url === '/private-ip') {
          res.end(
            JSON.stringify({
              ip: '192.168.1.50',
              country_code: 'US',
              timezone: 'America/New_York',
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            ip: '198.51.100.222',
            country_code: 'US',
            timezone: 'America/New_York',
          }),
        );
      });
      serversToClose.push(geoServer);
      const geoPort = await listenOnRandomLocalPort(geoServer);

      const httpOnlyProxy = http.createServer((req, res) => {
        const target = new URL(req.url!);
        const pReq = http.request(target, { method: req.method }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 200, pRes.headers);
          pRes.pipe(res);
        });
        req.pipe(pReq);
      });
      httpOnlyProxy.on('connect', (req, clientSock, head) => {
        const [host, portStr] = (req.url ?? '').split(':');
        const targetSock = net.connect(Number(portStr), host || '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) targetSock.write(head);
          targetSock.pipe(clientSock);
          clientSock.pipe(targetSock);
        });
        targetSock.on('error', () => clientSock.destroy());
        clientSock.on('error', () => targetSock.destroy());
      });
      serversToClose.push(httpOnlyProxy);
      const httpOnlyPort = await listenOnRandomLocalPort(httpOnlyProxy);

      // 2a. Private exit IP rejected by default, fails over to public test IP, or succeeds with allowPrivateExitIp: true
      const privateBlocked = await verifyExitThroughProxy({
        mixedPort: httpOnlyPort,
        endpointUrls: [`http://127.0.0.1:${geoPort}/private-ip`],
      });
      expect(privateBlocked.ok).toBe(false);
      expect(privateBlocked.error).toMatch(/forbidden private or reserved exit IP/i);

      const privateAllowed = await verifyExitThroughProxy({
        mixedPort: httpOnlyPort,
        allowPrivateExitIp: true,
        endpointUrls: [`http://127.0.0.1:${geoPort}/private-ip`],
      });
      expect(privateAllowed.ok).toBe(true);
      expect(privateAllowed.exitIp).toBe('192.168.1.50');

      const failoverPublic = await verifyExitThroughProxy({
        mixedPort: httpOnlyPort,
        endpointUrls: [
          `http://127.0.0.1:${geoPort}/private-ip`,
          `http://127.0.0.1:${geoPort}/public-ip`,
        ],
      });
      expect(failoverPublic.ok).toBe(true);
      expect(failoverPublic.exitIp).toBe('198.51.100.222');

      // 2b. HTTP-only proxy MUST fail closed when verifySocks5Handshake: true
      const httpOnlySocksCheck = await verifyExitThroughProxy({
        mixedPort: httpOnlyPort,
        verifySocks5Handshake: true,
        endpointUrls: [`http://127.0.0.1:${geoPort}/public-ip`],
        timeoutMs: 2000,
      });
      expect(httpOnlySocksCheck.ok).toBe(false);
      expect(httpOnlySocksCheck.error).toMatch(/SOCKS5 handshake probe failed/i);

      // 2c. Mixed HTTP+SOCKS5 bridge succeeds with verifySocks5Handshake: true
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-socks-probe-'));
      tempDirs.push(workDir);
      const sidecar = new MihomoSidecarManager({
        workDir,
        binaryPath: path.join(workDir, 'absent-mihomo'),
      });
      sidecarsToStop.push(sidecar);
      const mixedPort = await getUnusedHighPort();
      const dnsPort = await getUnusedHighPort();
      const upstreamNode = createManualProxyNode('manual', {
        name: 'Upstream-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: httpOnlyPort,
        tls: false,
      });
      await sidecar.applyConfig({
        nodes: [upstreamNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'dddd4444-4444-4444-8444-000000000004',
            binding: {
              mode: 'node',
              targetId: upstreamNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedPort,
              dedicatedDnsPort: dnsPort,
            },
          },
        ],
      });

      const mixedSocksCheck = await verifyExitThroughProxy({
        mixedPort,
        proxyProtocol: 'http',
        verifySocks5Handshake: true,
        endpointUrls: [`http://127.0.0.1:${geoPort}/public-ip`],
      });
      expect(mixedSocksCheck.ok).toBe(true);
      expect(mixedSocksCheck.exitIp).toBe('198.51.100.222');

      // 2d. Authenticated RFC 1929 SOCKS5 server verifies valid proxyAuth and rejects wrong password
      const authSocksServer = net.createServer((sock) => {
        let stage: 'greet' | 'auth' | 'cmd' | 'pipe' = 'greet';
        let buf = Buffer.alloc(0);
        sock.on('error', () => sock.destroy());
        sock.on('data', (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          if (stage === 'greet') {
            if (buf.length < 2) return;
            const nmethods = buf[1] ?? 0;
            if (buf.length < 2 + nmethods) return;
            const methods = buf.subarray(2, 2 + nmethods);
            buf = buf.subarray(2 + nmethods);
            if (!methods.includes(0x02)) {
              sock.write(Buffer.from([0x05, 0xff]));
              sock.destroy();
              return;
            }
            stage = 'auth';
            sock.write(Buffer.from([0x05, 0x02]));
          }
          if (stage === 'auth') {
            if (buf.length < 2) return;
            const uLen = buf[1] ?? 0;
            if (buf.length < 3 + uLen) return;
            const pLen = buf[2 + uLen] ?? 0;
            if (buf.length < 3 + uLen + pLen) return;
            const user = buf.subarray(2, 2 + uLen).toString('utf8');
            const pass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
            buf = buf.subarray(3 + uLen + pLen);
            if (user !== 'u-ok' || pass !== 'p-ok') {
              sock.write(Buffer.from([0x01, 0x01]));
              sock.destroy();
              return;
            }
            stage = 'cmd';
            sock.write(Buffer.from([0x01, 0x00]));
          }
          if (stage === 'cmd') {
            if (buf.length < 10) return;
            const atyp = buf[3];
            const reqLen = atyp === 0x03 ? 4 + 1 + (buf[4] ?? 0) + 2 : 10;
            if (buf.length < reqLen) return;
            const port = buf.readUInt16BE(reqLen - 2);
            const rest = buf.subarray(reqLen);
            stage = 'pipe';
            const target = net.connect(port, '127.0.0.1', () => {
              sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
              if (rest.length > 0) target.write(rest);
              target.pipe(sock);
              sock.pipe(target);
            });
            target.on('error', () => sock.destroy());
          }
        });
      });
      serversToClose.push(authSocksServer);
      const authSocksPort = await listenOnRandomLocalPort(authSocksServer);

      const authSocksOk = await verifyExitThroughProxy({
        mixedPort: authSocksPort,
        proxyProtocol: 'socks5',
        proxyAuth: { username: 'u-ok', password: 'p-ok' },
        verifySocks5Handshake: true,
        endpointUrls: [`http://127.0.0.1:${geoPort}/public-ip`],
      });
      expect(authSocksOk.ok).toBe(true);

      const authSocksBad = await verifyExitThroughProxy({
        mixedPort: authSocksPort,
        proxyProtocol: 'socks5',
        proxyAuth: { username: 'u-ok', password: 'wrong' },
        verifySocks5Handshake: true,
        endpointUrls: [`http://127.0.0.1:${geoPort}/public-ip`],
      });
      expect(authSocksBad.ok).toBe(false);
      expect(authSocksBad.error).toMatch(/authentication rejected/i);
    });

    it('enforces multi-binding DoH #__dns-egress__ routing, REJECT-only DoH disable, atomic mihomo.pid lifecycle, and win32 EBUSY/EPERM retry', async () => {
      // 1. bindings.length === 0 disables external DoH completely
      const emptyCompiled = compileMihomoConfig({
        nodes: [],
        chains: [],
        profileBindings: [],
      });
      const emptyDoc = YAML.parse(emptyCompiled.yaml) as Record<string, unknown>;
      expect((emptyDoc.dns as Record<string, unknown>).enable).toBe(false);
      expect((emptyDoc.dns as Record<string, unknown>).nameserver).toEqual(['127.0.0.1']);
      expect(emptyCompiled.yaml).not.toContain('https://1.1.1.1/dns-query\n');
      expect(emptyDoc.rules).toEqual(['DST-PORT,53,REJECT', 'MATCH,REJECT']);

      // 2. Multi-binding (>= 2 distinct upstreams, mixing TCP-only HTTP & UDP SOCKS5) emits #__dns-egress__ + __dns-hijack__
      const nodeHttp = createManualProxyNode('manual', {
        name: 'Multi-HTTP',
        protocol: 'http',
        server: '198.51.100.20',
        port: 8080,
        tls: false,
      });
      const nodeSocks = createManualProxyNode('manual', {
        name: 'Multi-SOCKS5',
        protocol: 'socks5',
        server: '198.51.100.21',
        port: 1080,
        tls: false,
      });
      const multiCompiled = compileMihomoConfig({
        nodes: [nodeHttp, nodeSocks],
        chains: [],
        profileBindings: [
          {
            profileId: '10101010-1111-4111-8111-000000000001',
            binding: {
              mode: 'node',
              targetId: nodeHttp.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24130,
              dedicatedDnsPort: 34130,
            },
          },
          {
            profileId: '20202020-2222-4222-8222-000000000002',
            binding: {
              mode: 'node',
              targetId: nodeSocks.id,
              expectedCountryCode: 'GB',
              dedicatedMixedPort: 24131,
              dedicatedDnsPort: 34131,
            },
          },
        ],
      });
      const multiDoc = YAML.parse(multiCompiled.yaml) as Record<string, unknown>;
      const multiDns = multiDoc.dns as Record<string, unknown>;
      expect(multiDns.enable).toBe(true);
      expect(multiDns.nameserver).toEqual([
        'https://1.1.1.1/dns-query#__dns-egress__',
        'https://8.8.8.8/dns-query#__dns-egress__',
      ]);
      expect(multiDoc['proxy-groups']).toEqual([
        {
          name: '__dns-egress__',
          type: 'fallback',
          proxies: ['Multi-HTTP', 'Multi-SOCKS5'],
          url: 'https://cp.cloudflare.com/generate_204',
          interval: 300,
        },
      ]);
      const multiListeners = multiDoc.listeners as Array<Record<string, unknown>>;
      expect(multiListeners.find((l) => l.port === 34130)?.proxy).toBe('__dns-hijack__');
      expect(multiListeners.find((l) => l.port === 34131)?.proxy).toBe('__dns-hijack__');
      expect(multiDoc.rules).toEqual(['DST-PORT,53,REJECT', 'MATCH,REJECT']);

      // 3. Atomic <workDir>/mihomo.pid creation on spawn and removal on stop()
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-pidfile-test-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBin = path.join(binDir, 'mihomo');
      const mixedPort1 = await getUnusedHighPort();
      const dnsPort1 = await getUnusedHighPort();
      const mixedPort2 = await getUnusedHighPort();
      const dnsPort2 = await getUnusedHighPort();

      const pidScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';
const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)].map((m) => Number(m[1]));
for (const p of ports) {
  const srv = net.createServer((s) => s.end());
  srv.listen(p, '127.0.0.1');
}
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBin, pidScript, { mode: 0o755 });
      await fsp.chmod(fakeBin, 0o755);

      const sidecar = new MihomoSidecarManager({ workDir });
      sidecarsToStop.push(sidecar);
      const pidFilePath = path.join(workDir, 'mihomo.pid');
      expect(fs.existsSync(pidFilePath)).toBe(false);

      await sidecar.applyConfig({
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'aaaa5555-5555-4555-8555-000000000001',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort1,
              dedicatedDnsPort: dnsPort1,
            },
          },
          {
            profileId: 'bbbb6666-6666-4666-8666-000000000002',
            binding: {
              mode: 'node',
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort2,
              dedicatedDnsPort: dnsPort2,
            },
          },
        ],
      });

      expect(fs.existsSync(pidFilePath)).toBe(true);
      const pidStat = await fsp.lstat(pidFilePath);
      expect(pidStat.isSymbolicLink()).toBe(false);
      const pidLines = (await fsp.readFile(pidFilePath, 'utf8'))
        .trim()
        .split(/\r?\n/)
        .map((line) => Number(line));
      expect(pidLines).toHaveLength(2);
      expect(pidLines[0]).toBe(sidecar.getPid());
      for (const pid of pidLines) {
        expect(Number.isInteger(pid) && pid > 0).toBe(true);
      }

      await sidecar.stop();
      expect(fs.existsSync(pidFilePath)).toBe(false);

      // 4. withWindowsFileLockRetry retries EBUSY/EPERM up to 3 attempts on win32
      let winAttempts = 0;
      const winResult = await withWindowsFileLockRetry(
        async () => {
          winAttempts += 1;
          if (winAttempts < 3) {
            const err = new Error('resource busy or locked') as NodeJS.ErrnoException;
            err.code = winAttempts === 1 ? 'EBUSY' : 'EPERM';
            throw err;
          }
          return 'ok-on-3rd';
        },
        { platform: 'win32', maxAttempts: 3, delayMs: 10 },
      );
      expect(winResult).toBe('ok-on-3rd');
      expect(winAttempts).toBe(3);

      let posixAttempts = 0;
      await expect(
        withWindowsFileLockRetry(
          async () => {
            posixAttempts += 1;
            const err = new Error('not retried on darwin') as NodeJS.ErrnoException;
            err.code = 'EBUSY';
            throw err;
          },
          { platform: 'darwin', maxAttempts: 3, delayMs: 10 },
        ),
      ).rejects.toThrow('not retried on darwin');
      expect(posixAttempts).toBe(1);
    });

    it('redacts Linux /home/<user> paths in redactHomeDirForDisplay and enforces C-1 early mihomo.pid, reusable stop() vs permanent shutdown(), process exit listener hygiene, and ps -axww orphan reaping', async () => {
      // 1. MEDIUM-4: Linux /home/<user> redaction alongside macOS /Users/<user> and Windows C:\Users\<user>
      expect(
        redactHomeDirForDisplay(
          '/home/linuxdev/Documents/deepseek-translator/core/index.mjs',
          '/Users/otherhost',
        ),
      ).toBe('~/Documents/deepseek-translator/core/index.mjs');
      expect(redactHomeDirForDisplay('/home/linuxdev', '/Users/otherhost')).toBe('~');
      expect(
        redactHomeDirForDisplay(
          'Failed loading "/home/linuxdev/.config/translator/core.mjs"',
          '/Users/otherhost',
        ),
      ).toBe('Failed loading "~/.config/translator/core.mjs"');
      expect(redactHomeDirForDisplay('/Users/macdev/app/core.mjs', '/home/other')).toBe(
        '~/app/core.mjs',
      );
      expect(redactHomeDirForDisplay('C:\\Users\\windev\\app\\core.mjs', '/home/other')).toBe(
        '~\\app\\core.mjs',
      );
      // Mid-path /home/ subfolder inside a non-home directory must not be corrupted
      expect(redactHomeDirForDisplay('/var/www/site/home/index.mjs', '/Users/otherhost')).toBe(
        '/var/www/site/home/index.mjs',
      );

      // 2. C-1: Early mihomo.pid write BEFORE waitForPortsReady completes, exit-listener cleanup, reusable stop(), and permanent shutdown()
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-c1-lifecycle-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const delayedBin = path.join(binDir, 'mihomo');
      const mixedPort = await getUnusedHighPort();
      const dnsPort = await getUnusedHighPort();

      const delayedScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';
const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)].map((m) => Number(m[1]));
setTimeout(() => {
  for (const p of ports) {
    const srv = net.createServer((s) => s.end());
    srv.listen(p, '127.0.0.1');
  }
}, 260);
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(delayedBin, delayedScript, { mode: 0o755 });
      await fsp.chmod(delayedBin, 0o755);

      const baselineExitListeners = process.listenerCount('exit');
      const sidecar = new MihomoSidecarManager({
        workDir,
        portReadyTimeoutMs: 2_500,
      });
      sidecarsToStop.push(sidecar);

      const pidFilePath = path.join(workDir, 'mihomo.pid');
      const cfg = {
        nodes: [],
        chains: [],
        profileBindings: [
          {
            profileId: 'c1000000-0000-4000-8000-000000000001',
            binding: {
              mode: 'node' as const,
              targetId: null,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort,
              dedicatedDnsPort: dnsPort,
            },
          },
        ],
      };

      let applyResolved = false;
      const applyPromise = sidecar.applyConfig(cfg).then((res) => {
        applyResolved = true;
        return res;
      });

      // Poll for early mihomo.pid BEFORE delayedScript binds mixedPort at 260ms
      let sawPidBeforePortReady = false;
      const earlyDeadline = Date.now() + 220;
      while (Date.now() < earlyDeadline && !applyResolved) {
        if (fs.existsSync(pidFilePath)) {
          const rawEarlyPid = (await fsp.readFile(pidFilePath, 'utf8')).trim();
          if (/^\d+$/.test(rawEarlyPid) && !applyResolved) {
            sawPidBeforePortReady = true;
            break;
          }
        }
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(sawPidBeforePortReady).toBe(true);
      expect(process.listenerCount('exit')).toBe(baselineExitListeners + 1);

      const firstRes = await applyPromise;
      expect(firstRes.running).toBe(true);

      // stop() cleans up exit listener AND remains reusable for subsequent applyConfig()
      await sidecar.stop();
      expect(sidecar.isRunning()).toBe(false);
      expect(process.listenerCount('exit')).toBe(baselineExitListeners);

      const restartedRes = await sidecar.applyConfig(cfg);
      expect(restartedRes.running).toBe(true);
      expect(sidecar.isRunning()).toBe(true);
      expect(process.listenerCount('exit')).toBe(baselineExitListeners + 1);

      // shutdown() permanently disposes the manager so subsequent applyConfig() is a safe no-op
      await sidecar.shutdown();
      expect(sidecar.isRunning()).toBe(false);
      expect(process.listenerCount('exit')).toBe(baselineExitListeners);

      const afterShutdownRes = await sidecar.applyConfig(cfg);
      expect(afterShutdownRes.running).toBe(false);
      expect(afterShutdownRes.binaryPath).toBeNull();
      expect(afterShutdownRes.fallbackBridgePorts).toEqual([]);
      expect(sidecar.isRunning()).toBe(false);
      expect(process.listenerCount('exit')).toBe(baselineExitListeners);

      // 3. C-1: BSD/macOS >80-column ps -axww orphan reaping across migrated claudedeck-mihomo-runtime-<uid> dir in JS-fallback mode
      if (process.platform !== 'win32') {
        const orphanWorkDir = await fsp.mkdtemp(
          path.join(os.tmpdir(), `${'long-padded-prefix-'.repeat(6)}mihomo-orphan-`),
        );
        tempDirs.push(orphanWorkDir);
        const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
        const migratedMarkerDir = path.join(
          orphanWorkDir,
          `claudedeck-mihomo-runtime${uidSuffix}`,
          'migrated-legacy-instance',
        );
        await fsp.mkdir(migratedMarkerDir, { recursive: true });
        const fakeOrphanScript = path.join(orphanWorkDir, 'fake-mihomo-orphan.js');
        const fakeOrphanConfig = path.join(migratedMarkerDir, 'mihomo-orphan.yaml');
        await fsp.writeFile(fakeOrphanConfig, 'mixed-port: 0\n', 'utf8');

        const orphanPort = await getUnusedHighPort();
        const orphanDnsPort = await getUnusedHighPort();
        const readyMarker = path.join(orphanWorkDir, 'orphan-listening.txt');
        await fsp.writeFile(
          fakeOrphanScript,
          [
            "const fs = require('node:fs');",
            "const net = require('node:net');",
            `const srv = net.createServer((s) => s.end());`,
            `srv.listen(${orphanPort}, '127.0.0.1', () => {`,
            `  fs.writeFileSync(${JSON.stringify(readyMarker)}, String(process.pid));`,
            '});',
            'setInterval(() => {}, 10000);',
          ].join('\n'),
          'utf8',
        );

        // Double-fork so simulated orphan has ppid === 1 (like a real crashed app) and >120 chars before fakeOrphanConfig
        const paddingArg = `--padding=${'x'.repeat(110)}`;
        const orphanArgs = [
          fakeOrphanScript,
          paddingArg,
          '-d',
          migratedMarkerDir,
          '-f',
          fakeOrphanConfig,
        ];
        execFileSync(process.execPath, [
          '-e',
          `const { spawn } = require('node:child_process'); const c = spawn(process.execPath, ${JSON.stringify(orphanArgs)}, { detached: true, stdio: 'ignore' }); c.unref();`,
        ]);
        let orphanPid = 0;
        try {
          const bindDeadline = Date.now() + 3_000;
          while (!fs.existsSync(readyMarker) && Date.now() < bindDeadline) {
            await new Promise((r) => setTimeout(r, 20));
          }
          expect(fs.existsSync(readyMarker)).toBe(true);
          orphanPid = Number.parseInt((await fsp.readFile(readyMarker, 'utf8')).trim(), 10);
          expect(orphanPid).toBeGreaterThan(1);

          // Separate workDir with NO mihomo.pid and NO binary (JS-fallback mode) must reap orphanPid on port conflict and bind cleanly!
          const fbWorkDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-c1-fb-reap-'));
          tempDirs.push(fbWorkDir);
          const upstreamSrv = http.createServer((_req, res) => {
            res.writeHead(200);
            res.end('ok');
          });
          serversToClose.push(upstreamSrv);
          const upstreamPort = await listenOnRandomLocalPort(upstreamSrv);
          const upstreamNode = createManualProxyNode('manual', {
            name: 'Fallback-Reap-Upstream',
            protocol: 'http',
            server: '127.0.0.1',
            port: upstreamPort,
            tls: false,
          });

          const fbSidecar = new MihomoSidecarManager({
            workDir: fbWorkDir,
            binaryPath: path.join(fbWorkDir, 'absent-mihomo'),
          });
          sidecarsToStop.push(fbSidecar);
          // Bypass cold-start reap so port-conflict catch block inside JS-fallback mode is exercised directly!
          (
            fbSidecar as unknown as { coldStartOrphansReaped: boolean }
          ).coldStartOrphansReaped = true;

          const fbRes = await fbSidecar.applyConfig({
            nodes: [upstreamNode],
            chains: [],
            profileBindings: [
              {
                profileId: 'c1000000-0000-4000-8000-000000000002',
                binding: {
                  mode: 'node',
                  targetId: upstreamNode.id,
                  expectedCountryCode: null,
                  dedicatedMixedPort: orphanPort,
                  dedicatedDnsPort: orphanDnsPort,
                },
              },
            ],
          });
          expect(fbRes.running).toBe(true);
          expect(fbRes.fallbackBridgePorts).toEqual([orphanPort]);

          let orphanStillAlive = true;
          try {
            process.kill(orphanPid, 0);
          } catch {
            orphanStillAlive = false;
          }
          expect(orphanStillAlive).toBe(false);
        } finally {
          try {
            process.kill(orphanPid, 'SIGKILL');
          } catch {
            // Already reaped
          }
        }
      }
    });
  });
});
