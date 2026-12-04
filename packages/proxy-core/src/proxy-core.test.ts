import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import YAML from 'yaml';
import {
  MihomoSidecarManager,
  allocateDedicatedPorts,
  compileMihomoConfig,
  createManualProxyNode,
  parseProxyContent,
  probeNodeTcpLatency,
  verifyExitThroughProxy,
} from './index.js';
import { resolveRedirectUrl } from './verifier.js';

function listenOnRandomLocalPort(server: net.Server | http.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (typeof addr === 'object' && addr !== null) {
        resolve(addr.port);
      } else {
        reject(new Error('Failed to get bound port'));
      }
    });
  });
}

function closeServer(server: net.Server | http.Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

function getUnusedHighPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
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
  });

  describe('allocateDedicatedPorts & compileMihomoConfig fail-closed guarantees', () => {
    it('allocates non-overlapping deterministic ports starting at 24100 / 34100', () => {
      const first = allocateDedicatedPorts([]);
      expect(first).toEqual({ dedicatedMixedPort: 24100, dedicatedDnsPort: 34100 });

      const second = allocateDedicatedPorts([first]);
      expect(second).toEqual({ dedicatedMixedPort: 24101, dedicatedDnsPort: 34101 });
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
      expect(parsed.rules).toEqual(['MATCH,REJECT']);

      // Verify DIRECT never appears in rules or listener proxy targets
      expect(JSON.stringify(parsed.rules)).not.toContain('DIRECT');
      const listeners = parsed.listeners as Array<Record<string, unknown>>;
      expect(listeners).toHaveLength(3);
      for (const l of listeners) {
        expect(l.listen).toBe('127.0.0.1');
        expect(String(l.proxy).toUpperCase()).not.toBe('DIRECT');
      }

      // Profile 1 bound to 3-hop chain exit; Profile 2 & 3 fail closed to REJECT
      expect(listeners[0]!.proxy).toBe('chain-chain-3hop-exit');
      expect(listeners[1]!.proxy).toBe('REJECT');
      expect(listeners[2]!.proxy).toBe('REJECT');

      // Verify dialer-proxy chain linkage: hop0 <- hop1 <- exit
      const proxies = parsed.proxies as Array<Record<string, unknown>>;
      const hop0Entry = proxies.find((p) => p.server === '198.51.100.1')!;
      expect(String(hop0Entry.name).toUpperCase()).not.toBe('DIRECT');

      const hop1Chained = proxies.find((p) => p.name === 'chain-chain-3hop-hop-1')!;
      const hop2Exit = proxies.find((p) => p.name === 'chain-chain-3hop-exit')!;
      expect(hop1Chained['dialer-proxy']).toBe(hop0Entry.name);
      expect(hop2Exit['dialer-proxy']).toBe('chain-chain-3hop-hop-1');

      // Verify DNS FakeIP + proxy-server-nameserver leak prevention
      const dnsCfg = parsed.dns as Record<string, unknown>;
      expect(dnsCfg['enhanced-mode']).toBe('fake-ip');
      expect(dnsCfg['respect-rules']).toBe(true);
      expect(dnsCfg['use-hosts']).toBe(false);
      expect(dnsCfg['use-system-hosts']).toBe(false);
      expect(dnsCfg['proxy-server-nameserver']).toEqual([
        'https://1.1.1.1/dns-query',
        'https://8.8.8.8/dns-query',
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
    });
  });

  describe('Live Local Proxy Bridge + verifyExitThroughProxy + probeNodeTcpLatency E2E', () => {
    it('probes TCP latency on live and unreachable ports cleanly', async () => {
      const tcpSrv = net.createServer((sock) => sock.end());
      serversToClose.push(tcpSrv);
      const livePort = await listenOnRandomLocalPort(tcpSrv);

      const latency = await probeNodeTcpLatency({ server: '127.0.0.1', port: livePort }, 2000);
      expect(latency).not.toBeNull();
      expect(latency!).toBeGreaterThanOrEqual(1);

      const closedPort = await getUnusedHighPort();
      const deadLatency = await probeNodeTcpLatency(
        { server: '127.0.0.1', port: closedPort },
        500,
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
              dedicatedDnsPort: 34100,
            },
          },
        ],
      });

      expect(applied.binaryPath).toBeNull();
      expect(applied.running).toBe(true);
      expect(applied.fallbackBridgePorts).toEqual([dedicatedPort]);

      // Verify mihomo.yaml was written with 0600 permissions
      const stat = await fsp.stat(applied.configPath);
      expect(stat.mode & 0o777).toBe(0o600);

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
      const vlessClosedPort = await getUnusedHighPort();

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
              dedicatedDnsPort: 34100,
            },
          },
          {
            profileId: '22222222-2222-4222-8222-222222222222',
            binding: {
              mode: 'node',
              targetId: vlessNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: vlessClosedPort,
              dedicatedDnsPort: 34101,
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
                dedicatedDnsPort: 34199,
              },
            },
          ],
        });

        expect(res.running).toBe(true);
        expect(res.binaryPath).toBe(fakeMihomoPath);
        expect(res.fallbackBridgePorts).toEqual([]);

        const dumpedRaw = await fsp.readFile(envDumpPath, 'utf8');
        const spawnedEnv = JSON.parse(dumpedRaw) as Record<string, string>;

        expect(spawnedEnv.ANTHROPIC_API_KEY).toBeUndefined();
        expect(spawnedEnv.HOME).toBe(workDir);
        expect(spawnedEnv.LANG).toBe('en_US.UTF-8');
        expect(spawnedEnv.TZ).toBe('UTC');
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
              dedicatedDnsPort: 34150,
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
              dedicatedDnsPort: 34160,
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

      // Occupy occupiedPort2 externally so the 2nd profile bridge fails with EADDRINUSE;
      // verify newFreePortA (bound 1st) is rolled back & closed in catch!
      const occupiedSrv = net.createServer();
      serversToClose.push(occupiedSrv);
      const occupiedPort2 = await listenOnRandomLocalPort(occupiedSrv);
      const newFreePortA = await getUnusedHighPort();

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
                dedicatedDnsPort: 34161,
              },
            },
            {
              profileId: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
              binding: {
                mode: 'node',
                targetId: httpNode.id,
                expectedCountryCode: null,
                dedicatedMixedPort: occupiedPort2,
                dedicatedDnsPort: 34162,
              },
            },
          ],
        }),
      ).rejects.toThrow();

      expect(bridgeSidecar.isRunning()).toBe(false);
      // Prove newFreePortA is NOT left open after rollback
      const portALeaked = await probeNodeTcpLatency({ server: '127.0.0.1', port: newFreePortA }, 300);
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

      const selfCrashScript = `#!${process.execPath}
const net = require('node:net');
const srv = net.createServer((s) => s.end());
srv.listen(${crashPort}, '127.0.0.1', () => {
  setTimeout(() => process.exit(42), 180);
});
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
              dedicatedDnsPort: 34180,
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
              dedicatedDnsPort: 34181,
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
              dedicatedDnsPort: 34185,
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
  });
});
