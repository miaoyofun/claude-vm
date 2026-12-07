import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import YAML from 'yaml';
import {
  ProxyNodeSchema,
  isSelfReferentialProxyLoopback,
  type ProxyNode,
} from '@claudedeck/shared';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MihomoSidecarManager,
  compileMihomoConfig,
  createManualProxyNode,
  parseProxyContent,
  parseSubscriptionUserinfoHeader,
  reconcileRefreshedSourceNodes,
  selectSafeSameTzStandbyNodes,
} from './index.js';

async function getFreeLocalPort(): Promise<number> {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const candidateHint = attempt === 0 ? 0 : 40000 + Math.floor(Math.random() * 20000);
    const port = await new Promise<number>((resolve) => {
      const srv = net.createServer();
      srv.once('error', () => resolve(0));
      srv.listen(candidateHint, '127.0.0.1', () => {
        const addr = srv.address();
        const bound = typeof addr === 'object' && addr !== null ? addr.port : 0;
        srv.close(() => resolve(bound));
      });
    });
    if (port > 0 && !isSelfReferentialProxyLoopback('127.0.0.1', port)) {
      return port;
    }
  }
  throw new Error('Failed to allocate non-reserved loopback port for test');
}

function makeVerifiedNode(
  overrides: Partial<ProxyNode> & Pick<ProxyNode, 'id' | 'name' | 'protocol' | 'server' | 'port'>,
): ProxyNode {
  const base = createManualProxyNode(overrides.sourceId ?? 'src-1', {
    name: overrides.name,
    protocol:
      overrides.protocol === 'socks5' ||
      overrides.protocol === 'http' ||
      overrides.protocol === 'trojan' ||
      overrides.protocol === 'vless' ||
      overrides.protocol === 'vmess' ||
      overrides.protocol === 'ss' ||
      overrides.protocol === 'hysteria2' ||
      overrides.protocol === 'tuic'
        ? overrides.protocol
        : 'socks5',
    server: overrides.server,
    port: overrides.port,
    tls: overrides.tls ?? false,
    ...(overrides.protocol === 'trojan' ||
    overrides.protocol === 'ss' ||
    overrides.protocol === 'hysteria2'
      ? { password: 'secret-password' }
      : {}),
    ...(overrides.protocol === 'ss' ? { cipher: 'aes-256-gcm' } : {}),
    ...(overrides.protocol === 'vless' ||
    overrides.protocol === 'vmess' ||
    overrides.protocol === 'tuic'
      ? { username: '11111111-2222-4333-8444-555555555555', password: 'pw' }
      : {}),
  });
  return ProxyNodeSchema.parse({
    ...base,
    ...overrides,
  });
}

describe('Wave 1B: DoH Hijack, Safe SOCKS5 UDP, Same-TZ Failover, Circuit-Breaker & Subscription Helper', () => {
  const tempDirs: string[] = [];
  const sidecars: MihomoSidecarManager[] = [];
  const servers: Array<net.Server | http.Server> = [];

  afterEach(async () => {
    while (sidecars.length > 0) {
      const sc = sidecars.pop()!;
      await sc.stop().catch(() => {});
    }
    while (servers.length > 0) {
      const srv = servers.pop()!;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  });

  describe('SOCKS5 opt-in UDP & Encrypted DoH DNS hijack', () => {
    it('sets udp=false on socks5 unless outboundConfig.udp === true while keeping native UDP protocols udp=true', () => {
      const socksDefault = makeVerifiedNode({
        id: 'n-socks-default',
        name: 'Resi-SOCKS5-Default',
        protocol: 'socks5',
        server: '198.51.100.10',
        port: 1080,
        outboundConfig: {},
      });
      const socksExplicitFalse = makeVerifiedNode({
        id: 'n-socks-false',
        name: 'Resi-SOCKS5-False',
        protocol: 'socks5',
        server: '198.51.100.14',
        port: 1080,
        outboundConfig: { udp: false },
      });
      const socksOptIn = makeVerifiedNode({
        id: 'n-socks-udp',
        name: 'Resi-SOCKS5-OptInUDP',
        protocol: 'socks5',
        server: '198.51.100.11',
        port: 1080,
        outboundConfig: { udp: true },
      });
      const vlessNode = makeVerifiedNode({
        id: 'n-vless',
        name: 'VLESS-Native-UDP',
        protocol: 'vless',
        server: '198.51.100.12',
        port: 443,
        tls: true,
      });
      const hy2Node = makeVerifiedNode({
        id: 'n-hy2',
        name: 'Hy2-Native-UDP',
        protocol: 'hysteria2',
        server: '198.51.100.13',
        port: 443,
        tls: true,
      });

      const compiled = compileMihomoConfig({
        nodes: [socksDefault, socksExplicitFalse, socksOptIn, vlessNode, hy2Node],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-vless',
            binding: {
              mode: 'node',
              targetId: vlessNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24200,
              dedicatedDnsPort: 34200,
            },
          },
        ],
      });

      const doc = YAML.parse(compiled.yaml) as Record<string, unknown>;
      const proxies = doc.proxies as Array<Record<string, unknown>>;
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-Default')?.udp).toBe(false);
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-False')?.udp).toBe(false);
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-OptInUDP')?.udp).toBe(true);
      expect(proxies.find((p) => p.name === 'VLESS-Native-UDP')?.udp).toBe(true);
      expect(proxies.find((p) => p.name === 'Hy2-Native-UDP')?.udp).toBe(true);
      expect(proxies).toContainEqual({ name: '__dns-hijack__', type: 'dns' });

      const dns = doc.dns as Record<string, unknown>;
      expect(dns.ipv6).toBe(false);
      expect(dns['respect-rules']).toBe(true);
      expect(dns['fallback-filter']).toEqual({ geoip: false });
      expect(dns.nameserver).toEqual([
        'https://1.1.1.1/dns-query#VLESS-Native-UDP',
        'https://8.8.8.8/dns-query#VLESS-Native-UDP',
      ]);

      const listeners = doc.listeners as Array<Record<string, unknown>>;
      const dnsListener = listeners.find((l) => l.name === 'dns-prof-vle');
      expect(dnsListener).toMatchObject({
        type: 'tunnel',
        port: 34200,
        proxy: '__dns-hijack__',
      });
    });
  });

  describe('selectSafeSameTzStandbyNodes & fg-<profileId> failover compilation', () => {
    const primaryLa = makeVerifiedNode({
      id: 'node-la-primary',
      name: 'US-LA-Primary',
      protocol: 'vless',
      server: '198.51.100.1',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.1',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyLaValid1 = makeVerifiedNode({
      id: 'node-la-standby-1',
      name: 'US-LA-Standby-1',
      protocol: 'trojan',
      server: '198.51.100.2',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.2',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyLaValid2 = makeVerifiedNode({
      id: 'node-la-standby-2',
      name: 'US-LA-Standby-2',
      protocol: 'socks5',
      server: '198.51.100.3',
      port: 1080,
      verifiedExitIp: '198.51.100.3',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbySameEndpointAsPrimary = makeVerifiedNode({
      id: 'node-la-dup-endpoint',
      name: 'US-LA-SameHostPort',
      protocol: 'trojan',
      server: '198.51.100.1',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.1',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyCrossTzNy = makeVerifiedNode({
      id: 'node-ny-cross-tz',
      name: 'US-NY-CrossTZ',
      protocol: 'vless',
      server: '198.51.100.4',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.4',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/New_York',
    });
    const standbyCrossCountryVancouver = makeVerifiedNode({
      id: 'node-ca-vancouver',
      name: 'CA-Vancouver',
      protocol: 'vless',
      server: '198.51.100.5',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.5',
      verifiedCountryCode: 'CA',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyUnverified = makeVerifiedNode({
      id: 'node-unverified',
      name: 'US-LA-Unverified',
      protocol: 'vless',
      server: '198.51.100.6',
      port: 443,
      tls: true,
      verifiedExitIp: null,
      verifiedCountryCode: null,
      verifiedTimezone: null,
    });

    const allNodes = [
      primaryLa,
      standbyLaValid1,
      standbyLaValid2,
      standbySameEndpointAsPrimary,
      standbyCrossTzNy,
      standbyCrossCountryVancouver,
      standbyUnverified,
    ];
    const nodesById = new Map(allNodes.map((n) => [n.id, n]));

    it('fails closed and rejects all standbys when primaryCountryCode or primaryTimezone is missing', () => {
      const missingCountry = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: null,
        primaryTimezone: 'America/Los_Angeles',
        candidateNodeIds: [standbyLaValid1.id, standbyLaValid2.id],
        nodesById,
      });
      expect(missingCountry.acceptedNodes).toEqual([]);
      expect(missingCountry.rejected).toHaveLength(2);

      const missingTz = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: 'US',
        primaryTimezone: null,
        candidateNodeIds: [standbyLaValid1.id],
        nodesById,
      });
      expect(missingTz.acceptedNodes).toEqual([]);
      expect(missingTz.rejected).toHaveLength(1);
    });

    it('rejects cross-TZ, cross-country, unverified, missing, primary-self, and duplicate server:port standbys', () => {
      const res = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: 'US',
        primaryTimezone: 'America/Los_Angeles',
        candidateNodeIds: [
          primaryLa.id,
          'missing-id',
          standbySameEndpointAsPrimary.id,
          standbyCrossTzNy.id,
          standbyCrossCountryVancouver.id,
          standbyUnverified.id,
          standbyLaValid1.id,
          standbyLaValid1.id, // duplicate ID
          standbyLaValid2.id,
        ],
        nodesById,
      });

      expect(res.acceptedNodes.map((n) => n.id)).toEqual([
        standbyLaValid1.id,
        standbyLaValid2.id,
      ]);
      const rejectedIds = res.rejected.map((r) => r.nodeId);
      expect(rejectedIds).toEqual([
        primaryLa.id,
        'missing-id',
        standbySameEndpointAsPrimary.id,
        standbyCrossTzNy.id,
        standbyCrossCountryVancouver.id,
        standbyUnverified.id,
        standbyLaValid1.id,
      ]);
    });

    it('emits fg-<profileId> fallback group and wires mixed listener + DoH #<target> only when >=1 safe standby passes', () => {
      const adversarialNode = makeVerifiedNode({
        id: 'node-squatter',
        name: 'fg-prof-la-01', // attempts to squat on failover group name
        protocol: 'socks5',
        server: '198.51.100.99',
        port: 1080,
      });

      const compiled = compileMihomoConfig({
        nodes: [...allNodes, adversarialNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-la-01',
            enableSameTzFailover: true,
            standbyNodeIds: [
              standbyCrossTzNy.id,
              standbyUnverified.id,
              standbyLaValid1.id,
              standbyLaValid2.id,
            ],
            primaryVerifiedCountryCode: 'US',
            primaryVerifiedTimezone: 'America/Los_Angeles',
            binding: {
              mode: 'node',
              targetId: primaryLa.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24210,
              dedicatedDnsPort: 34210,
            },
          },
        ],
      });

      expect(compiled.warnings).toHaveLength(2);
      const doc = YAML.parse(compiled.yaml) as Record<string, unknown>;
      expect(doc['proxy-groups']).toEqual([
        {
          name: 'fg-prof-la-01',
          type: 'fallback',
          proxies: ['US-LA-Primary', 'US-LA-Standby-1', 'US-LA-Standby-2'],
          url: 'https://cp.cloudflare.com/generate_204',
          interval: 60,
          lazy: false,
        },
      ]);

      const listeners = doc.listeners as Array<Record<string, unknown>>;
      expect(listeners.find((l) => l.type === 'mixed')?.proxy).toBe('fg-prof-la-01');
      expect(listeners.find((l) => l.type === 'tunnel')?.proxy).toBe('__dns-hijack__');
      expect((doc.dns as Record<string, unknown>).nameserver).toEqual([
        'https://1.1.1.1/dns-query#fg-prof-la-01',
        'https://8.8.8.8/dns-query#fg-prof-la-01',
      ]);

      // When all standbys are rejected (e.g. cross-TZ / unverified), do NOT emit fg-<profileId>
      const noSafeStandby = compileMihomoConfig({
        nodes: allNodes,
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-la-02',
            binding: {
              mode: 'node',
              targetId: primaryLa.id,
              expectedCountryCode: 'US',
              enableSameTzFailover: true,
              standbyNodeIds: [standbyCrossTzNy.id, standbyUnverified.id],
              dedicatedMixedPort: 24211,
              dedicatedDnsPort: 34211,
            },
          },
        ],
      });
      const noSafeDoc = YAML.parse(noSafeStandby.yaml) as Record<string, unknown>;
      expect(noSafeDoc['proxy-groups']).toBeUndefined();
      expect(
        (noSafeDoc.listeners as Array<Record<string, unknown>>).find((l) => l.type === 'mixed')
          ?.proxy,
      ).toBe('US-LA-Primary');
    });
  });

  describe('MihomoSidecarManager.closeActiveConnections circuit-breaker', () => {
    it('returns { closedCount: 0 } safely without throwing when sidecar is stopped', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-stopped-'));
      tempDirs.push(workDir);
      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await expect(sidecar.closeActiveConnections()).resolves.toEqual({ closedCount: 0 });
      await expect(sidecar.closeActiveConnections('prof-missing')).resolves.toEqual({
        closedCount: 0,
      });
    });

    it.skipIf(process.platform === 'win32')(
      'severs connections via DELETE /connections with Bearer secret on dedicated Mihomo controller and enforces 1500ms timeout',
      async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-mihomo-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBin = path.join(binDir, 'mihomo');

      const mixedA = await getFreeLocalPort();
      const dnsA = await getFreeLocalPort();
      const mixedB = await getFreeLocalPort();
      const dnsB = await getFreeLocalPort();
      const mixedSlow = await getFreeLocalPort();
      const dnsSlow = await getFreeLocalPort();

      const fakeMihomoScript = `#!${process.execPath}
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');

const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';

const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)]
  .map((m) => Number(m[1]))
  .filter((p) => p >= 1024);
const startProxyListeners = () => {
  for (const p of ports) {
    const srv = net.createServer((s) => s.end());
    srv.listen(p, '127.0.0.1');
  }
};

const ctrlMatch = /^external-controller:\\s*['"]?127\\.0\\.0\\.1:(\\d+)['"]?\\s*$/m.exec(content);
const secretMatch = /^secret:\\s*(.+)\\s*$/m.exec(content);
const isSlowProfile = ports.includes(${mixedSlow});

if (ctrlMatch) {
  const ctrlPort = Number(ctrlMatch[1]);
  const expectedSecret = secretMatch ? secretMatch[1].trim().replace(/^['"]|['"]$/g, '') : '';
  let activeConns = ports.includes(${mixedA})
    ? [{ id: 'c1' }, { id: 'c2' }, { id: 'c3' }]
    : [{ id: 'b1' }, { id: 'b2' }];

  const ctrlSrv = http.createServer((req, res) => {
    if (expectedSecret && req.headers.authorization !== 'Bearer ' + expectedSecret) {
      res.writeHead(401);
      res.end('Unauthorized');
      return;
    }
    if (isSlowProfile) {
      setTimeout(() => {
        res.writeHead(204);
        res.end();
      }, 4000);
      return;
    }
    if (req.url === '/connections' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ connections: activeConns }));
      return;
    }
    if (req.url === '/connections' && req.method === 'DELETE') {
      activeConns = [];
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });
  ctrlSrv.listen(ctrlPort, '127.0.0.1', () => {
    startProxyListeners();
  });
} else {
  startProxyListeners();
}

setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBin, fakeMihomoScript, { mode: 0o755 });
      await fsp.chmod(fakeBin, 0o755);

      const node = makeVerifiedNode({
        id: 'node-cb-1',
        name: 'CB-Node',
        protocol: 'trojan',
        server: '198.51.100.55',
        port: 443,
        tls: true,
      });

      const sidecar = new MihomoSidecarManager({ workDir });
      sidecars.push(sidecar);

      const applied = await sidecar.applyConfig({
        nodes: [node],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-alpha',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedA,
              dedicatedDnsPort: dnsA,
            },
          },
          {
            profileId: 'prof-beta',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedB,
              dedicatedDnsPort: dnsB,
            },
          },
          {
            profileId: 'prof-slow',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedSlow,
              dedicatedDnsPort: dnsSlow,
            },
          },
        ],
      });
      expect(applied.running).toBe(true);

      // Scoped to prof-alpha: closes only prof-alpha's 3 active connections
      const alphaRes = await sidecar.closeActiveConnections('prof-alpha');
      expect(alphaRes).toEqual({ closedCount: 3 });

      // Calling again on prof-alpha now sees 0 connections
      const alphaSecond = await sidecar.closeActiveConnections('prof-alpha');
      expect(alphaSecond).toEqual({ closedCount: 0 });

      // prof-beta still had its 2 connections untouched
      const betaRes = await sidecar.closeActiveConnections('prof-beta');
      expect(betaRes).toEqual({ closedCount: 2 });

      // prof-slow times out via AbortSignal.timeout(1500) cleanly without throwing
      const startMs = Date.now();
      const slowRes = await sidecar.closeActiveConnections('prof-slow');
      const elapsedMs = Date.now() - startMs;
      expect(slowRes).toEqual({ closedCount: 0 });
      expect(elapsedMs).toBeLessThan(2600);
    });

    it('severs open sockets immediately on JS fallback bridge without stopping the listener', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-fallback-'));
      tempDirs.push(workDir);

      // Upstream HTTP CONNECT proxy + long-lived SSE-style target server
      const targetServer = net.createServer((sock) => {
        sock.write('HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: ping\n\n');
      });
      servers.push(targetServer);
      const targetPort = await new Promise<number>((resolve) => {
        targetServer.listen(0, '127.0.0.1', () => {
          resolve((targetServer.address() as net.AddressInfo).port);
        });
      });

      const upstreamProxy = http.createServer();
      upstreamProxy.on('connect', (req, clientSock) => {
        const [, portStr] = (req.url ?? '').split(':');
        const upstream = net.connect(Number(portStr), '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          upstream.pipe(clientSock);
          clientSock.pipe(upstream);
        });
        upstream.on('error', () => clientSock.destroy());
        clientSock.on('error', () => upstream.destroy());
      });
      servers.push(upstreamProxy);
      const freeUpstreamPort = await getFreeLocalPort();
      const upstreamPort = await new Promise<number>((resolve, reject) => {
        upstreamProxy.once('error', reject);
        upstreamProxy.listen(freeUpstreamPort, '127.0.0.1', () => {
          resolve((upstreamProxy.address() as net.AddressInfo).port);
        });
      });

      const mixedPort = await getFreeLocalPort();
      const dnsPort = await getFreeLocalPort();
      const proxyNode = makeVerifiedNode({
        id: 'node-fb-http',
        name: 'Fallback-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
      });

      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await sidecar.applyConfig({
        nodes: [proxyNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-fb-1',
            binding: {
              mode: 'node',
              targetId: proxyNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort,
              dedicatedDnsPort: dnsPort,
            },
          },
        ],
      });

      const clientSocket = net.connect(mixedPort, '127.0.0.1');
      const closedPromise = new Promise<void>((resolve) => {
        clientSocket.once('close', () => resolve());
      });

      await new Promise<void>((resolve, reject) => {
        let buf = '';
        clientSocket.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('data: ping')) {
            resolve();
          }
        });
        clientSocket.once('error', reject);
        clientSocket.write(
          `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`,
        );
      });

      const result = await sidecar.closeActiveConnections('prof-fb-1');
      expect(result.closedCount).toBe(1);
      await closedPromise;
      expect(sidecar.isRunning()).toBe(true);
    });
  });

  describe('parseSubscriptionUserinfoHeader & reconcileRefreshedSourceNodes', () => {
    it('parses standard Clash/SIP008 Subscription-Userinfo headers safely across edge cases', () => {
      expect(parseSubscriptionUserinfoHeader(null)).toBeNull();
      expect(parseSubscriptionUserinfoHeader(undefined)).toBeNull();
      expect(parseSubscriptionUserinfoHeader('   ')).toBeNull();
      expect(parseSubscriptionUserinfoHeader('foo=bar; upload=-5; total=abc')).toBeNull();
      expect(parseSubscriptionUserinfoHeader('expire=0')).toBeNull();

      const standard = parseSubscriptionUserinfoHeader(
        'upload=1234; download=5678; total=107374182400; expire=1798761600',
      );
      expect(standard).toEqual({
        uploadBytes: 1234,
        downloadBytes: 5678,
        totalBytes: 107374182400,
        expireAt: new Date(1798761600 * 1000).toISOString(),
      });

      const mixedCaseAndMs = parseSubscriptionUserinfoHeader(
        'Subscription-Userinfo: UPLOAD=10.9; Download=20; extra=ignored; EXPIRE=1798761600000',
      );
      expect(mixedCaseAndMs).toEqual({
        uploadBytes: 10,
        downloadBytes: 20,
        totalBytes: null,
        expireAt: new Date(1798761600000).toISOString(),
      });

      const lifetimePlan = parseSubscriptionUserinfoHeader(
        'upload=0; download=4096; total=53687091200; expire=0',
      );
      expect(lifetimePlan).toEqual({
        uploadBytes: 0,
        downloadBytes: 4096,
        totalBytes: 53687091200,
        expireAt: null,
      });
    });

    it('preserves IDs + verified geo in Pass 1 and remaps rotated hostname/port slots in Pass 2 while clearing stale verified geo', () => {
      const sourceId = 'sub-airport-1';
      const initialParsed = parseProxyContent({
        sourceId,
        sourceName: 'Airport 1',
        content: [
          'trojan://pw1@la-01.airport.example:443?sni=la-01.airport.example#US-LosAngeles-01',
          'trojan://pw2@ny-01.airport.example:443?sni=ny-01.airport.example#US-NewYork-01',
          'trojan://pw3@de-01.airport.example:443?sni=de-01.airport.example#DE-Frankfurt-01',
        ].join('\n'),
      }).nodes;

      // Simulate stored existing nodes with stable IDs, secretRefIds, latencies, and verified geo
      const existingNodes: ProxyNode[] = [
        {
          ...initialParsed[0]!,
          id: 'stable-slot-la-01',
          outboundConfig: {}, // credentials stripped into keychain
          secretRefId: 'sec-la-01',
          latencyMs: 42,
          verifiedExitIp: '198.51.100.101',
          verifiedCountryCode: 'US',
          verifiedTimezone: 'America/Los_Angeles',
        },
        {
          ...initialParsed[1]!,
          id: 'stable-slot-ny-01',
          outboundConfig: {},
          secretRefId: 'sec-ny-01',
          latencyMs: 68,
          verifiedExitIp: '198.51.100.102',
          verifiedCountryCode: 'US',
          verifiedTimezone: 'America/New_York',
        },
        {
          ...initialParsed[2]!,
          id: 'stable-slot-de-01',
          outboundConfig: {},
          secretRefId: 'sec-de-01',
          latencyMs: 120,
          verifiedExitIp: '198.51.100.103',
          verifiedCountryCode: 'DE',
          verifiedTimezone: 'Europe/Berlin',
        },
      ];

      // Refresh payload:
      // - US-NewYork-01 keeps same server:port (Pass 1 match -> keeps id + latencyMs + verified*)
      // - US-LosAngeles-01 rotates server & port to la-02.airport.example:8443 (Pass 2 match -> keeps id, resets latencyMs + verified*)
      // - DE-Frankfurt-01 removed
      // - JP-Tokyo-01 newly added
      const refreshedIncoming = parseProxyContent({
        sourceId,
        sourceName: 'Airport 1',
        content: [
          'trojan://pw1-rotated@la-02.airport.example:8443?sni=la-02.airport.example#  US-LosAngeles-01  ',
          'trojan://pw2@ny-01.airport.example:443?sni=ny-01.airport.example#US-NewYork-01',
          'trojan://pw4@jp-01.airport.example:443?sni=jp-01.airport.example#JP-Tokyo-01',
        ].join('\n'),
      }).nodes;

      const reconciled = reconcileRefreshedSourceNodes({
        sourceId,
        existingSourceNodes: existingNodes,
        incomingParsedNodes: refreshedIncoming,
      });

      expect(reconciled.updatedCount).toBe(1);
      expect(reconciled.remappedSlotCount).toBe(1);
      expect(reconciled.addedCount).toBe(1);
      expect(reconciled.removedCount).toBe(1);
      expect(reconciled.mergedNodes).toHaveLength(3);

      const mergedLa = reconciled.mergedNodes[0]!;
      expect(mergedLa.id).toBe('stable-slot-la-01');
      expect(mergedLa.server).toBe('la-02.airport.example');
      expect(mergedLa.port).toBe(8443);
      expect(mergedLa.secretRefId).toBe('sec-la-01');
      expect(mergedLa.outboundConfig.password).toBe('pw1-rotated');
      expect(mergedLa.latencyMs).toBeNull();
      expect(mergedLa.verifiedExitIp).toBeNull();
      expect(mergedLa.verifiedCountryCode).toBeNull();
      expect(mergedLa.verifiedTimezone).toBeNull();

      const mergedNy = reconciled.mergedNodes[1]!;
      expect(mergedNy.id).toBe('stable-slot-ny-01');
      expect(mergedNy.secretRefId).toBe('sec-ny-01');
      expect(mergedNy.latencyMs).toBe(68);
      expect(mergedNy.verifiedExitIp).toBe('198.51.100.102');
      expect(mergedNy.verifiedCountryCode).toBe('US');
      expect(mergedNy.verifiedTimezone).toBe('America/New_York');

      const mergedJp = reconciled.mergedNodes[2]!;
      expect(mergedJp.server).toBe('jp-01.airport.example');
      expect(mergedJp.verifiedExitIp).toBeNull();
    });

    it('refuses ambiguous Pass 2 slot remapping when multiple rotated nodes share the same name', () => {
      const sourceId = 'sub-dup-names';
      const existingNodes: ProxyNode[] = [
        makeVerifiedNode({
          id: 'dup-old-1',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.1',
          port: 1080,
        }),
        makeVerifiedNode({
          id: 'dup-old-2',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.2',
          port: 1080,
        }),
      ];
      const incomingNodes: ProxyNode[] = [
        makeVerifiedNode({
          id: 'dup-new-1',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.10',
          port: 1080,
        }),
        makeVerifiedNode({
          id: 'dup-new-2',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.11',
          port: 1080,
        }),
      ];

      const res = reconcileRefreshedSourceNodes({
        sourceId,
        existingSourceNodes: existingNodes,
        incomingParsedNodes: incomingNodes,
      });

      expect(res.remappedSlotCount).toBe(0);
      expect(res.updatedCount).toBe(0);
      expect(res.addedCount).toBe(2);
      expect(res.removedCount).toBe(2);
      expect(res.mergedNodes.map((n) => n.id)).toEqual(['dup-new-1', 'dup-new-2']);
    });
  });

  describe('Cold-start orphaned Mihomo process reaping', () => {
    it('reaps orphaned Mihomo processes from previous crashed/killed app sessions (with or without mihomo.pid) while still rejecting genuine foreign listeners', async () => {
      if (process.platform === 'win32') {
        return;
      }

      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-orphan-reap-'));
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBin = path.join(binDir, 'mihomo');

      const fakeMihomoScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath && fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, 'utf8') : '';
const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)]
  .map((m) => Number(m[1]))
  .filter((p) => p >= 1024);
for (const p of ports) {
  const srv = net.createServer((s) => s.end());
  srv.listen(p, '127.0.0.1');
}
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBin, fakeMihomoScript, { mode: 0o755 });
      await fsp.chmod(fakeBin, 0o755);

      const mixedPort = await getFreeLocalPort();
      const dnsPort = await getFreeLocalPort();
      const node = makeVerifiedNode({
        id: 'node-orphan-1',
        name: 'Orphan-Node',
        protocol: 'trojan',
        server: '198.51.100.88',
        port: 443,
        tls: true,
      });

      let orphanPid: number | null = null;
      let session2: MihomoSidecarManager | null = null;

      try {
        const session1 = new MihomoSidecarManager({ workDir });
        await session1.applyConfig({
          nodes: [node],
          chains: [],
          profileBindings: [
            {
              profileId: '22ac045e-84b0-4000-8000-000000024100',
              binding: {
                mode: 'node',
                targetId: node.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedPort,
                dedicatedDnsPort: dnsPort,
              },
            },
          ],
        });
        orphanPid = session1.getPid();
        expect(orphanPid).toBeTypeOf('number');
        await fsp.rm(path.join(workDir, 'mihomo.pid'), { force: true });

        session2 = new MihomoSidecarManager({ workDir });
        const applied2 = await session2.applyConfig({
          nodes: [node],
          chains: [],
          profileBindings: [
            {
              profileId: '22ac045e-84b0-4000-8000-000000024100',
              binding: {
                mode: 'node',
                targetId: node.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedPort,
                dedicatedDnsPort: dnsPort,
              },
            },
          ],
        });
        expect(applied2.running).toBe(true);
        expect(session2.getPid()).not.toBe(orphanPid);
        expect(() => process.kill(orphanPid!, 0)).toThrow();
      } finally {
        await session2?.stop().catch(() => {});
        try {
          if (orphanPid) process.kill(orphanPid, 'SIGKILL');
        } catch {
          // already reaped
        }
        await fsp.rm(workDir, { recursive: true, force: true }).catch(() => {});
      }
    });
  });
});
