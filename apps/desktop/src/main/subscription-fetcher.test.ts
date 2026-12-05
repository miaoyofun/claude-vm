import dns from 'node:dns';
import { EventEmitter } from 'node:events';
import type http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  defaultFetchHttpsText,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
} from './subscription-fetcher.js';

interface MockHttpResponsePlan {
  statusCode: number;
  headers?: http.IncomingHttpHeaders;
  complete?: boolean;
  body?: string;
  onEmit?: (
    res: EventEmitter & {
      statusCode: number;
      headers: http.IncomingHttpHeaders;
      complete: boolean;
      resume: () => void;
    },
    req: http.ClientRequest,
  ) => void;
}

interface CapturedHttpsCall {
  url: string;
  options: https.RequestOptions;
  destroySpy: ReturnType<typeof vi.fn>;
}

function mockHttpsSequence(plans: MockHttpResponsePlan[]): CapturedHttpsCall[] {
  const calls: CapturedHttpsCall[] = [];
  let index = 0;

  vi.spyOn(https, 'get').mockImplementation(((
    urlInput: URL | string,
    opts: https.RequestOptions,
    cb: (res: http.IncomingMessage) => void,
  ) => {
    const plan = plans[Math.min(index, plans.length - 1)]!;
    index += 1;

    const req = new EventEmitter() as http.ClientRequest;
    const destroySpy = vi.fn((err?: Error) => {
      if (err) {
        queueMicrotask(() => req.emit('error', err));
      }
      return req;
    });
    req.destroy = destroySpy as unknown as http.ClientRequest['destroy'];

    calls.push({
      url: urlInput instanceof URL ? urlInput.href : String(urlInput),
      options: opts,
      destroySpy,
    });

    const res = Object.assign(new EventEmitter(), {
      statusCode: plan.statusCode,
      headers: plan.headers ?? {},
      complete: plan.complete ?? true,
      resume: () => undefined,
    });

    queueMicrotask(() => {
      cb(res as unknown as http.IncomingMessage);
      if (plan.onEmit) {
        plan.onEmit(res, req);
      } else if (plan.body !== undefined) {
        res.emit('data', Buffer.from(plan.body, 'utf8'));
        res.emit('end');
      }
    });

    return req;
  }) as unknown as typeof https.get);

  return calls;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('subscription-fetcher security & pinned DNS lookup', () => {
  it('invokes real pinnedLookup for both { all: true } and single-IP modes without re-resolving DNS', async () => {
    const resolved: dns.LookupAddress[] = [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ];
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue(
      resolved as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>,
    );

    const calls = mockHttpsSequence([
      {
        statusCode: 200,
        body: 'proxies: []\n',
      },
    ]);

    const body = await defaultFetchHttpsText('https://sub.example.com/list.yaml');
    expect(body).toBe('proxies: []\n');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.options.agent).toBe(false);
    expect(calls[0]!.options.headers).toMatchObject({
      'User-Agent': 'clash-verge/v1.7.7',
    });
    expect(JSON.stringify(calls[0]!.options.headers)).not.toContain('ClaudeDeck');

    const lookupFn = calls[0]!.options.lookup as net.LookupFunction | undefined;
    expect(lookupFn).toBeTypeOf('function');

    // 1. Test { all: true } callback contract
    const allResult = await new Promise<dns.LookupAddress[]>((resolve, reject) => {
      (
        lookupFn as unknown as (
          hostname: string,
          options: dns.LookupAllOptions,
          callback: (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void,
        ) => void
      )('sub.example.com', { all: true }, (err, addresses) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(addresses);
      });
    });
    expect(allResult).toEqual(resolved);

    // 2. Test single-IP callback contract ({} and numeric family option)
    const singleResultObj = await new Promise<{ address: string | dns.LookupAddress[]; family?: number }>(
      (resolve, reject) => {
        lookupFn!('sub.example.com', {}, (err, address, family) => {
          if (err) {
            reject(err);
            return;
          }
          resolve({ address, family });
        });
      },
    );
    expect(singleResultObj).toEqual({ address: '93.184.216.34', family: 4 });

    const singleResultFamily = await new Promise<{
      address: string | dns.LookupAddress[];
      family?: number;
    }>((resolve, reject) => {
      lookupFn!('sub.example.com', { family: 4 }, (err, address, family) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({ address, family });
      });
    });
    expect(singleResultFamily).toEqual({ address: '93.184.216.34', family: 4 });
  });

  it('rejects mixed [public, 127.0.0.1] and [public, private/link-local] DNS responses before opening any HTTPS socket', async () => {
    const httpsSpy = vi.spyOn(https, 'get');

    const badDnsSets: dns.LookupAddress[][] = [
      [
        { address: '93.184.216.34', family: 4 },
        { address: '127.0.0.1', family: 4 },
      ],
      [
        { address: '1.1.1.1', family: 4 },
        { address: '169.254.169.254', family: 4 },
      ],
      [
        { address: '8.8.8.8', family: 4 },
        { address: '::ffff:10.0.0.1', family: 6 },
      ],
    ];

    for (const records of badDnsSets) {
      vi.spyOn(dns.promises, 'lookup').mockResolvedValueOnce(
        records as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>,
      );
      await expect(defaultFetchHttpsText('https://dual-homed.example.com/sub')).rejects.toThrow(
        /forbidden private or local IP/i,
      );
    }

    expect(httpsSpy).not.toHaveBeenCalled();
  });

  it('follows valid HTTPS redirect chains while destroying intermediate sockets and blocks downgrades, private targets, depth overflow, and malformed Location', async () => {
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);

    // 1. Valid 2-hop HTTPS redirect chain -> succeeds and destroys redirect sockets
    const validCalls = mockHttpsSequence([
      { statusCode: 301, headers: { location: 'https://cdn1.example.com/step2' } },
      { statusCode: 302, headers: { location: '/final.yaml' } },
      { statusCode: 200, body: 'proxies:\n  - name: ok\n' },
    ]);
    const validText = await defaultFetchHttpsText('https://sub.example.com/start');
    expect(validText).toContain('name: ok');
    expect(validCalls).toHaveLength(3);
    expect(validCalls[0]!.destroySpy).toHaveBeenCalledTimes(1);
    expect(validCalls[1]!.destroySpy).toHaveBeenCalledTimes(1);
    expect(validCalls[2]!.url).toBe('https://cdn1.example.com/final.yaml');

    // 2. HTTPS -> HTTP downgrade redirect rejected
    vi.restoreAllMocks();
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);
    const downgradeCalls = mockHttpsSequence([
      { statusCode: 302, headers: { location: 'http://insecure.example.com/sub.yaml' } },
    ]);
    await expect(defaultFetchHttpsText('https://sub.example.com/downgrade')).rejects.toThrow(
      /strictly use https:\/\//i,
    );
    expect(downgradeCalls[0]!.destroySpy).toHaveBeenCalledTimes(1);

    // 3. Redirect to loopback host rejected
    vi.restoreAllMocks();
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);
    mockHttpsSequence([
      { statusCode: 307, headers: { location: 'https://127.0.0.1:8443/internal' } },
    ]);
    await expect(defaultFetchHttpsText('https://sub.example.com/ssrf')).rejects.toThrow(
      /private or loopback/i,
    );

    // 4. Exceeding max redirect depth (> 3) rejected and socket destroyed
    vi.restoreAllMocks();
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);
    const deepCalls = mockHttpsSequence([
      { statusCode: 302, headers: { location: 'https://sub.example.com/r1' } },
      { statusCode: 302, headers: { location: 'https://sub.example.com/r2' } },
      { statusCode: 302, headers: { location: 'https://sub.example.com/r3' } },
      { statusCode: 302, headers: { location: 'https://sub.example.com/r4' } },
    ]);
    await expect(defaultFetchHttpsText('https://sub.example.com/r0')).rejects.toThrow(
      /maximum redirect depth/i,
    );
    expect(deepCalls).toHaveLength(4);
    for (const call of deepCalls) {
      expect(call.destroySpy).toHaveBeenCalledTimes(1);
    }

    // 5. Malformed Location header rejected and socket destroyed
    vi.restoreAllMocks();
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);
    const malformedCalls = mockHttpsSequence([
      { statusCode: 302, headers: { location: 'https://[::1' } },
    ]);
    await expect(defaultFetchHttpsText('https://sub.example.com/bad-loc')).rejects.toThrow(
      /Invalid redirect Location/i,
    );
    expect(malformedCalls[0]!.destroySpy).toHaveBeenCalledTimes(1);
  });

  it('aborts chunked streaming responses exceeding the 8 MiB safety limit without Content-Length', async () => {
    vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
    ] as unknown as Awaited<ReturnType<typeof dns.promises.lookup>>);

    const calls = mockHttpsSequence([
      {
        statusCode: 200,
        headers: {},
        onEmit: (res) => {
          const oneMiB = Buffer.alloc(1024 * 1024, 0x61);
          for (let i = 0; i < 9; i += 1) {
            res.emit('data', oneMiB);
          }
          res.emit('end');
        },
      },
    ]);

    await expect(defaultFetchHttpsText('https://sub.example.com/stream-bomb')).rejects.toThrow(
      /8 MiB safety limit/i,
    );
    expect(calls[0]!.destroySpy).toHaveBeenCalledTimes(1);
  });

  it('exposes SSRF host and IP classifiers consistently', () => {
    expect(isPrivateOrLoopbackHost('metadata.google.internal.')).toBe(true);
    expect(isPrivateOrLoopbackHost('sub.example.com')).toBe(false);
    expect(isForbiddenSubscriptionIp('127.0.0.1')).toBe(true);
    expect(isForbiddenSubscriptionIp('93.184.216.34')).toBe(false);
  });
});
