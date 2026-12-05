import dns from 'node:dns';
import https from 'node:https';
import type net from 'node:net';
import { isForbiddenPrivateIp, isPrivateOrLocalHostname } from '@claudedeck/shared';

const MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT_MS = 15_000;

export function isForbiddenSubscriptionIp(rawIp: string): boolean {
  return isForbiddenPrivateIp(rawIp);
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  return isPrivateOrLocalHostname(hostname);
}

export async function defaultFetchHttpsText(
  urlString: string,
  redirectsLeft = 3,
  deadlineMs = Date.now() + SUBSCRIPTION_TIMEOUT_MS,
): Promise<string> {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('Invalid subscription URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Subscription URLs must strictly use https:// transport.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Subscription URLs with embedded credentials are not allowed.');
  }
  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrLoopbackHost(rawHostname)) {
    throw new Error(`Refusing subscription fetch to private or loopback host "${parsed.hostname}".`);
  }

  const remainingBeforeDns = deadlineMs - Date.now();
  if (remainingBeforeDns <= 0) {
    throw new Error('Subscription HTTPS fetch timed out.');
  }

  let dnsTimer: NodeJS.Timeout | null = null;
  let resolvedRecords: dns.LookupAddress[];
  try {
    resolvedRecords = await Promise.race([
      dns.promises.lookup(rawHostname, { all: true, verbatim: true }),
      new Promise<never>((_resolve, reject) => {
        dnsTimer = setTimeout(() => {
          reject(new Error('Subscription HTTPS fetch timed out.'));
        }, remainingBeforeDns);
      }),
    ]);
  } finally {
    if (dnsTimer !== null) {
      clearTimeout(dnsTimer);
    }
  }

  if (resolvedRecords.length === 0) {
    throw new Error(`Unable to resolve subscription host "${rawHostname}".`);
  }
  for (const rec of resolvedRecords) {
    if (isForbiddenSubscriptionIp(rec.address)) {
      throw new Error(
        `Refusing subscription fetch to "${rawHostname}": resolved to forbidden private or local IP "${rec.address}".`,
      );
    }
  }

  const pinnedLookup: net.LookupFunction = (_hostname, opts, cb) => {
    const wantAll =
      typeof opts === 'object' && opts !== null && Boolean((opts as { all?: boolean }).all);
    if (wantAll) {
      (cb as unknown as (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void)(
        null,
        resolvedRecords,
      );
      return;
    }
    const chosen = resolvedRecords[0]!;
    cb(null, chosen.address, chosen.family);
  };

  return new Promise<string>((resolve, reject) => {
    let settled = false;
    let redirected = false;
    let deadlineTimer: NodeJS.Timeout | null = null;

    const clearDeadline = (): void => {
      if (deadlineTimer !== null) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
    };

    const resolveOnce = (value: string): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearDeadline();
      resolve(value);
    };

    const rejectOnce = (err: unknown): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearDeadline();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      rejectOnce(new Error('Subscription HTTPS fetch timed out.'));
      return;
    }

    const req = https.get(
      parsed,
      {
        agent: false,
        timeout: remainingMs,
        lookup: pinnedLookup,
        headers: {
          'User-Agent': 'ClashMetaForClaudeDeck/1.0',
          Accept: 'text/plain, application/yaml, */*',
        },
      },
      (res) => {
        if (settled) {
          res.resume();
          return;
        }

        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            rejectOnce(new Error('Subscription URL exceeded maximum redirect depth.'));
            req.destroy();
            return;
          }
          const rawLocation = Array.isArray(res.headers.location)
            ? (res.headers.location[0] ?? '')
            : res.headers.location;
          let nextUrl: string;
          try {
            nextUrl = new URL(rawLocation, parsed).toString();
          } catch {
            rejectOnce(new Error(`Invalid redirect Location header "${rawLocation}".`));
            req.destroy();
            return;
          }
          redirected = true;
          clearDeadline();
          req.destroy();
          defaultFetchHttpsText(nextUrl, redirectsLeft - 1, deadlineMs).then(
            resolveOnce,
            rejectOnce,
          );
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          rejectOnce(new Error(`Subscription fetch failed with HTTP ${status}.`));
          return;
        }

        const rawContentLength = res.headers['content-length'];
        const contentLengthHeader = Array.isArray(rawContentLength)
          ? rawContentLength[0]
          : rawContentLength;
        if (contentLengthHeader !== undefined) {
          const declaredBytes = Number.parseInt(contentLengthHeader, 10);
          if (Number.isFinite(declaredBytes) && declaredBytes > MAX_SUBSCRIPTION_BYTES) {
            const err = new Error('Subscription payload exceeds 8 MiB safety limit.');
            res.resume();
            req.destroy(err);
            rejectOnce(err);
            return;
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) {
            return;
          }
          totalBytes += chunk.length;
          if (totalBytes > MAX_SUBSCRIPTION_BYTES) {
            const err = new Error('Subscription payload exceeds 8 MiB safety limit.');
            req.destroy(err);
            rejectOnce(err);
            return;
          }
          chunks.push(chunk);
        });
        res.on('aborted', () => {
          rejectOnce(new Error('Subscription HTTPS response was aborted before completion.'));
        });
        res.on('end', () => {
          if (!res.complete) {
            rejectOnce(
              new Error('Subscription HTTPS response ended prematurely before completion.'),
            );
            return;
          }
          resolveOnce(Buffer.concat(chunks).toString('utf8'));
        });
        res.on('error', rejectOnce);
      },
    );

    deadlineTimer = setTimeout(() => {
      const err = new Error('Subscription HTTPS fetch timed out.');
      req.destroy(err);
      rejectOnce(err);
    }, remainingMs);

    req.on('timeout', () => {
      if (redirected) {
        return;
      }
      const err = new Error('Subscription HTTPS fetch timed out.');
      req.destroy(err);
      rejectOnce(err);
    });
    req.on('error', (err) => {
      if (redirected) {
        return;
      }
      rejectOnce(err);
    });
  });
}
