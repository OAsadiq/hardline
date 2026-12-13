// Hardline — fetching a page safely.
//
// Uses node:http(s) directly (not global fetch) so we can pass guardedLookup: every
// connection, including each redirect hop, is checked against private address space at
// the moment it is made. Redirects are followed by hand so each hop is re-validated.

import http from 'node:http';
import https from 'node:https';
import { guardedLookup } from './ssrf.js';
import { normalizeHopUrl } from './hop.js';

const USER_AGENT = 'HardlineScanner/0.1 (+passive security check; read-only)';

/** One request, no redirects. Resolves with status, headers and a truncated body. */
export function requestOnce(url, { timeoutMs = 8000, maxBytes = 256 * 1024 } = {}) {
  const u = new URL(url);
  const mod = u.protocol === 'http:' ? http : https;
  return new Promise((resolve, reject) => {
    const req = mod.request(u, {
      method: 'GET',
      lookup: guardedLookup,
      timeout: timeoutMs,
      headers: { 'user-agent': USER_AGENT, accept: 'text/html,*/*;q=0.8', 'accept-encoding': 'identity' },
      // We want to *report* bad certificates, not crash on them.
      rejectUnauthorized: false,
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size <= maxBytes) chunks.push(c);
        else res.destroy();
      });
      const done = () => resolve({
        url: u.href,
        status: res.statusCode,
        headers: res.headers,
        setCookies: res.headers['set-cookie'] || [],
        body: Buffer.concat(chunks).toString('utf8'),
        truncated: size > maxBytes,
      });
      res.on('end', done);
      res.on('close', done);
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error(`Timed out after ${timeoutMs / 1000}s`), { code: 'TIMEOUT' })));
    req.on('error', reject);
    req.end();
  });
}

/** Follow up to maxHops redirects, re-validating every hop. Returns the hop chain. */
export async function fetchWithRedirects(url, { maxHops = 5, ...opts } = {}) {
  const hops = [];
  let current = url;
  for (let i = 0; i <= maxHops; i++) {
    const res = await requestOnce(current, opts);
    hops.push(res);
    const loc = res.headers.location;
    if (res.status >= 300 && res.status < 400 && loc) {
      current = normalizeHopUrl(loc, current); // throws on non-http(s) / bad port / private literal
      continue;
    }
    return { final: res, hops };
  }
  throw Object.assign(new Error(`Too many redirects (more than ${maxHops}).`), { code: 'TOO_MANY_REDIRECTS' });
}
