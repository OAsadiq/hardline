// Hardline — validating a redirect target before we follow it.

import net from 'node:net';
import { isBlockedIp } from './ssrf.js';

export function normalizeHopUrl(location, base) {
  let next;
  try { next = new URL(location, base); } catch {
    throw Object.assign(new Error('The site redirected to an invalid address.'), { code: 'BAD_REDIRECT' });
  }
  if (next.protocol !== 'http:' && next.protocol !== 'https:') {
    throw Object.assign(new Error(`The site redirected to an unsupported address (${next.protocol}).`), { code: 'BAD_REDIRECT' });
  }
  if (next.username || next.password || (next.port && !['80', '443'].includes(next.port))) {
    throw Object.assign(new Error('The site redirected to a non-standard address we won\'t follow.'), { code: 'BAD_REDIRECT' });
  }
  const host = next.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) && isBlockedIp(host)) {
    throw Object.assign(new Error('The site redirected to a private address.'), { code: 'BLOCKED_ADDRESS' });
  }
  return next.href;
}
