// Hardline — turning whatever a person types into a URL we're willing to scan.

import net from 'node:net';
import { isBlockedIp } from './ssrf.js';

export class InvalidTargetError extends Error {
  constructor(message) { super(message); this.code = 'INVALID_TARGET'; }
}

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home.arpa', '.intranet', '.corp'];

/**
 * "example.com", "https://example.com/path?x=1" → URL("https://example.com/").
 * We scan the site's front door, not an arbitrary path, and only on standard ports.
 */
export function normalizeTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new InvalidTargetError('Enter a website address, like example.com.');
  if (raw.length > 2048) throw new InvalidTargetError('That address is too long.');

  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url;
  try { url = new URL(withScheme); } catch { throw new InvalidTargetError('That doesn\'t look like a valid website address.'); }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new InvalidTargetError('Only http:// and https:// websites can be scanned.');
  }
  if (url.username || url.password) throw new InvalidTargetError('Addresses with a username or password aren\'t allowed.');
  if (url.port && !['80', '443'].includes(url.port)) throw new InvalidTargetError('Only standard web ports (80 and 443) can be scanned.');

  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (net.isIP(host)) {
    if (isBlockedIp(host)) throw new InvalidTargetError('Private, local and reserved addresses can\'t be scanned.');
  } else {
    if (!host.includes('.')) throw new InvalidTargetError('Enter a full domain name, like example.com.');
    if (host === 'localhost' || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
      throw new InvalidTargetError('Local and internal hostnames can\'t be scanned.');
    }
  }

  return new URL(`https://${url.hostname}/`);
}
