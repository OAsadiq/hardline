// Hardline — blocking requests to private networks (SSRF protection).
//
// A scanner fetches whatever URL a stranger types in. Without this guard, someone could
// point it at http://localhost, a router admin page, or a cloud metadata endpoint
// (169.254.169.254) and use our server to reach places they can't. Every address we are
// about to connect to — including after redirects, and at the moment of connection, not
// just at validation time — must be a public unicast address.

import net from 'node:net';
import dns from 'node:dns';

const V4_BLOCKS = [
  ['0.0.0.0', 8],        // "this" network
  ['10.0.0.0', 8],       // private
  ['100.64.0.0', 10],    // carrier-grade NAT
  ['127.0.0.0', 8],      // loopback
  ['169.254.0.0', 16],   // link-local (cloud metadata lives here)
  ['172.16.0.0', 12],    // private
  ['192.0.0.0', 24],     // IETF protocol assignments
  ['192.0.2.0', 24],     // documentation
  ['192.88.99.0', 24],   // 6to4 relay
  ['192.168.0.0', 16],   // private
  ['198.18.0.0', 15],    // benchmarking
  ['198.51.100.0', 24],  // documentation
  ['203.0.113.0', 24],   // documentation
  ['224.0.0.0', 4],      // multicast
  ['240.0.0.0', 4],      // reserved + broadcast
];

const v4ToInt = (ip) => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;

function isBlockedV4(ip) {
  const n = v4ToInt(ip);
  return V4_BLOCKS.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (n & mask) === (v4ToInt(base) & mask);
  });
}

// Expand an IPv6 address to 8 numeric groups.
function v6Groups(ip) {
  let addr = ip.toLowerCase().split('%')[0];
  // Trailing embedded IPv4 (e.g. ::ffff:1.2.3.4)
  const v4 = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = v4ToInt(v4[1]);
    addr = addr.slice(0, -v4[1].length) + ((n >>> 16).toString(16)) + ':' + ((n & 0xffff).toString(16));
  }
  const [head, tail] = addr.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  const groups = t === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.map((g) => parseInt(g || '0', 16));
}

function isBlockedV6(ip) {
  const g = v6Groups(ip);
  if (g.length !== 8 || g.some(Number.isNaN)) return true; // unparseable: refuse
  const allZeroUntil = (i) => g.slice(0, i).every((x) => x === 0);
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d): judge the IPv4 inside.
  if (allZeroUntil(5) && (g[5] === 0xffff || g[5] === 0)) {
    if (g[5] === 0 && g[6] === 0 && g[7] <= 1) return true; // :: and ::1
    const v4 = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join('.');
    return isBlockedV4(v4);
  }
  if (g[0] === 0x64 && g[1] === 0xff9b) { // NAT64 64:ff9b::/96
    return isBlockedV4([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join('.'));
  }
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x2002) { // 6to4: embedded IPv4 in groups 1-2
    return isBlockedV4([g[1] >> 8, g[1] & 255, g[2] >> 8, g[2] & 255].join('.'));
  }
  if (g[0] === 0x2001 && g[1] === 0) return true; // Teredo — tunnels to arbitrary v4
  return false;
}

/** True if we must never connect to this IP address. */
export function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return isBlockedV4(ip);
  if (family === 6) return isBlockedV6(ip);
  return true;
}

export class BlockedAddressError extends Error {
  constructor(host, ip) {
    super(`Refusing to connect to ${host}${ip && ip !== host ? ` (${ip})` : ''}: not a public internet address.`);
    this.code = 'BLOCKED_ADDRESS';
  }
}

/**
 * A drop-in replacement for dns.lookup that refuses private addresses. Passed as the
 * `lookup` option to http(s).request / tls.connect, so the check happens at connection
 * time and a DNS answer can't change between "validate" and "connect" (DNS rebinding).
 */
export function guardedLookup(hostname, options, callback) {
  if (typeof options === 'function') { callback = options; options = {}; }
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    const list = Array.isArray(addresses) ? addresses : [{ address: addresses, family: options.family || 4 }];
    const bad = list.find((a) => isBlockedIp(a.address));
    if (bad || list.length === 0) return callback(new BlockedAddressError(hostname, bad?.address));
    if (options.all) return callback(null, list);
    return callback(null, list[0].address, list[0].family);
  });
}

/** Resolve a hostname up front so we can fail fast with a clear message. */
export async function assertPublicHost(hostname) {
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) throw new BlockedAddressError(hostname, hostname);
    return [hostname];
  }
  const list = await dns.promises.lookup(hostname, { all: true });
  const bad = list.find((a) => isBlockedIp(a.address));
  if (bad || list.length === 0) throw new BlockedAddressError(hostname, bad?.address);
  return list.map((a) => a.address);
}
