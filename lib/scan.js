// Hardline — run every check against one site and build the report.

import dns from 'node:dns/promises';
import { normalizeTarget } from './target.js';
import { assertPublicHost } from './ssrf.js';
import { fetchWithRedirects } from './fetch.js';
import { probeTls } from './tlsProbe.js';
import { checkHeaders } from './checks/headers.js';
import { checkCookies } from './checks/cookies.js';
import { checkHttpsRedirect, checkCertificate, checkTlsVersion } from './checks/transport.js';
import { checkSpf, checkDmarc, checkCaa } from './checks/dns.js';
import { score } from './score.js';

const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));
// "No such record" is a real answer (the record is missing). Anything else — timeouts,
// SERVFAIL, a resolver that refuses — means we don't know, and we must not report a
// missing record we never actually saw. Callers pass `null` to the check for "unknown".
const noRecords = (codes) => (e) => (codes.includes(e?.code) ? [] : Promise.reject(e));
const apexNone = noRecords(['ENODATA']);            // apex exists (we just fetched it)
const subdomainNone = noRecords(['ENODATA', 'ENOTFOUND']); // _dmarc may legitimately not exist

// DNS records live on the registrable domain, not "www.".
const apexOf = (host) => host.replace(/^www\./, '');

export async function scan(input, { now = Date.now() } = {}) {
  const target = normalizeTarget(input);
  const host = target.hostname;
  await assertPublicHost(host.replace(/^\[|\]$/g, ''));

  const apex = apexOf(host);
  const [httpsRes, httpRes, tlsRes, txt, dmarc, caa] = await Promise.all([
    settle(fetchWithRedirects(`https://${host}/`)),
    settle(fetchWithRedirects(`http://${host}/`)),
    settle(probeTls(host)),
    settle(dns.resolveTxt(apex).catch(apexNone)),
    settle(dns.resolveTxt(`_dmarc.${apex}`).catch(subdomainNone)),
    settle(dns.resolveCaa(apex).catch(apexNone)),
  ]);

  // Prefer the HTTPS response; fall back to wherever HTTP landed.
  const page = httpsRes.value?.final || httpRes.value?.final;
  if (!page) {
    const err = httpsRes.error || httpRes.error;
    throw Object.assign(new Error(`Couldn't reach ${host}: ${err?.message || 'no response'}`), { code: err?.code || 'UNREACHABLE' });
  }
  const isHttps = page.url.startsWith('https://');

  const findings = [
    checkCertificate(tlsRes.value || null, now),
    checkTlsVersion(tlsRes.value || null),
    checkHttpsRedirect(httpRes.error ? { error: httpRes.error.message } : httpRes.value),
    ...checkHeaders(page.headers, { isHttps }),
    checkCookies(page.setCookies, { isHttps }),
    checkSpf(txt.error ? null : txt.value),
    checkDmarc(dmarc.error ? null : dmarc.value),
    checkCaa(caa.error ? null : caa.value),
  ];

  return {
    target: host,
    finalUrl: page.url,
    scannedAt: new Date(now).toISOString(),
    ...score(findings),
    findings,
  };
}
