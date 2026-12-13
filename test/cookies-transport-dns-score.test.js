import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSetCookie, checkCookies } from '../lib/checks/cookies.js';
import { checkHttpsRedirect, checkCertificate, checkTlsVersion } from '../lib/checks/transport.js';
import { checkSpf, checkDmarc, checkCaa } from '../lib/checks/dns.js';
import { score, gradeFor } from '../lib/score.js';
import { rateLimit } from '../lib/rateLimit.js';

test('parses Set-Cookie flags case-insensitively', () => {
  assert.deepEqual(parseSetCookie('sid=abc; Path=/; secure; HTTPONLY; SameSite=Lax'), { name: 'sid', secure: true, httpOnly: true, sameSite: 'lax' });
  assert.deepEqual(parseSetCookie('a=b=c'), { name: 'a', secure: false, httpOnly: false, sameSite: null });
});

test('cookie check: none, all good, some bad, all bad, SameSite=None without Secure', () => {
  assert.equal(checkCookies([], { isHttps: true }).status, 'pass');
  assert.equal(checkCookies(['a=1; Secure; HttpOnly; SameSite=Strict'], { isHttps: true }).status, 'pass');
  assert.equal(checkCookies(['a=1; Secure; HttpOnly; SameSite=Strict', 'b=2'], { isHttps: true }).status, 'warn');
  assert.equal(checkCookies(['b=2'], { isHttps: true }).status, 'fail');
  assert.match(checkCookies(['c=3; HttpOnly; SameSite=None'], { isHttps: false }).detail, /required with SameSite=None/);
});

test('https redirect', () => {
  assert.equal(checkHttpsRedirect({ hops: [{ url: 'http://a.com/' }, { url: 'https://a.com/' }] }).status, 'pass');
  assert.equal(checkHttpsRedirect({ hops: [{ url: 'http://a.com/' }] }).status, 'fail');
  assert.equal(checkHttpsRedirect(null).status, 'info');
  assert.equal(checkHttpsRedirect({ error: 'ECONNREFUSED' }).status, 'info');
});

test('certificate validity and expiry', () => {
  const now = Date.parse('2026-12-01T00:00:00Z');
  const ok = { authorized: true, validTo: 'Mar  1 00:00:00 2027 GMT', issuer: "Let's Encrypt", protocol: 'TLSv1.3' };
  assert.equal(checkCertificate(ok, now).status, 'pass');
  assert.equal(checkCertificate({ ...ok, validTo: 'Dec  5 00:00:00 2026 GMT' }, now).status, 'warn');
  assert.equal(checkCertificate({ ...ok, validTo: 'Nov  1 00:00:00 2026 GMT' }, now).status, 'fail');
  assert.equal(checkCertificate({ ...ok, authorized: false, authorizationError: 'CERT_HAS_EXPIRED' }, now).status, 'fail');
  assert.equal(checkCertificate(null, now).status, 'fail');
});

test('TLS version', () => {
  assert.equal(checkTlsVersion({ protocol: 'TLSv1.3' }).status, 'pass');
  assert.equal(checkTlsVersion({ protocol: 'TLSv1.2' }).status, 'pass');
  assert.equal(checkTlsVersion({ protocol: 'TLSv1' }).status, 'fail');
});

test('SPF, DMARC, CAA', () => {
  assert.equal(checkSpf([]).status, 'warn');
  assert.equal(checkSpf([['v=spf1 include:_spf.google.com ~all']]).status, 'pass');
  assert.equal(checkSpf([['v=spf1 include:a ', '-all']]).status, 'pass'); // split TXT strings
  assert.equal(checkSpf([['v=spf1 +all']]).status, 'fail');
  assert.equal(checkSpf([['v=spf1 -all'], ['v=spf1 ~all']]).status, 'fail');
  assert.equal(checkDmarc([]).status, 'warn');
  assert.equal(checkDmarc([['v=DMARC1; p=none; rua=mailto:x@y.com']]).status, 'warn');
  assert.equal(checkDmarc([['v=DMARC1; p=reject']]).status, 'pass');
  assert.equal(checkCaa([]).status, 'info');
  // a failed lookup is "unknown", never "missing"
  for (const check of [checkSpf, checkDmarc, checkCaa]) {
    const r = check(null);
    assert.equal(r.status, 'info');
    assert.match(r.detail, /Couldn't look up/);
  }
  assert.equal(checkCaa([{ critical: 0, issue: 'letsencrypt.org' }]).status, 'pass');
});

test('score and grade', () => {
  assert.deepEqual([90, 75, 60, 40, 39].map(gradeFor), ['A', 'B', 'C', 'D', 'F']);
  const all = (status) => [{ id: 'x', weight: 10, status }, { id: 'y', weight: 10, status }];
  assert.equal(score(all('pass')).score, 100);
  assert.equal(score(all('warn')).score, 50);
  assert.equal(score(all('fail')).score, 0);
  // info findings don't affect the score
  assert.equal(score([...all('pass'), { id: 'caa', weight: 2, status: 'info' }]).score, 100);
  // a failed certificate caps the grade at F
  const r = score([{ id: 'certificate', weight: 20, status: 'fail' }, { id: 'h', weight: 100, status: 'pass' }]);
  assert.equal(r.grade, 'F');
  assert.equal(r.capped, true);
});

test('rate limit allows up to the limit then blocks with retryAfter', () => {
  const t = 1_000_000;
  for (let i = 0; i < 3; i++) assert.equal(rateLimit('ip-a', { limit: 3, now: t + i }).ok, true);
  const blocked = rateLimit('ip-a', { limit: 3, now: t + 10 });
  assert.equal(blocked.ok, false);
  assert.ok(blocked.retryAfter > 0);
  assert.equal(rateLimit('ip-a', { limit: 3, now: t + 61_000 }).ok, true); // window passed
  assert.equal(rateLimit('ip-b', { limit: 3, now: t }).ok, true); // separate key
});
