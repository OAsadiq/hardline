import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkHsts, checkCsp, checkFraming, checkNosniff, checkReferrer, checkPermissions, checkDisclosure } from '../lib/checks/headers.js';

test('HSTS: missing, short, good, and not-https', () => {
  assert.equal(checkHsts({}, { isHttps: true }).status, 'fail');
  assert.ok(checkHsts({}, { isHttps: true }).fix.nginx.includes('Strict-Transport-Security'));
  assert.equal(checkHsts({ 'strict-transport-security': 'max-age=300' }, { isHttps: true }).status, 'warn');
  assert.equal(checkHsts({ 'strict-transport-security': 'max-age=31536000; includeSubDomains' }, { isHttps: true }).status, 'pass');
  assert.equal(checkHsts({ 'strict-transport-security': 'max-age=31536000' }, { isHttps: false }).status, 'fail');
});

test('CSP: missing, report-only, weak, strong', () => {
  assert.equal(checkCsp({}).status, 'fail');
  assert.match(checkCsp({ 'content-security-policy-report-only': "default-src 'self'" }).detail, /report-only/);
  assert.equal(checkCsp({ 'content-security-policy': "script-src 'self' 'unsafe-inline'" }).status, 'warn');
  assert.equal(checkCsp({ 'content-security-policy': "default-src 'self' 'unsafe-eval'" }).status, 'warn');
  assert.equal(checkCsp({ 'content-security-policy': 'default-src *' }).status, 'warn');
  assert.equal(checkCsp({ 'content-security-policy': "default-src 'self'; script-src 'self' https://cdn.example.com" }).status, 'pass');
  // unsafe-inline in style-src only is not a script risk
  assert.equal(checkCsp({ 'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'" }).status, 'pass');
});

test('framing: CSP frame-ancestors or valid X-Frame-Options', () => {
  assert.equal(checkFraming({}).status, 'fail');
  assert.equal(checkFraming({ 'x-frame-options': 'DENY' }).status, 'pass');
  assert.equal(checkFraming({ 'x-frame-options': 'ALLOW-FROM https://x.com' }).status, 'fail');
  assert.equal(checkFraming({ 'content-security-policy': "frame-ancestors 'none'" }).status, 'pass');
});

test('nosniff, referrer, permissions', () => {
  assert.equal(checkNosniff({ 'x-content-type-options': 'nosniff' }).status, 'pass');
  assert.equal(checkNosniff({}).status, 'fail');
  assert.equal(checkReferrer({}).status, 'warn');
  assert.equal(checkReferrer({ 'referrer-policy': 'unsafe-url' }).status, 'fail');
  assert.equal(checkReferrer({ 'referrer-policy': 'no-referrer' }).status, 'pass');
  assert.equal(checkPermissions({}).status, 'warn');
  assert.equal(checkPermissions({ 'permissions-policy': 'camera=()' }).status, 'pass');
});

test('disclosure flags versions but not bare server names', () => {
  assert.equal(checkDisclosure({ server: 'nginx' }).status, 'pass');
  assert.equal(checkDisclosure({ server: 'cloudflare' }).status, 'pass');
  const r = checkDisclosure({ server: 'Apache/2.4.29 (Ubuntu)', 'x-powered-by': 'PHP/7.2.24' });
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /Apache\/2\.4\.29/);
  assert.match(r.detail, /PHP\/7\.2\.24/);
});
