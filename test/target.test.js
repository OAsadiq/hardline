import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeTarget } from '../lib/target.js';
import { normalizeHopUrl } from '../lib/hop.js';

test('adds https and scans the front door', () => {
  assert.equal(normalizeTarget('example.com').href, 'https://example.com/');
  assert.equal(normalizeTarget('  HTTP://Example.com/some/path?q=1#x ').href, 'https://example.com/');
  assert.equal(normalizeTarget('https://www.example.com:443').href, 'https://www.example.com/');
});

test('rejects empty, malformed and non-web inputs', () => {
  for (const bad of ['', '   ', 'ftp://example.com', 'file:///etc/passwd', 'javascript:alert(1)', 'http://', 'example']) {
    assert.throws(() => normalizeTarget(bad), { code: 'INVALID_TARGET' }, bad);
  }
});

test('rejects credentials, odd ports and local names', () => {
  for (const bad of ['https://user:pass@example.com', 'example.com:8080', 'localhost', 'printer.local',
    'db.internal', 'http://127.0.0.1', 'http://[::1]/', 'http://169.254.169.254/latest/meta-data', 'http://10.0.0.5']) {
    assert.throws(() => normalizeTarget(bad), { code: 'INVALID_TARGET' }, bad);
  }
});

test('redirect hops are re-validated', () => {
  assert.equal(normalizeHopUrl('/login', 'https://example.com/'), 'https://example.com/login');
  assert.equal(normalizeHopUrl('https://www.example.com/', 'http://example.com/'), 'https://www.example.com/');
  assert.throws(() => normalizeHopUrl('http://127.0.0.1/', 'https://example.com/'), { code: 'BLOCKED_ADDRESS' });
  assert.throws(() => normalizeHopUrl('http://[::ffff:169.254.169.254]/', 'https://example.com/'), { code: 'BLOCKED_ADDRESS' });
  assert.throws(() => normalizeHopUrl('file:///etc/passwd', 'https://example.com/'), { code: 'BAD_REDIRECT' });
  assert.throws(() => normalizeHopUrl('https://example.com:2375/', 'https://example.com/'), { code: 'BAD_REDIRECT' });
});
