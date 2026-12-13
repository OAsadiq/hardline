import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isBlockedIp, assertPublicHost } from '../lib/ssrf.js';

test('blocks private, loopback, link-local and reserved IPv4', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1', '192.0.2.10']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test('allows public IPv4, including neighbours of private ranges', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.15.255.255', '172.32.0.1', '100.63.255.255', '100.128.0.1', '11.0.0.1']) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test('blocks private and special IPv6, including IPv4 hidden inside IPv6', () => {
  for (const ip of ['::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '2001:db8::1',
    '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:7f00:1', '::127.0.0.1', '64:ff9b::a00:1',
    '2002:c0a8:0101::1', '2001:0:4136:e378::1']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test('allows public IPv6 and IPv4-mapped public addresses', () => {
  for (const ip of ['2606:4700:4700::1111', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test('refuses anything that is not an IP', () => {
  assert.equal(isBlockedIp('localhost'), true);
  assert.equal(isBlockedIp('not-an-ip'), true);
});

test('assertPublicHost rejects hostnames that resolve to loopback', async () => {
  await assert.rejects(assertPublicHost('localhost'), { code: 'BLOCKED_ADDRESS' });
  await assert.rejects(assertPublicHost('127.0.0.1'), { code: 'BLOCKED_ADDRESS' });
});
