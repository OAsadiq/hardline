// Hardline — reading a site's TLS certificate and protocol.

import tls from 'node:tls';
import { guardedLookup } from './ssrf.js';

export function probeTls(hostname, { timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      lookup: guardedLookup,
      rejectUnauthorized: false, // we inspect validity ourselves and report it
      timeout: timeoutMs,
    }, () => {
      const cert = socket.getPeerCertificate();
      const result = {
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        protocol: socket.getProtocol(),
        validFrom: cert?.valid_from || null,
        validTo: cert?.valid_to || null,
        issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
        subjectAltNames: cert?.subjectaltname || '',
      };
      socket.end();
      resolve(result);
    });
    socket.on('timeout', () => socket.destroy(Object.assign(new Error('TLS handshake timed out'), { code: 'TIMEOUT' })));
    socket.on('error', reject);
  });
}
