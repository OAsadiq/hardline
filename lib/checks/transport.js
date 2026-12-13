// Hardline — HTTPS, redirect and certificate checks. Pure: takes probe results.

const DAY = 24 * 60 * 60 * 1000;

export function checkHttpsRedirect(httpResult) {
  const base = { id: 'https-redirect', category: 'transport', title: 'HTTP redirects to HTTPS', weight: 10 };
  const why = 'Visitors who type your address without https:// should be sent to the secure version automatically.';
  const fix = {
    nginx: 'server { listen 80; server_name example.com; return 301 https://$host$request_uri; }',
    apache: 'RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]',
    vercel: '// Automatic on Vercel for all domains.',
    netlify: '# Automatic on Netlify once HTTPS is enabled (Domain settings → HTTPS).',
  };
  if (!httpResult) return { ...base, status: 'info', detail: 'Port 80 didn\'t respond, so plain HTTP isn\'t reachable.' };
  if (httpResult.error) return { ...base, status: 'info', detail: `Plain HTTP check failed: ${httpResult.error}` };
  const last = httpResult.hops[httpResult.hops.length - 1];
  if (last.url.startsWith('https://')) return { ...base, status: 'pass', detail: `Redirects to ${last.url}` };
  return { ...base, status: 'fail', detail: 'Plain HTTP serves the page without redirecting to HTTPS.', why, fix };
}

export function checkCertificate(tlsInfo, now = Date.now()) {
  const base = { id: 'certificate', category: 'transport', title: 'TLS certificate', weight: 20 };
  const why = 'An invalid or expired certificate shows visitors a full-page browser warning and breaks trust in your site.';
  if (!tlsInfo) return { ...base, status: 'fail', detail: 'Couldn\'t connect over HTTPS on port 443.', why };
  if (!tlsInfo.authorized) {
    return { ...base, status: 'fail', detail: `Certificate isn't trusted: ${tlsInfo.authorizationError || 'unknown reason'}.`, why,
      fix: { nginx: '# Get a free certificate: sudo certbot --nginx -d example.com', apache: '# sudo certbot --apache -d example.com', vercel: '// Vercel issues certificates automatically once DNS points at it.', netlify: '# Netlify: Domain settings → HTTPS → Verify DNS / Provision certificate.' } };
  }
  const daysLeft = Math.floor((Date.parse(tlsInfo.validTo) - now) / DAY);
  if (daysLeft < 0) return { ...base, status: 'fail', detail: 'Certificate has expired.', why };
  if (daysLeft < 14) return { ...base, status: 'warn', detail: `Certificate expires in ${daysLeft} day(s). Check auto-renewal.`, why };
  return { ...base, status: 'pass', detail: `Valid, issued by ${tlsInfo.issuer || 'unknown'}, expires in ${daysLeft} days.` };
}

export function checkTlsVersion(tlsInfo) {
  const base = { id: 'tls-version', category: 'transport', title: 'TLS protocol version', weight: 10 };
  if (!tlsInfo) return { ...base, status: 'fail', detail: 'No TLS connection.' };
  const p = tlsInfo.protocol;
  if (p === 'TLSv1.3') return { ...base, status: 'pass', detail: 'TLS 1.3' };
  if (p === 'TLSv1.2') return { ...base, status: 'pass', detail: 'TLS 1.2 (TLS 1.3 is newer and faster if your server supports it).' };
  return { ...base, status: 'fail', detail: `Negotiated ${p || 'an unknown protocol'}, which is outdated and insecure.`,
    why: 'TLS 1.0 and 1.1 have known weaknesses and are rejected by modern browsers.',
    fix: { nginx: 'ssl_protocols TLSv1.2 TLSv1.3;', apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3', vercel: '// Managed by Vercel.', netlify: '# Managed by Netlify.' } };
}
