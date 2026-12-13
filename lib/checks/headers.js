// Hardline — security header checks.
// Input: a lowercase header map (as node gives it). Output: findings. Pure.

const get = (h, name) => {
  const v = h[name];
  return Array.isArray(v) ? v.join(', ') : v;
};

const fixes = (header, value) => ({
  nginx: `add_header ${header} "${value}" always;`,
  apache: `Header always set ${header} "${value}"`,
  vercel: `// vercel.json → "headers": [{ "source": "/(.*)", "headers": [{ "key": "${header}", "value": "${value}" }] }]`,
  netlify: `# _headers\n/*\n  ${header}: ${value}`,
});

export function checkHsts(h, { isHttps }) {
  const v = get(h, 'strict-transport-security');
  const base = { id: 'hsts', category: 'headers', title: 'Strict-Transport-Security (HSTS)', weight: 15 };
  const why = 'HSTS tells browsers to only ever use HTTPS for your site, so attackers on public Wi-Fi can\'t downgrade visitors to an unencrypted connection.';
  const recommended = 'max-age=31536000; includeSubDomains';
  if (!isHttps) return { ...base, status: 'fail', detail: 'The site isn\'t served over HTTPS, so HSTS can\'t apply.', why };
  if (!v) return { ...base, status: 'fail', detail: 'Header is missing.', why, fix: fixes('Strict-Transport-Security', recommended) };
  const maxAge = Number((v.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0);
  if (maxAge < 15552000) {
    return { ...base, status: 'warn', detail: `max-age is ${maxAge} seconds; at least 6 months (15552000) is recommended.`, why, fix: fixes('Strict-Transport-Security', recommended) };
  }
  return { ...base, status: 'pass', detail: v };
}

export function checkCsp(h) {
  const v = get(h, 'content-security-policy');
  const ro = get(h, 'content-security-policy-report-only');
  const base = { id: 'csp', category: 'headers', title: 'Content-Security-Policy (CSP)', weight: 20 };
  const why = 'A CSP limits where scripts, styles and frames can load from. It is the strongest browser defence against cross-site scripting (XSS).';
  const starter = "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'";
  if (!v) {
    return { ...base, status: 'fail', detail: ro ? 'Only a report-only policy is set, so nothing is enforced yet.' : 'Header is missing.', why, fix: fixes('Content-Security-Policy', starter) };
  }
  const weak = [];
  if (/script-src[^;]*'unsafe-inline'/i.test(v) || (!/script-src/i.test(v) && /default-src[^;]*'unsafe-inline'/i.test(v))) weak.push("allows 'unsafe-inline' scripts");
  if (/'unsafe-eval'/i.test(v)) weak.push("allows 'unsafe-eval'");
  if (/(script-src|default-src)[^;]*(\s|^)\*(\s|;|$)/i.test(v)) weak.push('allows scripts from any origin (*)');
  if (weak.length) return { ...base, status: 'warn', detail: `Policy is set but ${weak.join(', ')}.`, why, fix: fixes('Content-Security-Policy', starter) };
  return { ...base, status: 'pass', detail: v.length > 160 ? v.slice(0, 157) + '…' : v };
}

export function checkFraming(h) {
  const xfo = get(h, 'x-frame-options');
  const csp = get(h, 'content-security-policy') || '';
  const base = { id: 'framing', category: 'headers', title: 'Clickjacking protection', weight: 10 };
  const why = 'Without this, another site can load yours in an invisible frame and trick visitors into clicking buttons they can\'t see.';
  if (/frame-ancestors/i.test(csp)) return { ...base, status: 'pass', detail: 'Set via CSP frame-ancestors.' };
  if (xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) return { ...base, status: 'pass', detail: `X-Frame-Options: ${xfo}` };
  return { ...base, status: 'fail', detail: xfo ? `X-Frame-Options has an invalid value: ${xfo}` : 'No X-Frame-Options or CSP frame-ancestors.', why, fix: fixes('X-Frame-Options', 'SAMEORIGIN') };
}

export function checkNosniff(h) {
  const v = get(h, 'x-content-type-options');
  const base = { id: 'nosniff', category: 'headers', title: 'X-Content-Type-Options', weight: 5 };
  if (v && v.trim().toLowerCase() === 'nosniff') return { ...base, status: 'pass', detail: 'nosniff' };
  return { ...base, status: 'fail', detail: 'Header is missing or not set to nosniff.', why: 'Stops browsers from guessing file types, which can turn an uploaded file into executable script.', fix: fixes('X-Content-Type-Options', 'nosniff') };
}

export function checkReferrer(h) {
  const v = (get(h, 'referrer-policy') || '').toLowerCase();
  const base = { id: 'referrer', category: 'headers', title: 'Referrer-Policy', weight: 5 };
  const why = 'Controls how much of your page URL is shared with other sites when visitors click links, which can leak tokens or private paths.';
  if (!v) return { ...base, status: 'warn', detail: 'Header is missing (browsers default to strict-origin-when-cross-origin).', why, fix: fixes('Referrer-Policy', 'strict-origin-when-cross-origin') };
  if (/unsafe-url|no-referrer-when-downgrade/.test(v)) return { ...base, status: 'fail', detail: `"${v}" sends full URLs to other sites.`, why, fix: fixes('Referrer-Policy', 'strict-origin-when-cross-origin') };
  return { ...base, status: 'pass', detail: v };
}

export function checkPermissions(h) {
  const v = get(h, 'permissions-policy');
  const base = { id: 'permissions', category: 'headers', title: 'Permissions-Policy', weight: 5 };
  if (v) return { ...base, status: 'pass', detail: v.length > 120 ? v.slice(0, 117) + '…' : v };
  return { ...base, status: 'warn', detail: 'Header is missing.', why: 'Lets you switch off powerful browser features (camera, microphone, location) your site doesn\'t use, so injected code can\'t use them either.', fix: fixes('Permissions-Policy', 'camera=(), microphone=(), geolocation=()') };
}

export function checkDisclosure(h) {
  const leaks = [];
  const server = get(h, 'server');
  if (server && /\d/.test(server)) leaks.push(`Server: ${server}`);
  for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
    const v = get(h, name);
    if (v) leaks.push(`${name}: ${v}`);
  }
  const base = { id: 'disclosure', category: 'disclosure', title: 'Software version disclosure', weight: 5 };
  if (!leaks.length) return { ...base, status: 'pass', detail: 'No software versions advertised in headers.' };
  return {
    ...base, status: 'warn', detail: leaks.join(' · '),
    why: 'Advertising exact software versions makes it easy for attackers to look up known vulnerabilities for that version.',
    fix: {
      nginx: 'server_tokens off;',
      apache: 'ServerTokens Prod\nServerSignature Off',
      vercel: '// Remove X-Powered-By in your framework (e.g. Next.js: poweredByHeader: false)',
      netlify: '# Remove the header in your framework or app server config',
    },
  };
}

export function checkHeaders(h, ctx) {
  return [checkHsts(h, ctx), checkCsp(h), checkFraming(h), checkNosniff(h), checkReferrer(h), checkPermissions(h), checkDisclosure(h)];
}
