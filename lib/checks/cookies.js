// Hardline — cookie flag checks. Pure.

export function parseSetCookie(line) {
  const [pair, ...attrs] = String(line).split(';');
  const name = pair.split('=')[0].trim();
  const flags = {};
  for (const a of attrs) {
    const [k, ...v] = a.trim().split('=');
    flags[k.toLowerCase()] = v.length ? v.join('=').trim() : true;
  }
  return { name, secure: !!flags.secure, httpOnly: !!flags.httponly, sameSite: typeof flags.samesite === 'string' ? flags.samesite.toLowerCase() : null };
}

export function checkCookies(setCookies, { isHttps }) {
  const base = { id: 'cookies', category: 'cookies', title: 'Cookie security flags', weight: 10 };
  if (!setCookies.length) return { ...base, status: 'pass', detail: 'No cookies set on the home page.' };
  const problems = [];
  for (const c of setCookies.map(parseSetCookie)) {
    const missing = [];
    if (isHttps && !c.secure) missing.push('Secure');
    if (!c.httpOnly) missing.push('HttpOnly');
    if (!c.sameSite) missing.push('SameSite');
    else if (c.sameSite === 'none' && !c.secure) missing.push('Secure (required with SameSite=None)');
    if (missing.length) problems.push(`${c.name} (missing ${missing.join(', ')})`);
  }
  if (!problems.length) return { ...base, status: 'pass', detail: `${setCookies.length} cookie(s), all with Secure, HttpOnly and SameSite.` };
  return {
    ...base,
    status: problems.length === setCookies.length ? 'fail' : 'warn',
    detail: problems.join(' · '),
    why: 'Secure keeps cookies off unencrypted connections, HttpOnly hides them from JavaScript (limiting XSS damage), and SameSite helps block cross-site request forgery. Cookies that scripts genuinely need to read can skip HttpOnly.',
    fix: {
      nginx: 'proxy_cookie_flags ~ secure httponly samesite=lax;',
      apache: 'Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"',
      vercel: '// Set flags where the cookie is created, e.g. res.setHeader("Set-Cookie", "id=...; Secure; HttpOnly; SameSite=Lax; Path=/")',
      netlify: '// Set flags where the cookie is created in your functions or framework',
    },
  };
}
