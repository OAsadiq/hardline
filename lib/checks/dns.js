// Hardline — DNS / email-spoofing checks. Pure: takes looked-up records.
// `null` means the lookup itself failed, so we report "couldn't check", never "missing".

const unknown = (base) => ({ ...base, status: 'info', detail: 'Couldn\'t look up this DNS record right now, so it wasn\'t scored.' });

export function checkSpf(txtRecords) {
  const base = { id: 'spf', category: 'dns', title: 'SPF record (email spoofing)', weight: 5 };
  if (txtRecords == null) return unknown(base);
  const why = 'SPF lists which servers may send email as your domain. Without it, anyone can send convincing phishing emails "from" you.';
  const spf = txtRecords.map((r) => r.join('')).filter((r) => /^v=spf1\b/i.test(r));
  if (spf.length === 0) return { ...base, status: 'warn', detail: 'No SPF record found.', why, fix: { dns: 'TXT @  "v=spf1 include:<your email provider> -all"   (or "v=spf1 -all" if the domain sends no email)' } };
  if (spf.length > 1) return { ...base, status: 'fail', detail: 'Multiple SPF records found; receivers treat this as invalid.', why, fix: { dns: 'Merge them into a single TXT record starting with v=spf1.' } };
  if (/\+all\b/i.test(spf[0])) return { ...base, status: 'fail', detail: '"+all" lets every server on the internet send as your domain.', why, fix: { dns: 'Change +all to -all (or ~all while testing).' } };
  return { ...base, status: 'pass', detail: spf[0] };
}

export function checkDmarc(dmarcTxt) {
  const base = { id: 'dmarc', category: 'dns', title: 'DMARC record (email spoofing)', weight: 5 };
  if (dmarcTxt == null) return unknown(base);
  const why = 'DMARC tells mail providers what to do with email that fails SPF/DKIM checks, and sends you reports about who is spoofing you.';
  const rec = dmarcTxt.map((r) => r.join('')).find((r) => /^v=DMARC1/i.test(r));
  if (!rec) return { ...base, status: 'warn', detail: 'No DMARC record at _dmarc.', why, fix: { dns: 'TXT _dmarc  "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com"' } };
  const p = ((rec.match(/;\s*p\s*=\s*(\w+)/i) || [])[1] || '').toLowerCase();
  if (p === 'none') return { ...base, status: 'warn', detail: 'DMARC is in monitor-only mode (p=none), so spoofed mail is still delivered.', why, fix: { dns: 'Once reports look clean, move to p=quarantine, then p=reject.' } };
  return { ...base, status: 'pass', detail: rec };
}

export function checkCaa(caaRecords) {
  const base = { id: 'caa', category: 'dns', title: 'CAA record', weight: 2 };
  if (caaRecords == null) return unknown(base);
  if (caaRecords.length) return { ...base, status: 'pass', detail: caaRecords.map((r) => `${r.issue || r.issuewild || r.iodef || JSON.stringify(r)}`).join(', ') };
  return { ...base, status: 'info', detail: 'No CAA record. Optional: it restricts which certificate authorities may issue certificates for your domain.', fix: { dns: 'CAA @  0 issue "letsencrypt.org"' } };
}
