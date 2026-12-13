import { useState } from 'react';
import type { Category, Report, Status } from '../types';
import GradeBadge from './GradeBadge';
import FindingCard from './FindingCard';

const CATEGORY_LABEL: Record<Category, string> = {
  transport: 'HTTPS & certificate',
  headers: 'Security headers',
  disclosure: 'Information disclosure',
  cookies: 'Cookies',
  dns: 'Email & DNS',
};
const ORDER: Category[] = ['transport', 'headers', 'cookies', 'disclosure', 'dns'];
const RANK: Record<Status, number> = { fail: 0, warn: 1, info: 2, pass: 3 };

const VERDICT: Record<Report['grade'], string> = {
  A: 'Excellent. This site follows modern security best practice.',
  B: 'Good, with a few gaps worth closing.',
  C: 'Basic protection is in place, but important defences are missing.',
  D: 'Weak. Several key protections are missing.',
  F: 'Serious problems. Visitors may be at risk.',
};

export default function ReportView({ report, onRescan }: { report: Report; onRescan: () => void }) {
  const [copied, setCopied] = useState(false);
  const counts = report.findings.reduce<Record<Status, number>>((acc, f) => ({ ...acc, [f.status]: acc[f.status] + 1 }), { pass: 0, warn: 0, fail: 0, info: 0 });

  const share = async () => {
    const url = `${location.origin}/?site=${encodeURIComponent(report.target)}`;
    try {
      if (navigator.share) await navigator.share({ title: `${report.target} scored ${report.grade} on Hardline`, url });
      else { await navigator.clipboard.writeText(url); setCopied(true); setTimeout(() => setCopied(false), 1800); }
    } catch { /* user cancelled */ }
  };

  return (
    <div className="space-y-8">
      <section className="flex flex-col items-center gap-6 rounded-xl border border-line bg-panel p-6 sm:flex-row sm:items-center sm:p-8" aria-labelledby="summary">
        <GradeBadge grade={report.grade} score={report.score} />
        <div className="min-w-0 flex-1 text-center sm:text-left">
          <h2 id="summary" className="break-all font-mono text-xl font-semibold text-text sm:text-2xl">{report.target}</h2>
          <p className="mt-2 text-text/90">{VERDICT[report.grade]}</p>
          {report.capped && <p className="mt-2 text-sm text-fail">Grade capped at F because the TLS certificate isn't trusted.</p>}
          <dl className="mt-4 flex flex-wrap justify-center gap-x-5 gap-y-1 text-sm sm:justify-start">
            <div className="flex gap-1.5"><dt className="text-fail">{counts.fail}</dt><dd className="text-muted">failed</dd></div>
            <div className="flex gap-1.5"><dt className="text-warn">{counts.warn}</dt><dd className="text-muted">warnings</dd></div>
            <div className="flex gap-1.5"><dt className="text-pass">{counts.pass}</dt><dd className="text-muted">passed</dd></div>
          </dl>
          <div className="mt-5 flex flex-wrap justify-center gap-2 sm:justify-start">
            <button type="button" onClick={share} className="rounded-lg border border-line px-4 py-2 text-sm hover:border-accent">{copied ? 'Link copied' : 'Share report'}</button>
            <button type="button" onClick={onRescan} className="rounded-lg border border-line px-4 py-2 text-sm hover:border-accent">Scan again</button>
          </div>
          <p className="mt-3 text-xs text-muted">Scanned {new Date(report.scannedAt).toLocaleString()} · final URL <span className="break-all font-mono">{report.finalUrl}</span></p>
        </div>
      </section>

      {ORDER.map((cat) => {
        const items = report.findings.filter((f) => f.category === cat).sort((a, b) => RANK[a.status] - RANK[b.status]);
        if (!items.length) return null;
        return (
          <section key={cat} aria-labelledby={`cat-${cat}`}>
            <h3 id={`cat-${cat}`} className="mb-3 text-sm font-semibold uppercase tracking-wider text-muted">{CATEGORY_LABEL[cat]}</h3>
            <ul className="space-y-2">{items.map((f) => <FindingCard key={f.id} finding={f} />)}</ul>
          </section>
        );
      })}
    </div>
  );
}
