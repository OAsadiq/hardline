import { useId, useState } from 'react';
import type { Finding, Status } from '../types';

const STATUS: Record<Status, { label: string; icon: string; cls: string }> = {
  fail: { label: 'Fail', icon: '✕', cls: 'text-fail bg-fail/12 border-fail/40' },
  warn: { label: 'Warning', icon: '!', cls: 'text-warn bg-warn/12 border-warn/40' },
  pass: { label: 'Pass', icon: '✓', cls: 'text-pass bg-pass/12 border-pass/40' },
  info: { label: 'Info', icon: 'i', cls: 'text-info bg-info/12 border-info/40' },
};

const PLATFORM_LABEL: Record<string, string> = { nginx: 'Nginx', apache: 'Apache', vercel: 'Vercel', netlify: 'Netlify', dns: 'DNS record' };

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard blocked */ }
      }}
      className="rounded border border-line px-2 py-1 text-xs text-muted hover:border-accent hover:text-text"
    >
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}

function FixTabs({ fix }: { fix: NonNullable<Finding['fix']> }) {
  const platforms = Object.keys(fix) as (keyof typeof fix)[];
  const [active, setActive] = useState(platforms[0]);
  const code = fix[active] || '';
  return (
    <div className="mt-3">
      <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted">How to fix</p>
      <div className="overflow-hidden rounded-md border border-line bg-ink">
        <div className="flex items-center justify-between gap-2 border-b border-line px-2 py-1.5">
          <div className="flex flex-wrap gap-1" role="tablist" aria-label="Platform">
            {platforms.map((p) => (
              <button
                key={p} type="button" role="tab" aria-selected={p === active} onClick={() => setActive(p)}
                className={`rounded px-2.5 py-1 text-xs ${p === active ? 'bg-accent/15 text-accent' : 'text-muted hover:text-text'}`}
              >
                {PLATFORM_LABEL[p] || p}
              </button>
            ))}
          </div>
          <CopyButton text={code} />
        </div>
        <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed text-text"><code>{code}</code></pre>
      </div>
    </div>
  );
}

export default function FindingCard({ finding }: { finding: Finding }) {
  const s = STATUS[finding.status];
  const expandable = Boolean(finding.why || finding.fix);
  const [open, setOpen] = useState(finding.status === 'fail');
  const panelId = useId();

  const header = (
    <>
      <span className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-bold ${s.cls}`} aria-hidden="true">{s.icon}</span>
      <span className="min-w-0 flex-1">
        <span className="block font-medium text-text">{finding.title}<span className="sr-only">: {s.label}</span></span>
        <span className="block break-words text-sm text-muted">{finding.detail}</span>
      </span>
      {expandable && <span className={`mt-1 text-muted transition ${open ? 'rotate-180' : ''}`} aria-hidden="true">⌄</span>}
    </>
  );

  return (
    <li className="rounded-lg border border-line bg-panel">
      {expandable ? (
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} aria-controls={panelId} className="flex w-full items-start gap-3 p-4 text-left">
          {header}
        </button>
      ) : (
        <div className="flex items-start gap-3 p-4">{header}</div>
      )}
      {expandable && open && (
        <div id={panelId} className="border-t border-line px-4 pb-4 pt-3 sm:pl-13">
          {finding.why && <p className="text-sm leading-relaxed text-text/90">{finding.why}</p>}
          {finding.fix && <FixTabs fix={finding.fix} />}
        </div>
      )}
    </li>
  );
}
