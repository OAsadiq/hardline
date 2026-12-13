import { useEffect, useState } from 'react';

const STEPS = [
  'Checking the address is safe to scan',
  'Connecting over HTTPS',
  'Reading the TLS certificate',
  'Inspecting security headers',
  'Checking cookies',
  'Looking up SPF, DMARC and CAA records',
  'Grading',
];

export default function Progress({ target }: { target: string }) {
  const [step, setStep] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setStep((s) => Math.min(s + 1, STEPS.length - 1)), 700);
    return () => clearInterval(t);
  }, []);

  return (
    <div className="mx-auto max-w-md rounded-xl border border-line bg-panel p-6" role="status" aria-live="polite">
      <p className="mb-4 text-sm text-muted">Scanning <span className="font-mono text-text">{target}</span></p>
      <ol className="space-y-2.5">
        {STEPS.map((label, i) => (
          <li key={label} className={`flex items-center gap-3 text-sm transition ${i > step ? 'opacity-35' : ''}`}>
            <span className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[10px] ${
              i < step ? 'border-pass bg-pass/15 text-pass' : i === step ? 'border-accent' : 'border-line'
            }`}>
              {i < step ? '✓' : i === step ? <span className="h-2 w-2 animate-pulse rounded-full bg-accent" /> : null}
            </span>
            {label}
          </li>
        ))}
      </ol>
    </div>
  );
}
