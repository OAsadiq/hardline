import { useCallback, useEffect, useRef, useState } from 'react';
import type { Report } from './types';
import { runScan } from './api';
import Logo from './components/Logo';
import ScanForm from './components/ScanForm';
import Progress from './components/Progress';
import ReportView from './components/ReportView';

type State =
  | { kind: 'idle' }
  | { kind: 'scanning'; target: string }
  | { kind: 'error'; target: string; message: string }
  | { kind: 'done'; report: Report };

const EXAMPLES = ['github.com', 'wikipedia.org', 'example.com'];

const CHECKS = [
  { title: 'HTTPS & certificate', body: 'Certificate validity and expiry, TLS version, and whether plain HTTP redirects to HTTPS.' },
  { title: 'Security headers', body: 'CSP, HSTS, clickjacking protection, nosniff, Referrer-Policy and Permissions-Policy.' },
  { title: 'Cookies & leaks', body: 'Secure, HttpOnly and SameSite cookie flags, and software versions your server gives away.' },
  { title: 'Email spoofing', body: 'SPF, DMARC and CAA records that stop others sending email or issuing certificates as you.' },
];

const initialUrl = () => new URLSearchParams(location.search).get('site') || '';

export default function App() {
  const [state, setState] = useState<State>({ kind: 'idle' });
  const abortRef = useRef<AbortController | null>(null);

  const scan = useCallback(async (url: string) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setState({ kind: 'scanning', target: url });
    const qs = `?site=${encodeURIComponent(url)}`;
    if (location.search !== qs) history.pushState(null, '', qs);
    try {
      const report = await runScan(url, ctrl.signal);
      if (!ctrl.signal.aborted) setState({ kind: 'done', report });
    } catch (e) {
      if ((e as Error).name !== 'AbortError') setState({ kind: 'error', target: url, message: (e as Error).message });
    }
  }, []);

  // Deep links (?site=…) scan on load; back/forward follows the URL.
  useEffect(() => {
    const fromUrl = () => {
      const u = initialUrl();
      if (u) scan(u);
      else { abortRef.current?.abort(); setState({ kind: 'idle' }); }
    };
    fromUrl();
    window.addEventListener('popstate', fromUrl);
    return () => window.removeEventListener('popstate', fromUrl);
  }, [scan]);

  useEffect(() => {
    document.title = state.kind === 'done'
      ? `${state.report.target}: ${state.report.grade} — Hardline`
      : 'Hardline — Free website security scanner';
  }, [state]);

  const goHome = () => { history.pushState(null, '', '/'); abortRef.current?.abort(); setState({ kind: 'idle' }); };
  const busy = state.kind === 'scanning';
  const currentTarget = state.kind === 'done' ? state.report.target : state.kind === 'idle' ? '' : state.target;

  return (
    <div className="flex min-h-screen flex-col">
      <header className="border-b border-line/60">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <button type="button" onClick={goHome} aria-label="Hardline home"><Logo /></button>
          {state.kind !== 'idle' && (
            <div className="hidden w-full max-w-md sm:block">
              <ScanForm key={currentTarget} initial={currentTarget} busy={busy} onScan={scan} compact />
            </div>
          )}
          <a href="https://github.com/OAsadiq/hardline" className="shrink-0 text-sm text-muted hover:text-text">GitHub</a>
        </div>
      </header>

      <main className="mx-auto w-full max-w-4xl flex-1 px-4 py-10 sm:px-6 sm:py-14">
        {state.kind === 'idle' ? (
          <>
            <section className="mx-auto max-w-2xl text-center">
              <h1 className="text-4xl font-bold tracking-tight text-text sm:text-5xl">How secure is your website?</h1>
              <p className="mt-4 text-lg text-muted">
                Get an A–F security grade in seconds, with plain-English explanations and copy-paste fixes for Nginx, Apache, Vercel and Netlify.
              </p>
              <div className="mt-8"><ScanForm busy={false} onScan={scan} /></div>
              <p className="mt-4 text-sm text-muted">
                Try{' '}
                {EXAMPLES.map((ex, i) => (
                  <span key={ex}>
                    <button type="button" onClick={() => scan(ex)} className="font-mono text-text underline decoration-line underline-offset-4 hover:decoration-accent">{ex}</button>
                    {i < EXAMPLES.length - 1 ? ', ' : ''}
                  </span>
                ))}
              </p>
            </section>

            <section className="mt-16 grid gap-4 sm:grid-cols-2" aria-label="What Hardline checks">
              {CHECKS.map((c) => (
                <div key={c.title} className="rounded-xl border border-line bg-panel p-5">
                  <h2 className="font-semibold text-text">{c.title}</h2>
                  <p className="mt-1.5 text-sm leading-relaxed text-muted">{c.body}</p>
                </div>
              ))}
            </section>

            <p className="mx-auto mt-10 max-w-2xl text-center text-sm text-muted">
              Passive and read-only: Hardline only looks at what any browser sees when it visits your home page. No attack traffic, no port scans.
            </p>
          </>
        ) : (
          <>
            <div className="mb-6 sm:hidden">
              <ScanForm key={currentTarget} initial={currentTarget} busy={busy} onScan={scan} compact />
            </div>
            {state.kind === 'scanning' && <Progress key={state.target} target={state.target} />}
            {state.kind === 'error' && (
              <div className="mx-auto max-w-md rounded-xl border border-fail/40 bg-fail/10 p-6 text-center" role="alert">
                <p className="font-semibold text-text">Couldn't scan <span className="break-all font-mono">{state.target}</span></p>
                <p className="mt-2 text-sm text-text/90">{state.message}</p>
                <button type="button" onClick={() => scan(state.target)} className="mt-4 rounded-lg border border-line px-4 py-2 text-sm hover:border-accent">Try again</button>
              </div>
            )}
            {state.kind === 'done' && <ReportView report={state.report} onRescan={() => scan(state.report.target)} />}
          </>
        )}
      </main>

      <footer className="border-t border-line/60">
        <div className="mx-auto flex max-w-4xl flex-col gap-2 px-4 py-6 text-sm text-muted sm:flex-row sm:justify-between sm:px-6">
          <p>Passive, read-only checks. Please scan responsibly.</p>
          <p>Built by <a href="https://oasadiq.vercel.app" className="text-text hover:text-accent">OAsadiq</a></p>
        </div>
      </footer>
    </div>
  );
}
