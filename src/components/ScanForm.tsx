import { useState, type FormEvent } from 'react';

interface Props {
  initial?: string;
  busy: boolean;
  onScan: (url: string) => void;
  compact?: boolean;
}

export default function ScanForm({ initial = '', busy, onScan, compact }: Props) {
  const [value, setValue] = useState(initial);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (value.trim() && !busy) onScan(value.trim());
  };

  return (
    <form onSubmit={submit} className="w-full" role="search">
      <label htmlFor="url" className="sr-only">Website address</label>
      <div className={`flex flex-col gap-2 sm:flex-row ${compact ? '' : 'sm:gap-3'}`}>
        <input
          id="url"
          type="text"
          inputMode="url"
          autoComplete="url"
          spellCheck={false}
          placeholder="example.com"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          className={`min-w-0 flex-1 rounded-lg border border-line bg-panel px-4 font-mono text-text placeholder:text-muted/60 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30 ${compact ? 'py-2.5 text-sm' : 'py-3.5 text-base sm:text-lg'}`}
        />
        <button
          type="submit"
          disabled={busy || !value.trim()}
          className={`rounded-lg bg-accent font-semibold text-ink transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50 ${compact ? 'px-5 py-2.5 text-sm' : 'px-7 py-3.5'}`}
        >
          {busy ? 'Scanning…' : 'Scan'}
        </button>
      </div>
    </form>
  );
}
