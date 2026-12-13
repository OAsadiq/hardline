export default function Logo() {
  return (
    <span className="inline-flex items-center gap-2 font-semibold tracking-tight text-text">
      <svg viewBox="0 0 32 32" className="h-7 w-7" aria-hidden="true">
        <path d="M16 5l9 3.5v7c0 5.6-3.8 9.8-9 11.5-5.2-1.7-9-5.9-9-11.5v-7L16 5z" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinejoin="round" className="text-accent" />
        <path d="M11 16.5h10" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" className="text-accent" />
      </svg>
      Hardline
    </span>
  );
}
