import type { Report } from '../types';

const COLOR: Record<Report['grade'], string> = {
  A: 'var(--color-pass)', B: '#9ad94a', C: 'var(--color-warn)', D: '#ff9b50', F: 'var(--color-fail)',
};

export default function GradeBadge({ grade, score }: { grade: Report['grade']; score: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative h-36 w-36 shrink-0" role="img" aria-label={`Grade ${grade}, ${score} out of 100`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="var(--color-line)" strokeWidth="9" />
        <circle
          cx="60" cy="60" r={r} fill="none" stroke={COLOR[grade]} strokeWidth="9" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)}
          className="transition-[stroke-dashoffset] duration-1000 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-5xl font-bold leading-none" style={{ color: COLOR[grade] }}>{grade}</span>
        <span className="mt-1 text-sm text-muted">{score}/100</span>
      </div>
    </div>
  );
}
