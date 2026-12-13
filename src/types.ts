export type Status = 'pass' | 'warn' | 'fail' | 'info';
export type Category = 'transport' | 'headers' | 'disclosure' | 'cookies' | 'dns';

export interface Finding {
  id: string;
  category: Category;
  title: string;
  status: Status;
  weight: number;
  detail: string;
  why?: string;
  fix?: Partial<Record<'nginx' | 'apache' | 'vercel' | 'netlify' | 'dns', string>>;
}

export interface Report {
  target: string;
  finalUrl: string;
  scannedAt: string;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  capped: boolean;
  findings: Finding[];
}
