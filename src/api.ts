import type { Report } from './types';

export class ScanError extends Error {}

export async function runScan(url: string, signal?: AbortSignal): Promise<Report> {
  let res: Response;
  try {
    res = await fetch(`/api/scan?url=${encodeURIComponent(url)}`, { signal });
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e;
    throw new ScanError('Couldn\'t reach the Hardline server. Check your connection and try again.');
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new ScanError(body?.error || `Scan failed (HTTP ${res.status}).`);
  return body as Report;
}
