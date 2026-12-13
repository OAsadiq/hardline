// Vercel serverless function: GET /api/scan?url=example.com
import { scan } from '../lib/scan.js';
import { rateLimit } from '../lib/rateLimit.js';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';
  const limit = rateLimit(ip);
  if (!limit.ok) {
    res.setHeader('Retry-After', String(limit.retryAfter));
    return res.status(429).json({ error: `Too many scans. Try again in ${limit.retryAfter} seconds.` });
  }
  try {
    const report = await scan(req.query.url);
    return res.status(200).json(report);
  } catch (e) {
    const status = ['INVALID_TARGET', 'BLOCKED_ADDRESS', 'BAD_REDIRECT'].includes(e.code) ? 400 : 502;
    return res.status(status).json({ error: e.message, code: e.code || 'SCAN_FAILED' });
  }
}
