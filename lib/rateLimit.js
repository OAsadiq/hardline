// Hardline — simple per-IP rate limit (sliding window, in memory).
// Good enough for one serverless instance; swap for a shared store (e.g. Upstash Redis
// or Supabase) before launch so limits hold across instances.

const hits = new Map();

export function rateLimit(key, { limit = 10, windowMs = 60_000, now = Date.now() } = {}) {
  const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
  if (recent.length >= limit) {
    hits.set(key, recent);
    return { ok: false, retryAfter: Math.ceil((windowMs - (now - recent[0])) / 1000) };
  }
  recent.push(now);
  hits.set(key, recent);
  if (hits.size > 10_000) hits.clear(); // crude memory cap
  return { ok: true, remaining: limit - recent.length };
}
