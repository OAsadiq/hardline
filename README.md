# Hardline

A free website security scanner. Enter a URL and get an **A–F grade** with plain-English explanations and copy-paste fixes for Nginx, Apache, Vercel and Netlify.

> Status: scanner core, API and web UI.

## What it checks

| Area | Checks |
|---|---|
| Transport | TLS certificate validity and expiry, TLS version, HTTP → HTTPS redirect |
| Headers | HSTS, Content-Security-Policy (incl. unsafe-inline / unsafe-eval / wildcards), clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Disclosure | Software versions leaked in `Server` / `X-Powered-By` headers |
| Cookies | Secure, HttpOnly, SameSite flags |
| DNS / email | SPF, DMARC, CAA |

Every check is **passive**: Hardline only reads what any browser receives when it visits the home page. No attack payloads, no port scanning, no crawling.

## Safety by design

A scanner fetches URLs typed by strangers, which makes it a classic **SSRF** target (for example `http://169.254.169.254` to read cloud credentials). Hardline defends in depth:

- **Input validation** (`lib/target.js`): only `http`/`https`, standard ports, no credentials, no local or internal hostnames, no private IP literals.
- **Connection-time IP checks** (`lib/ssrf.js`): a custom DNS `lookup` blocks private, loopback, link-local, CGNAT, multicast, reserved and documentation ranges for IPv4 and IPv6, including IPv4 hidden inside IPv6 (mapped, NAT64, 6to4, Teredo). Because the check runs when the socket connects, DNS rebinding can't slip a private address in after validation.
- **Every redirect hop is re-validated** (`lib/hop.js`), with a 5-hop limit.
- **Timeouts and a 256 KB response cap** so slow or huge sites can't tie up the scanner.
- **Per-IP rate limiting** on the API.
- A failed DNS lookup is reported as "couldn't check", never as a missing record, so the report never claims something it didn't see.

## Usage

Requires Node 20+. The scanner itself has no runtime dependencies; the web UI uses React, Vite and Tailwind.

```bash
npm install
npm run dev                   # web UI at http://localhost:5173 (serves /api/scan locally)
npm test                      # unit tests (node:test)
npm run scan -- example.com   # scan from the command line
npm run build                 # production build to dist/
```

Deploy: import the repo on Vercel. `vercel.json` builds the UI, runs `api/scan.js` as a serverless function, and gives Hardline's own pages strict security headers.

Report links: `https://<your-domain>/?site=example.com` opens and runs a scan.

API (Vercel serverless): `GET /api/scan?url=example.com` returns a JSON report:

```json
{ "target": "example.com", "grade": "B", "score": 78, "findings": [ { "id": "csp", "status": "fail", "title": "...", "detail": "...", "why": "...", "fix": { "nginx": "..." } } ] }
```

## Scoring

Each check has a weight; pass = full credit, warning = half, fail = none, info = not scored. An untrusted or expired certificate caps the grade at F, because browsers show visitors a full-page warning.

## Roadmap

- [x] Web UI: URL input, progress, report card with expandable fixes
- [ ] Saved report links and a grade badge
- [ ] Shared rate-limit store for multiple serverless instances
- [ ] Scan history and "score over time"
- [ ] CLI package and a GitHub Action that fails builds when headers regress

Built by [Abubakarsadiq Olayinka (OAsadiq)](https://oasadiq.vercel.app).
