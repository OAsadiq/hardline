import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// In development, serve /api/scan from the same scanner the Vercel function uses,
// so `npm run dev` behaves like production without the Vercel CLI.
function devApi(): Plugin {
  return {
    name: 'hardline-dev-api',
    configureServer(server) {
      server.middlewares.use('/api/scan', async (req, res) => {
        const { default: handler } = await import('./api/scan.js');
        const url = new URL(req.url || '', 'http://localhost');
        const shim = {
          status(code: number) { res.statusCode = code; return shim; },
          json(body: unknown) { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(body)); },
          setHeader: (k: string, v: string) => res.setHeader(k, v),
        };
        await handler(Object.assign(req, { query: Object.fromEntries(url.searchParams) }), shim);
      });
    },
  };
}

export default defineConfig({ plugins: [react(), tailwindcss(), devApi()] });
