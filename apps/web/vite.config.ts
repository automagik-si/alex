import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { alexConnectVaultPlugin } from './server/connectBridge';

const RUNTIME_URL = process.env.ALEX_RUNTIME_URL || 'http://127.0.0.1:7700';
const CITY_URL = process.env.ALEX_CITY_URL || 'http://127.0.0.1:8096';
const TOKEN_FILE =
  process.env.ALEX_TOKEN_FILE || path.join(os.homedir(), '.alex', 'live-runtime', 'daemon.tok');
function readBearer(): string | undefined {
  try {
    const t = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
    return t ? `Bearer ${t}` : undefined;
  } catch {
    return undefined;
  }
}

const RE_CITY_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/**
 * Strictly read-only, credential-stripping City View bridge (`/_alex/city/*`).
 * Never forwards Authorization/Cookie headers upstream and only exposes the
 * three supported read routes (`/summary`, `/citizens`, `/citizens/:id`).
 */
function attachCityMiddleware(middlewares: { use: (route: string, fn: (req: any, res: any) => void) => void }) {
  middlewares.use('/_alex/city', async (req, res) => {
        if (req.method !== 'GET') {
          res.statusCode = 405;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ error: 'city endpoint is read-only (GET only)' }));
          return;
        }
        const rawUrl = req.url || '/';
        const qIdx = rawUrl.indexOf('?');
        const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
        const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';

        let upstreamPath: string | null = null;
        if (pathname === '/summary') {
          upstreamPath = '/api/city/summary';
        } else if (pathname === '/citizens') {
          upstreamPath = `/api/city/citizens${search}`;
        } else if (pathname.startsWith('/citizens/')) {
          const seg = pathname.slice('/citizens/'.length);
          let decoded = '';
          try {
            decoded = decodeURIComponent(seg);
          } catch {
            decoded = '';
          }
          if (!decoded || decoded.includes('/') || decoded.includes('..') || !RE_CITY_ID.test(decoded)) {
            res.statusCode = 400;
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ error: 'invalid citizen_id' }));
            return;
          }
          upstreamPath = `/api/city/citizens/${encodeURIComponent(decoded)}${search}`;
        }

        if (!upstreamPath) {
          res.statusCode = 404;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ error: 'unsupported city route' }));
          return;
        }

        const ac = new AbortController();
        res.on('close', () => ac.abort());
        try {
          const upstream = await fetch(`${CITY_URL}${upstreamPath}`, {
            method: 'GET',
            headers: { accept: 'application/json' },
            signal: ac.signal,
          });
          const body = Buffer.from(await upstream.arrayBuffer());
          res.statusCode = upstream.status;
          res.setHeader('content-type', upstream.headers.get('content-type') || 'application/json; charset=utf-8');
          res.setHeader('cache-control', 'no-store');
          res.end(body);
        } catch {
          if (!res.writableEnded) {
            res.statusCode = ac.signal.aborted ? 499 : 502;
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ error: 'city service unavailable' }));
          }
        }
  });
}

function alexCityPlugin(): Plugin {
  return {
    name: 'alex-internal-city',
    configureServer(server) {
      attachCityMiddleware(server.middlewares);
    },
    configurePreviewServer(server) {
      attachCityMiddleware(server.middlewares);
    },
  };
}

export default defineConfig({
  plugins: [react(), alexCityPlugin(), alexConnectVaultPlugin()],
  server: {
    host: process.env.ALEX_WEB_HOST || '127.0.0.1',
    port: 5177,
    strictPort: true,
    allowedHosts: true,
    proxy: {
      '^/v1/live$': {
        target: RUNTIME_URL,
        ws: true,
        changeOrigin: false,
        configure(proxy) {
          proxy.on('proxyReqWs', (upstream, req, socket) => {
            const host = req.headers.host || '';
            if (!/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host)
                || !['https://' + host, 'http://' + host].includes(req.headers.origin ?? '')) {
              upstream.destroy();
              socket.destroy();
              return;
            }
            const auth = readBearer();
            if (auth) upstream.setHeader('authorization', auth);
          });
        },
      },
      '/_alex': {
        target: RUNTIME_URL,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyReq) => {
            const auth = readBearer();
            if (auth && !proxyReq.getHeader('authorization')) {
              proxyReq.setHeader('authorization', auth);
            }
          });
        },
      },
      '/v1': {
        target: RUNTIME_URL,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyReq) => {
            const auth = readBearer();
            if (auth && !proxyReq.getHeader('authorization')) {
              proxyReq.setHeader('authorization', auth);
            }
          });
        },
      },
    },
  },
});
