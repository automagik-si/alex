import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { alexConnectVaultPlugin } from './server/connectBridge';

const RUNTIME_URL = process.env.ALEX_RUNTIME_URL || 'http://127.0.0.1:7700';
const CITY_URL = process.env.ALEX_CITY_URL || 'http://127.0.0.1:8096';
const TOKEN_FILE =
  process.env.ALEX_TOKEN_FILE || path.join(os.homedir(), '.alex', 'live-runtime', 'daemon.tok');
const FISH_AUDIO_URL = process.env.ALEX_FISH_AUDIO_URL || 'http://127.0.0.1:8102';

/**
 * Consented Alex first-party reference voices (Fish Audio Drama 3).
 * Hard-pinned server-side: never expose raw `/v1/audio/speech` or accept caller
 * reference audio (Fish Audio Community License v1.0 Section III(c)(1)).
 */
const ALEX_VOICES = {
  en: {
    audio_path: '/data/voices/alex-en-ref.wav',
    text: 'Hey, I am Alex. Everything is live on the cluster right now, and latency is looking super crisp. Tell me what you want to build next and I will jump right in.',
  },
  ptbr: {
    audio_path: '/data/voices/alex-ptbr-ref.wav',
    text: 'Oi! Tudo certo por aí? Já coloquei seu pedido na fila e em dois segundos te confirmo.',
  },
} as const;

function alexVoicePlugin(): Plugin {
  return {
    name: 'alex-internal-voice',
    configureServer(server) {
      server.middlewares.use('/_alex/voice/speak', async (req, res, next) => {
        if (req.method !== 'POST') { next(); return; }
        const chunks: Buffer[] = [];
        let total = 0;
        for await (const chunk of req) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.length;
          if (total > 16_384) {
            res.statusCode = 413;
            res.end(JSON.stringify({ error: 'payload too large' }));
            return;
          }
          chunks.push(buf);
        }
        let body: { text?: unknown; voice?: unknown };
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: 'invalid json' }));
          return;
        }
        const text = typeof body.text === 'string' ? body.text.replace(/\s+/g, ' ').trim().slice(0, 800) : '';
        if (!text) {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: 'empty text' }));
          return;
        }
        const voiceKey = body.voice === 'ptbr' ? 'ptbr' : 'en';
        const ac = new AbortController();
        res.on('close', () => ac.abort());
        try {
          const upstream = await fetch(`${FISH_AUDIO_URL}/v1/audio/speech`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              input: text,
              stream: true,
              response_format: 'pcm',
              temperature: 0.9,
              top_p: 0.9,
              references: [ALEX_VOICES[voiceKey]],
            }),
            signal: ac.signal,
          });
          if (!upstream.ok || !upstream.body) {
            res.statusCode = 502;
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ error: `voice upstream ${upstream.status}` }));
            return;
          }
          res.statusCode = 200;
          res.setHeader('content-type', 'audio/pcm');
          res.setHeader('x-sample-rate', upstream.headers.get('x-sample-rate') || '44100');
          res.setHeader('x-alex-voice', `alex-${voiceKey}`);
          res.setHeader('cache-control', 'no-store');
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          Readable.fromWeb(upstream.body as any).pipe(res);
        } catch (err) {
          if (!res.writableEnded) {
            res.statusCode = ac.signal.aborted ? 499 : 502;
            res.setHeader('content-type', 'application/json');
            res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'voice stream failed' }));
          }
        }
      });
    },
  };
}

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
  plugins: [react(), alexVoicePlugin(), alexCityPlugin(), alexConnectVaultPlugin()],
  server: {
    host: process.env.ALEX_WEB_HOST || '127.0.0.1',
    port: 5177,
    strictPort: true,
    allowedHosts: true,
    proxy: {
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
