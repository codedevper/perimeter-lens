import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { runPassiveExternalScan } from './server/scanner.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number.parseInt(process.env.PORT || '3000', 10);
const isProduction = process.env.NODE_ENV === 'production';

// Lightweight in-memory sliding-window rate limiter per client IP
const rateLimitMap = new Map<string, number[]>();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 15;

function checkRateLimit(clientIp: string): boolean {
  const now = Date.now();
  const timestamps = rateLimitMap.get(clientIp) ?? [];
  const valid = timestamps.filter((t) => now - t < RATE_LIMIT_WINDOW_MS);
  if (valid.length >= RATE_LIMIT_MAX_REQUESTS) {
    rateLimitMap.set(clientIp, valid);
    return false;
  }
  valid.push(now);
  rateLimitMap.set(clientIp, valid);
  return true;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '16kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.post('/api/scan', async (req, res) => {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait a minute before running another scan.',
      });
      return;
    }

    const body = req.body as { domain?: unknown; authorized?: unknown } | undefined;
    if (!body || typeof body.domain !== 'string') {
      res.status(400).json({ error: 'A valid domain string is required.' });
      return;
    }
    if (body.authorized !== true) {
      res.status(400).json({
        error: 'Explicit authorization confirmation is required before running an external check.',
      });
      return;
    }

    try {
      const report = await runPassiveExternalScan(body.domain);
      res.json(report);
    } catch (err) {
      const code = err instanceof Error ? err.message : 'SCAN_FAILED';
      if (code === 'INVALID_DOMAIN') {
        res.status(400).json({
          error: 'Please enter a valid public domain name (e.g., example.com) without paths or ports.',
        });
        return;
      }
      if (code === 'IP_DIRECT_NOT_ALLOWED') {
        res.status(400).json({
          error: 'Direct IP addresses are blocked. Please enter a public domain name.',
        });
        return;
      }
      if (code === 'BLOCKED_INTERNAL_HOST' || code === 'BLOCKED_PRIVATE_IP') {
        res.status(400).json({
          error: 'Scanning internal, loopback, or private network targets is not permitted.',
        });
        return;
      }
      if (code === 'DNS_RESOLUTION_FAILED') {
        res.status(404).json({
          error: 'Unable to resolve public DNS records for this domain.',
        });
        return;
      }
      res.status(502).json({
        error: 'Passive inspection could not reach the target domain within the timeout window.',
      });
    }
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('/{*splat}', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PerimeterLens server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
