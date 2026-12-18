/**
 * BPSA Proxy Server
 * Runs alongside the Vite dev server on port 3001.
 * Receives audit requests from the browser, fetches the target URL
 * server-side (no CORS), and returns headers + body to the browser.
 *
 * SSRF Protection: validates URL before fetching (mirrors core/urlValidator).
 */

import http from 'http';
import https from 'https';
import { URL } from 'url';

const PORT = 3001;
const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 500_000;
const REQUEST_TIMEOUT_MS = 15_000;

// ─── SSRF guard (mirrors packages/core/src/urlValidator.ts) ──────────────────
const BLOCKED_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0']);
const PRIVATE_IP_RE = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|::1$|fc00:|fd)/;
const BLOCKED_PORTS = new Set([22, 25, 110, 143, 3306, 5432, 6379, 27017]);

function validateUrl(raw) {
  let parsed;
  try { parsed = new URL(raw); } catch { throw new Error('Invalid URL'); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only http/https allowed');
  const host = parsed.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(host)) throw new Error(`Blocked host: ${host}`);
  if (PRIVATE_IP_RE.test(host)) throw new Error(`Private IP blocked: ${host}`);
  const port = parsed.port ? parseInt(parsed.port, 10) : null;
  if (port && BLOCKED_PORTS.has(port)) throw new Error(`Blocked port: ${port}`);
  return parsed;
}

// ─── Fetch with redirect following ───────────────────────────────────────────
function doFetch(parsedUrl, redirectsLeft = MAX_REDIRECTS) {
  return new Promise((resolve, reject) => {
    const lib = parsedUrl.protocol === 'https:' ? https : http;
    const options = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
      path: parsedUrl.pathname + parsedUrl.search,
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; BPSA-Auditor/1.0)',
        'Accept': 'text/html,application/xhtml+xml,*/*;q=0.9',
        'Accept-Language': 'en-US,en;q=0.9',
      },
    };

    const req = lib.request(options, (res) => {
      // Follow redirects
      if (
        redirectsLeft > 0 &&
        [301, 302, 303, 307, 308].includes(res.statusCode) &&
        res.headers.location
      ) {
        res.resume(); // drain the response
        let redirectTarget;
        try {
          // Handle relative and absolute Location headers
          redirectTarget = new URL(res.headers.location, parsedUrl.href);
          validateUrl(redirectTarget.href); // SSRF check on redirect target
        } catch (e) {
          reject(e);
          return;
        }
        doFetch(redirectTarget, redirectsLeft - 1).then(resolve).catch(reject);
        return;
      }

      const headers = {};
      for (const [k, v] of Object.entries(res.headers)) {
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join('\n') : (v ?? '');
      }

      const chunks = [];
      let totalBytes = 0;
      res.on('data', (chunk) => {
        totalBytes += chunk.length;
        if (totalBytes <= MAX_BODY_BYTES) chunks.push(chunk);
      });
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', reject);
    });

    req.setTimeout(REQUEST_TIMEOUT_MS, () => {
      req.destroy(new Error('Request timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

// ─── HTTP Server ──────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  // CORS headers – allow only localhost origins
  const origin = req.headers.origin || '';
  if (origin.startsWith('http://localhost:') || origin.startsWith('http://127.0.0.1:')) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  const reqUrl = new URL(req.url, `http://localhost:${PORT}`);

  if (req.method !== 'GET' || reqUrl.pathname !== '/audit') {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found. Use GET /audit?url=https://example.com' }));
    return;
  }

  const targetUrl = reqUrl.searchParams.get('url');
  if (!targetUrl) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Missing url parameter' }));
    return;
  }

  let parsedUrl;
  try {
    parsedUrl = validateUrl(targetUrl);
  } catch (err) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err.message }));
    return;
  }

  try {
    console.log(`[proxy] Fetching: ${parsedUrl.href}`);
    const result = await doFetch(parsedUrl);
    console.log(`[proxy] Done: ${result.statusCode} (${Object.keys(result.headers).length} headers, ${result.body.length} bytes)`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      url: parsedUrl.href,
      statusCode: result.statusCode,
      headers: result.headers,
      body: result.body,
    }));
  } catch (err) {
    console.error(`[proxy] Error: ${err.message}`);
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `Could not reach target: ${err.message}` }));
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`BPSA Proxy running at http://127.0.0.1:${PORT}`);
  console.log('Accepts: GET /audit?url=https://example.com');
});

process.on('SIGTERM', () => server.close());
process.on('SIGINT', () => server.close());
