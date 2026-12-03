// SecureScan - web server. The scanning itself lives in lib/ (see lib/scanner.js).
// No npm packages needed: only Node's built-in modules.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { scan } = require('./lib/scanner');
const { ScanError } = require('./lib/safety');

const PORT = 3000;

// Abuse protection: a public scanner must not be usable to flood other sites
const MAX_CONCURRENT_SCANS = 4;
const MAX_SCANS_PER_MINUTE = 30;
let runningScans = 0;
const recentScans = [];

function scanAllowed() {
  const now = Date.now();
  while (recentScans.length && now - recentScans[0] > 60000) recentScans.shift();
  return runningScans < MAX_CONCURRENT_SCANS && recentScans.length < MAX_SCANS_PER_MINUTE;
}

// Headers on our OWN responses, so SecureScan passes its own scan
const OWN_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const FILES = { '/': 'index.html', '/style.css': 'style.css', '/app.js': 'app.js' };
const TYPES = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript' };

function sendJson(res, status, body) {
  res.writeHead(status, { ...OWN_HEADERS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (url.pathname === '/health') {            // used by Kubernetes health probes
    res.writeHead(200, OWN_HEADERS);
    return res.end('ok');
  }

  if (url.pathname === '/scan') {              // the scanner API
    if (!scanAllowed()) return sendJson(res, 429, { error: 'The scanner is busy. Please try again in a moment.' });
    runningScans += 1;
    recentScans.push(Date.now());
    try {
      sendJson(res, 200, await scan(url.searchParams.get('url') || ''));
    } catch (err) {
      if (err instanceof ScanError) sendJson(res, 400, { error: err.message, code: err.code });
      else { console.error('Unexpected scan error:', err); sendJson(res, 500, { error: 'The scan failed unexpectedly' }); }
    } finally {
      runningScans -= 1;
    }
    return;
  }

  const file = FILES[url.pathname];            // the web page itself
  if (!file) { res.writeHead(404, OWN_HEADERS); return res.end('Not found'); }
  fs.readFile(path.join(__dirname, 'public', file), (err, data) => {
    if (err) { res.writeHead(500, OWN_HEADERS); return res.end('Error'); }
    res.writeHead(200, { ...OWN_HEADERS, 'Content-Type': TYPES[path.extname(file)] });
    res.end(data);
  });
}).listen(PORT, () => console.log(`SecureScan running on port ${PORT}`));
