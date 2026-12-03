'use strict';
// Integration tests: the REAL scanner against small servers started on 127.0.0.1.
// Run with:  node --test test/integration.test.js
// Nothing here touches the internet. Test-only switches (isBlocked, allowAnyPort, ca, ports)
// are passed as arguments; the production server never passes them.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const https = require('https');
const fs = require('fs');
const net = require('net');
const path = require('path');

const { scan } = require('../lib/scanner');
const { ScanError } = require('../lib/safety');

const fx = (name) => fs.readFileSync(path.join(__dirname, 'fixtures', name));
const servers = [];

function start(kind, handler, cert = 'valid') {
  return new Promise((resolve) => {
    const server = kind === 'https'
      ? https.createServer({ key: fx(`${cert}.key`), cert: fx(`${cert}.crt`) }, handler)
      : http.createServer(handler);
    server.on('tlsClientError', () => {});
    server.listen(0, '127.0.0.1', () => {
      servers.push(server);
      const port = server.address().port;
      resolve({ port, url: `${kind}://127.0.0.1:${port}/` });
    });
  });
}
async function closedPort() {
  const s = net.createServer();
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}
test.after(() => servers.forEach((s) => { s.closeAllConnections?.(); s.close(); }));

const STRONG = {
  'Content-Type': 'text/html',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};
const page = (headers, body = '<html><head><title>t</title></head><body>ok</body></html>') => (req, res) => { res.writeHead(200, headers); res.end(body); };
const redirect = (location, headers = {}, status = 301) => (req, res) => { res.writeHead(status, { Location: location, ...headers }); res.end(); };

// test-only dependencies: allow loopback targets and any port, trust the test certificate
async function deps(extra = {}) {
  return {
    isBlocked: () => false, allowAnyPort: true, ca: fx('valid.crt'),
    hopTimeoutMs: 3000, totalTimeoutMs: 8000, portTimeoutMs: 600, certTimeoutMs: 3000,
    ...extra,
  };
}
const check = (report, id) => report.checks.find((c) => c.id === id);
const withPorts = async (site) => ({ ports: [site.port, await closedPort()] });

// ---------------------------------------------------------------------------
test('strong configuration scores 100 / Low with no deductions', async () => {
  const site = await start('https', page(STRONG));
  const r = await scan(site.url, await deps(await withPorts(site)));
  assert.equal(r.scan.status, 'complete');
  assert.equal(r.score.final, 100); assert.equal(r.score.level, 'Low');
  assert.equal(r.score.deductions.length, 0);
  r.checks.forEach((c) => assert.equal(c.status, 'PASS', `${c.id}: ${c.detected}`));
});

test('missing security headers are found and the deductions are exactly as documented', async () => {
  const site = await start('https', page({ 'Content-Type': 'text/html' }));
  const r = await scan(site.url, await deps(await withPorts(site)));
  assert.equal(check(r, 'hsts').status, 'FAIL');
  assert.equal(check(r, 'csp').status, 'FAIL');
  assert.equal(check(r, 'frame').status, 'FAIL');
  assert.equal(check(r, 'xcto').status, 'FAIL');
  assert.equal(check(r, 'referrer').status, 'WARN');
  assert.equal(check(r, 'permissions').status, 'WARN');
  // HSTS 8 + CSP 10 + framing 6 + nosniff 5 + referrer 2 + permissions 2 = 33
  assert.equal(r.score.totalDeducted, 33);
  assert.equal(r.score.final, 67);
  assert.equal(r.score.level, 'Moderate', 'valid HTTPS with no hardening headers is a hardening gap, not a High risk');
  assert.equal(100 - r.score.deductions.reduce((s, x) => s + x.applied, 0), r.score.final);
});

test('weak CSP is reported as weak, with the reason', async () => {
  const site = await start('https', page({ ...STRONG, 'Content-Security-Policy': "default-src * 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'" }));
  const r = await scan(site.url, await deps(await withPorts(site)));
  const c = check(r, 'csp');
  assert.equal(c.status, 'WARN'); assert.equal(c.severity, 'Medium');
  assert.ok(c.notes.some((n) => /unsafe-inline/.test(n)));
  assert.equal(r.score.final, 95);
});

test('CSP delivered through a <meta> tag is recognised, with its limitation explained', async () => {
  const body = `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head><body></body></html>`;
  const { 'Content-Security-Policy': _drop, ...noCsp } = STRONG;
  const site = await start('https', page(noCsp, body));
  const r = await scan(site.url, await deps(await withPorts(site)));
  const c = check(r, 'csp');
  assert.equal(c.status, 'WARN'); assert.match(c.detected, /meta/);
  assert.ok(c.notes.some((n) => /frame-ancestors/.test(n)));
  // framing now has no enforced header protection either, and that is reported honestly
  assert.equal(check(r, 'frame').status, 'FAIL');
});

test('untrusted (self-signed) certificate: Critical, and the level cannot stay Moderate', async () => {
  const site = await start('https', page(STRONG));
  const r = await scan(site.url, await deps({ ...(await withPorts(site)), ca: undefined }));
  assert.equal(check(r, 'cert-trust').status, 'FAIL');
  assert.equal(check(r, 'cert-trust').severity, 'Critical');
  assert.equal(r.score.final, 80);
  assert.equal(r.score.level, 'High');
  assert.ok(r.score.levelNote);
});

test('expired certificate is detected (a genuinely expired test certificate)', async () => {
  const site = await start('https', page(STRONG), 'expired');
  const r = await scan(site.url, await deps({ ...(await withPorts(site)), ca: fx('expired.crt') }));
  assert.equal(check(r, 'cert-expiry').status, 'FAIL');
  assert.match(check(r, 'cert-expiry').detected, /Expired on/);
  assert.equal(check(r, 'cert-trust').status, 'UNKNOWN', 'trust is not double counted when the cause is expiry');
  assert.ok(r.score.excluded.some((e) => e.id === 'cert-trust'));
  assert.equal(r.score.final, 80); assert.equal(r.score.level, 'High');
});

test('certificate for the wrong host name is Critical', async () => {
  const site = await start('https', page(STRONG), 'wronghost');
  const r = await scan(site.url, await deps({ ...(await withPorts(site)), ca: fx('wronghost.crt') }));
  assert.equal(check(r, 'cert-trust').status, 'FAIL');
  assert.match(check(r, 'cert-trust').detected, /host name/);
});

// ---- redirects ----------------------------------------------------------------
test('HTTP to HTTPS redirect: chain recorded, final HTTPS response judged', async () => {
  const final = await start('https', page(STRONG));
  const entry = await start('http', redirect(final.url));
  const r = await scan(entry.url, await deps({ ports: [entry.port, await closedPort()] }));
  assert.equal(r.redirects.length, 2);
  assert.equal(r.redirects[0].status, 301); assert.equal(r.redirects[0].redirectTo, final.url);
  assert.equal(r.finalUrl, final.url);
  assert.equal(check(r, 'https').status, 'PASS'); assert.match(check(r, 'https').detected, /redirects to HTTPS/);
  assert.equal(r.score.final, 100);
});

test('REGRESSION: headers are judged on the FINAL page, not on a bare redirect response', async () => {
  // This is the shape of the original false positive: the address typed redirects (301) with almost
  // no security headers, and the real page behind it is well configured.
  const final = await start('https', page(STRONG));
  const entry = await start('https', redirect(final.url, { 'X-Frame-Options': 'SAMEORIGIN', Server: 'gws' }));
  const r = await scan(entry.url, await deps({ ports: [entry.port, await closedPort()] }));
  assert.deepEqual(r.redirects[0].securityHeadersPresent, ['x-frame-options'], 'the redirect response really is bare');
  assert.equal(r.finalUrl, final.url);
  for (const id of ['hsts', 'csp', 'xcto', 'referrer', 'permissions']) assert.equal(check(r, id).status, 'PASS', id);
  assert.equal(r.score.final, 100);
});

test('multiple redirects are followed and every hop is listed, relative Location included', async () => {
  const last = await start('https', page(STRONG));
  const mid = await start('http', redirect(last.url));
  const first = await start('http', (req, res) => {
    // hop 1: relative redirect, hop 2: absolute redirect to another server
    if (req.url === '/') { res.writeHead(302, { Location: '/step2' }); return res.end(); }
    res.writeHead(307, { Location: mid.url }); res.end();
  });
  const r = await scan(first.url, await deps({ ports: [first.port, await closedPort()] }));
  assert.equal(r.scan.status, 'complete');
  assert.equal(r.redirects.length, 4, 'first, /step2, mid, final');
  assert.equal(r.redirects[0].redirectTo, new URL('/step2', first.url).href, 'relative Location resolved');
  assert.deepEqual(r.redirects.map((h) => h.status), [302, 307, 301, 200]);
  assert.equal(r.finalUrl, last.url);
  assert.equal(r.score.final, 100);
});

test('redirect loop: stops safely, final-page checks are UNKNOWN and NOT penalised', async () => {
  const site = await start('http', (req, res) => {
    res.writeHead(302, { Location: req.url === '/' ? '/a' : '/' }); res.end();
  });
  const r = await scan(site.url, await deps({ ports: [site.port, await closedPort()] }));
  assert.equal(r.scan.status, 'partial'); assert.match(r.scan.problem, /loop/i);
  assert.equal(r.finalUrl, null);
  for (const id of ['https', 'hsts', 'csp', 'frame', 'xcto', 'referrer', 'permissions']) assert.equal(check(r, id).status, 'UNKNOWN', id);
  assert.equal(r.score.final, 100, 'nothing could be judged, so nothing is deducted');
  assert.ok(r.score.evaluatedChecks < r.score.totalChecks);
});

test('too many redirects: stops after the limit', async () => {
  const site = await start('http', (req, res) => {
    const n = Number(req.url.replace('/r', '')) || 0;
    res.writeHead(302, { Location: `/r${n + 1}` }); res.end();
  });
  const r = await scan(site.url, await deps({ ports: [site.port, await closedPort()] }));
  assert.equal(r.scan.status, 'partial'); assert.match(r.scan.problem, /More than 6 redirects/);
  assert.equal(r.redirects.length, 7);
});

test('a redirect to a private address is refused and never contacted', async () => {
  const site = await start('http', redirect('http://internal.test/admin'));
  const lookup = async (host) => {
    if (host === 'safe.test') return [{ address: '127.0.0.1', family: 4 }];
    if (host === 'internal.test') return [{ address: '10.9.9.9', family: 4 }];
    throw new Error('unknown');
  };
  const r = await scan(`http://safe.test:${site.port}/`, await deps({ lookup, isBlocked: (ip) => ip.startsWith('10.'), ports: [site.port] }));
  assert.equal(r.scan.status, 'partial');
  assert.match(r.scan.problem, /private or reserved/);
  assert.equal(r.redirects.length, 1);
});

test('a redirect to a non-http scheme or a forbidden port is not followed', async () => {
  const toFtp = await start('http', redirect('ftp://example.com/'));
  const r1 = await scan(toFtp.url, await deps({ ports: [toFtp.port] }));
  assert.equal(r1.scan.status, 'partial');
  assert.match(r1.scan.problem, /not followed.*Only http/);

  // only the entry server's port is allowed, so a redirect to port 22 must be refused
  const toPort22 = await start('http', redirect('http://127.0.0.1:22/'));
  const r2 = await scan(toPort22.url, await deps({ allowAnyPort: false, allowedPorts: new Set([toPort22.port]), ports: [toPort22.port] }));
  assert.equal(r2.scan.status, 'partial');
  assert.match(r2.scan.problem, /Port 22 is not allowed/);
});

// ---- failures --------------------------------------------------------------------
test('unreachable site: clear error, not a bogus report', async () => {
  const port = await closedPort();
  await assert.rejects(scan(`http://127.0.0.1:${port}/`, await deps()), (e) => e instanceof ScanError && e.code === 'connect');
});

test('DNS resolution failure: clear error', async () => {
  await assert.rejects(scan('this-name-does-not-exist-securescan.invalid'), (e) => e instanceof ScanError && e.code === 'dns');
});

test('slow site is cut off by the timeout', async () => {
  const site = await start('http', () => { /* never answers */ });
  await assert.rejects(scan(site.url, await deps({ hopTimeoutMs: 400 })), (e) => e.code === 'timeout');
});

// ---- the production safety rules (no test-only switches) ----------------------------
test('production defaults refuse local and private targets', async () => {
  for (const target of ['http://127.0.0.1/', 'http://localhost/', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/',
    'http://10.0.0.1/', 'http://192.168.0.1/', 'http://2130706433/', 'http://0x7f.0.0.1/']) {
    await assert.rejects(scan(target), (e) => e instanceof ScanError && e.code === 'blocked', target);
  }
});

test('production defaults refuse odd ports, credentials and other schemes', async () => {
  for (const target of ['http://example.com:22/', 'http://example.com:3306', 'http://user:pw@example.com/', 'ftp://example.com', 'gopher://example.com']) {
    await assert.rejects(scan(target), (e) => e instanceof ScanError && e.code === 'input', target);
  }
});

// ---- other evidence ---------------------------------------------------------------------
test('technology disclosure with a version number is flagged; port states are reported separately', async () => {
  const site = await start('https', page({ ...STRONG, Server: 'nginx/1.18.0' }));
  const closed = await closedPort();
  const r = await scan(site.url, await deps({ ports: [site.port, closed] }));
  assert.equal(check(r, 'disclosure').status, 'WARN');
  const states = Object.fromEntries(r.ports.map((p) => [p.port, p.state]));
  assert.equal(states[site.port], 'open'); assert.equal(states[closed], 'closed');
  assert.equal(r.score.final, 97);
});

test('ports are only probed on the host that was typed, not on redirect targets', async () => {
  const final = await start('https', page(STRONG));
  const entry = await start('http', redirect(final.url));
  const r = await scan(entry.url, await deps({ ports: [entry.port] }));
  assert.equal(r.ports.length, 1);
  assert.equal(r.target.ip, '127.0.0.1');
});
