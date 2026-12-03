'use strict';
// Unit tests: pure logic only, no network.  Run with:  node --test test/unit.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const A = require('../lib/analysis');
const { computeScore, levelFor } = require('../lib/scoring');
const S = require('../lib/safety');

// ---- helpers ---------------------------------------------------------------
function hop(url, headers = {}, extra = {}) {
  const u = new URL(url);
  return { url, host: u.hostname, port: u.port, ip: '93.184.216.34', status: 200, headers, body: '', ...extra };
}
const chainOf = (...hops) => ({ hops, complete: true, problem: null });
const incomplete = (...hops) => ({ hops, complete: false, problem: 'Redirect loop detected' });
const total = (check) => check.deductions.reduce((s, d) => s + d.amount, 0);
const GOOD_CERT = { ok: true, trusted: true, errorCode: null, issuer: 'Test CA', subject: 'example.com', validTo: 'Jan 1 00:00:00 2030 GMT', daysLeft: 90, protocol: 'TLSv1.3' };

// ---- SSRF protection -------------------------------------------------------
test('blocks private, loopback, metadata and reserved addresses', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', 'fe80::1', 'fd12::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '2002:7f00:1::', 'not-an-ip']) {
    assert.equal(S.isBlockedIp(ip), true, `${ip} should be blocked`);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '140.82.113.4', '172.32.0.1', '2606:4700::1111']) {
    assert.equal(S.isBlockedIp(ip), false, `${ip} should be allowed`);
  }
});

test('rejects malformed or dangerous addresses before any network access', () => {
  for (const bad of ['', '   ', 'ftp://example.com', 'file:///etc/passwd', 'http://user:pw@example.com',
    'http://exa mple.com', 'example.com:22', 'http://example.com:3306', 'a'.repeat(2100), 'javascript://x']) {
    assert.throws(() => S.parseTarget(bad), (e) => e instanceof S.ScanError && e.code === 'input', `should reject: ${bad.slice(0, 30)}`);
  }
  assert.equal(S.parseTarget('example.com').href, 'https://example.com/');
  assert.equal(S.parseTarget('http://example.com:8080/x').port, '8080');
});

test('numeric and tricky IP spellings are normalised and then blocked', async () => {
  for (const spelling of ['http://2130706433/', 'http://0x7f.1/', 'http://127.1/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/']) {
    const u = S.parseTarget(spelling);
    await assert.rejects(S.resolveHost(u.hostname), (e) => e.code === 'blocked', spelling);
  }
});

test('a name with one public and one private address is refused (DNS rebinding style)', async () => {
  const lookup = async () => [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.1', family: 4 }];
  await assert.rejects(S.resolveHost('rebind.test', { lookup }), (e) => e.code === 'blocked');
});

test('DNS failure is reported as a dns error', async () => {
  const lookup = async () => { throw new Error('ENOTFOUND'); };
  await assert.rejects(S.resolveHost('nope.test', { lookup }), (e) => e.code === 'dns');
});

// ---- HTTPS -----------------------------------------------------------------
test('https: plain HTTP final page is Critical, redirect to HTTPS passes', () => {
  const http = A.analyzeHttps(chainOf(hop('http://example.com/')), new URL('http://example.com/'));
  assert.equal(http.status, 'FAIL'); assert.equal(http.severity, 'Critical'); assert.equal(total(http), 15);

  const ok = A.analyzeHttps(chainOf(hop('http://example.com/', {}, { status: 301 }), hop('https://example.com/')), new URL('http://example.com/'));
  assert.equal(ok.status, 'PASS'); assert.match(ok.detected, /redirects to HTTPS/);
});

test('https: an https to http downgrade in the chain is a warning', () => {
  const c = chainOf(hop('https://a.com/', {}, { status: 302 }), hop('http://a.com/x', {}, { status: 302 }), hop('https://a.com/y'));
  const r = A.analyzeHttps(c, new URL('https://a.com/'));
  assert.equal(r.status, 'WARN'); assert.equal(total(r), 5);
});

test('https: unfinished redirect chain is UNKNOWN, not FAIL', () => {
  assert.equal(A.analyzeHttps(incomplete(hop('https://a.com/')), new URL('https://a.com/')).status, 'UNKNOWN');
});

// ---- HSTS ------------------------------------------------------------------
test('parseHsts reads max-age, includeSubDomains and preload', () => {
  assert.deepEqual(A.parseHsts('max-age=31536000; includeSubDomains; preload'), { maxAge: 31536000, includeSubDomains: true, preload: true });
  assert.deepEqual(A.parseHsts('MAX-AGE="600"'), { maxAge: 600, includeSubDomains: false, preload: false });
  assert.equal(A.parseHsts('includeSubDomains').maxAge, null);
});

test('hsts: missing, invalid, zero, weak and strong are told apart', () => {
  const hsts = (value) => A.analyzeHsts(chainOf(hop('https://example.com/', value === undefined ? {} : { 'strict-transport-security': value })));
  assert.equal(hsts(undefined).status, 'FAIL'); assert.equal(total(hsts(undefined)), 8);
  assert.equal(hsts('includeSubDomains').status, 'FAIL');
  assert.equal(hsts('max-age=0').status, 'FAIL');
  const weak = hsts('max-age=3600');
  assert.equal(weak.status, 'WARN'); assert.equal(total(weak), 4);
  const strong = hsts('max-age=31536000');
  assert.equal(strong.status, 'PASS'); assert.equal(total(strong), 0);
  assert.ok(strong.notes.some((n) => /includeSubDomains/.test(n)), 'optional extras are mentioned but not penalised');
});

test('hsts: accepted from a redirect response for the same host, and for subdomains only with includeSubDomains', () => {
  const sameHost = chainOf(hop('https://example.com/', { 'strict-transport-security': 'max-age=31536000' }, { status: 301 }), hop('https://example.com/home'));
  assert.equal(A.analyzeHsts(sameHost).status, 'PASS');

  const withSub = chainOf(hop('https://example.com/', { 'strict-transport-security': 'max-age=31536000; includeSubDomains' }, { status: 301 }), hop('https://www.example.com/'));
  assert.equal(A.analyzeHsts(withSub).status, 'PASS');

  const noSub = chainOf(hop('https://example.com/', { 'strict-transport-security': 'max-age=31536000' }, { status: 301 }), hop('https://www.example.com/'));
  assert.equal(A.analyzeHsts(noSub).status, 'FAIL', 'HSTS for example.com does not cover www.example.com without includeSubDomains');
});

test('hsts: header sent over plain HTTP is ignored; not applicable when the final page is HTTP', () => {
  const r = A.analyzeHsts(chainOf(hop('http://example.com/', { 'strict-transport-security': 'max-age=31536000' })));
  assert.equal(r.status, 'UNKNOWN');
});

// ---- CSP -------------------------------------------------------------------
const csp = (headers, body = '') => A.analyzeCsp(chainOf(hop('https://example.com/', headers, { body })));

test('csp: strict policy passes', () => {
  const r = csp({ 'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'" });
  assert.equal(r.status, 'PASS'); assert.equal(total(r), 0);
});

test('csp: unsafe-inline / unsafe-eval / wildcards are weak, but nonces and strict-dynamic are understood', () => {
  const weak = (v) => csp({ 'content-security-policy': v });
  assert.equal(weak("default-src 'self'; script-src 'self' 'unsafe-inline'").status, 'WARN');
  assert.equal(weak("script-src 'self' 'unsafe-eval'").status, 'WARN');
  assert.equal(weak('default-src *').status, 'WARN');
  assert.equal(weak("script-src https:").status, 'WARN');
  assert.equal(weak("default-src 'self'; style-src 'self' 'unsafe-inline'").status, 'PASS', 'unsafe-inline for STYLES is not a script risk');
  assert.equal(weak("script-src 'nonce-abc' 'unsafe-inline'").status, 'PASS', 'a nonce makes browsers ignore unsafe-inline');
  assert.equal(weak("script-src 'nonce-abc' 'strict-dynamic' https: http:").status, 'PASS', 'strict-dynamic ignores host/scheme sources');
  assert.equal(total(weak("script-src 'self' 'unsafe-inline'")), 5);
});

test('csp: a policy without any script control is weak', () => {
  assert.equal(csp({ 'content-security-policy': "frame-ancestors 'none'" }).status, 'WARN');
});

test('csp: report-only, meta-only and missing are three different outcomes', () => {
  const ro = csp({ 'content-security-policy-report-only': "default-src 'self'" });
  assert.equal(ro.status, 'WARN'); assert.equal(total(ro), 6);

  const meta = csp({}, `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head></html>`);
  assert.equal(meta.status, 'WARN'); assert.equal(total(meta), 4); assert.match(meta.detected, /meta/);

  const none = csp({}, '<html><head></head></html>');
  assert.equal(none.status, 'FAIL'); assert.equal(total(none), 10);
});

test('csp: a commented-out meta tag does not count', () => {
  const r = csp({}, `<head><!-- <meta http-equiv="Content-Security-Policy" content="default-src 'self'"> --></head>`);
  assert.equal(r.status, 'FAIL');
});

test('csp: when two policies are sent the stronger one decides', () => {
  const r = csp({ 'content-security-policy': "default-src *, default-src 'self'; object-src 'none'; base-uri 'none'" });
  assert.equal(r.status, 'PASS');
});

// ---- framing ---------------------------------------------------------------
const frame = (headers) => A.analyzeFrame(chainOf(hop('https://example.com/', headers)));

test('frame: X-Frame-Options, frame-ancestors, both, neither', () => {
  assert.equal(frame({ 'x-frame-options': 'DENY' }).status, 'PASS');
  assert.equal(frame({ 'x-frame-options': 'sameorigin' }).status, 'PASS');
  assert.equal(frame({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" }).status, 'PASS');
  const both = frame({ 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'self'" });
  assert.equal(both.status, 'PASS'); assert.equal(total(both), 0, 'equivalent protections are not penalised twice');
  const none = frame({});
  assert.equal(none.status, 'FAIL'); assert.equal(total(none), 6);
});

test('frame: obsolete, contradictory and wildcard values', () => {
  assert.equal(frame({ 'x-frame-options': 'ALLOW-FROM https://a.com' }).status, 'WARN');
  assert.equal(frame({ 'x-frame-options': 'DENY, SAMEORIGIN' }).status, 'FAIL');
  assert.equal(frame({ 'x-frame-options': 'DENY, DENY' }).status, 'PASS');
  assert.equal(frame({ 'content-security-policy': 'frame-ancestors *' }).status, 'WARN');
});

test('frame: report-only CSP does not count as protection', () => {
  assert.equal(frame({ 'content-security-policy-report-only': "frame-ancestors 'none'" }).status, 'FAIL');
});

// ---- other headers ---------------------------------------------------------
test('x-content-type-options: only the exact value nosniff counts', () => {
  const x = (v) => A.analyzeXcto(chainOf(hop('https://e.com/', v === undefined ? {} : { 'x-content-type-options': v })));
  assert.equal(x('nosniff').status, 'PASS');
  assert.equal(x('NoSniff').status, 'PASS');
  assert.equal(x(undefined).status, 'FAIL');
  assert.equal(x('sniff').status, 'FAIL');
});

test('referrer-policy: value is judged, last recognised value wins, missing is only a small warning', () => {
  const r = (v) => A.analyzeReferrer(chainOf(hop('https://e.com/', v === undefined ? {} : { 'referrer-policy': v })));
  assert.equal(r('strict-origin-when-cross-origin').status, 'PASS');
  assert.equal(r('no-referrer').status, 'PASS');
  assert.equal(r('origin-when-cross-origin, strict-origin-when-cross-origin').status, 'PASS');
  assert.equal(r('strict-origin, unsafe-url').status, 'FAIL', 'last recognised value is what the browser uses');
  assert.equal(r('no-referrer-when-downgrade').status, 'WARN');
  const missing = r(undefined);
  assert.equal(missing.status, 'WARN'); assert.equal(total(missing), 2);
  assert.equal(r('garbage').status, 'WARN');
});

test('permissions-policy: missing is a small warning, wildcard on sensitive features is worse', () => {
  const p = (v) => A.analyzePermissions(chainOf(hop('https://e.com/', v === undefined ? {} : { 'permissions-policy': v })));
  assert.equal(p('camera=(), microphone=(), geolocation=()').status, 'PASS');
  assert.equal(p('fullscreen=(self)').status, 'PASS');
  assert.equal(total(p(undefined)), 2);
  assert.equal(p('camera=*').status, 'WARN'); assert.equal(total(p('camera=*')), 4);
});

// ---- technology disclosure -------------------------------------------------
test('disclosure: a product name alone is informational, a version number is a small deduction', () => {
  const d = (headers) => A.analyzeDisclosure(chainOf(hop('https://e.com/', headers)));
  const gws = d({ server: 'gws' });
  assert.equal(gws.status, 'PASS'); assert.equal(gws.severity, 'Info'); assert.equal(total(gws), 0);
  assert.match(gws.notes[0], /Google Web Server/);
  assert.equal(d({ 'x-powered-by': 'Express' }).status, 'PASS');
  const v = d({ server: 'nginx/1.18.0' });
  assert.equal(v.status, 'WARN'); assert.equal(total(v), 3);
  assert.equal(d({}).status, 'PASS');
});

// ---- certificate -----------------------------------------------------------
const certChecks = (cert, c = chainOf(hop('https://e.com/'))) => A.analyzeCertificate(c, cert);
const byId = (list, id) => list.find((c) => c.id === id);

test('certificate: healthy certificate passes both checks', () => {
  const [trust, expiry] = certChecks(GOOD_CERT);
  assert.equal(trust.status, 'PASS'); assert.equal(expiry.status, 'PASS');
});

test('certificate: expired is Critical once; the trust check is UNKNOWN instead of double counting', () => {
  const list = certChecks({ ...GOOD_CERT, trusted: false, errorCode: 'CERT_HAS_EXPIRED', daysLeft: -5 });
  assert.equal(byId(list, 'cert-expiry').status, 'FAIL');
  assert.equal(total(byId(list, 'cert-expiry')), 20);
  assert.equal(byId(list, 'cert-trust').status, 'UNKNOWN');
});

test('certificate: self-signed and host name mismatch are Critical, missing intermediate is only a warning', () => {
  assert.equal(byId(certChecks({ ...GOOD_CERT, trusted: false, errorCode: 'DEPTH_ZERO_SELF_SIGNED_CERT' }), 'cert-trust').severity, 'Critical');
  assert.equal(byId(certChecks({ ...GOOD_CERT, trusted: false, errorCode: 'ERR_TLS_CERT_ALTNAME_INVALID' }), 'cert-trust').status, 'FAIL');
  const missingChain = byId(certChecks({ ...GOOD_CERT, trusted: false, errorCode: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }), 'cert-trust');
  assert.equal(missingChain.status, 'WARN'); assert.equal(total(missingChain), 8);
});

test('certificate: expiring within 14 days warns; 30 days does not (auto-renewal normally happens at 30)', () => {
  assert.equal(byId(certChecks({ ...GOOD_CERT, daysLeft: 10 }), 'cert-expiry').status, 'WARN');
  assert.equal(byId(certChecks({ ...GOOD_CERT, daysLeft: 25 }), 'cert-expiry').status, 'PASS');
});

test('certificate: no HTTPS or an unreadable certificate is UNKNOWN, never FAIL', () => {
  certChecks(null, chainOf(hop('http://e.com/'))).forEach((c) => assert.equal(c.status, 'UNKNOWN'));
  certChecks({ ok: false, reason: 'TLS handshake timed out' }).forEach((c) => assert.equal(c.status, 'UNKNOWN'));
});

// ---- ports -----------------------------------------------------------------
const first = hop('https://example.com/');
const probe = (open = [], more = {}) => [21, 22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 8443].map((port) => (
  { port, state: more[port] || (open.includes(port) ? 'open' : 'closed') }));

test('ports: 80 and 443 are expected services, not findings', () => {
  const r = A.analyzePorts(probe([80, 443]), first);
  assert.equal(r.status, 'PASS'); assert.equal(total(r), 0);
  assert.ok(r.notes.some((n) => /normal for a public website/.test(n)));
});

test('ports: exposed database and Telnet fail, SSH is a review warning', () => {
  const db = A.analyzePorts(probe([443, 3306]), first);
  assert.equal(db.status, 'FAIL'); assert.equal(total(db), 10);
  assert.equal(A.analyzePorts(probe([443, 23]), first).severity, 'Critical');
  const ssh = A.analyzePorts(probe([443, 22]), first);
  assert.equal(ssh.status, 'WARN'); assert.equal(total(ssh), 3);
});

test('ports: closed, filtered and error are reported separately', () => {
  const r = A.analyzePorts(probe([443], { 21: 'filtered', 22: 'filtered', 23: 'error' }), first);
  assert.match(r.notes[0], /1 open, 7 closed .*2 no response .*1 probe errors/);
  assert.equal(r.status, 'PASS', 'no response and errors are not findings');
  const states = Object.fromEntries(r.table.map((p) => [p.port, p.state]));
  assert.equal(states[21], 'filtered'); assert.equal(states[23], 'error'); assert.equal(states[80], 'closed');
});

test('ports: unreliable probes are UNKNOWN instead of reporting a false all-clear', () => {
  const allErrors = A.analyzePorts(probe([], Object.fromEntries([21, 22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 8443].map((p) => [p, 'error']))), first);
  assert.equal(allErrors.status, 'UNKNOWN');
  // the scanner fetched the page on 443, so a probe that says 443 is not open cannot be trusted
  const contradiction = A.analyzePorts(probe([], { 443: 'filtered' }), first);
  assert.equal(contradiction.status, 'UNKNOWN');
});

// ---- scoring ---------------------------------------------------------------
function fakeCheck(id, category, status, deductions = [], severity = 'None') {
  return { id, name: id, category, status, severity, deductions, unknownReason: status === 'UNKNOWN' ? 'because' : null };
}
const d = (amount, severity = 'Low') => ({ amount, severity, reason: `lose ${amount}` });

test('scoring: no findings gives 100 and Low', () => {
  const s = computeScore([fakeCheck('a', 'headers', 'PASS')]);
  assert.equal(s.score, 100); assert.equal(s.level, 'Low'); assert.equal(s.deductions.length, 0);
});

test('scoring: the deductions always add up to exactly 100 minus the final score', () => {
  const s = computeScore([
    fakeCheck('a', 'headers', 'FAIL', [d(10), d(6)]), fakeCheck('b', 'transport', 'WARN', [d(4)]),
    fakeCheck('c', 'exposure', 'FAIL', [d(10), d(10), d(10)]), fakeCheck('u', 'certificate', 'UNKNOWN'),
  ]);
  const applied = s.deductions.reduce((sum, x) => sum + x.applied, 0);
  assert.equal(applied, s.totalDeducted);
  assert.equal(s.score, 100 - applied);
  assert.equal(s.categories.reduce((sum, c) => sum + c.deducted, 0), applied);
});

test('scoring: a category can never lose more than its weight (no runaway penalties)', () => {
  const s = computeScore([fakeCheck('ports', 'exposure', 'FAIL', [d(10, 'High'), d(10, 'High'), d(10, 'High')])]);
  const exposure = s.categories.find((c) => c.id === 'exposure');
  assert.equal(exposure.deducted, 20);
  assert.equal(s.deductions[2].applied, 0); assert.equal(s.deductions[2].capped, true);
  assert.equal(s.score, 80);
});

test('scoring: UNKNOWN checks are never penalised and are listed as excluded', () => {
  const s = computeScore([fakeCheck('ok', 'headers', 'PASS'), fakeCheck('u', 'certificate', 'UNKNOWN', [d(20, 'Critical')])]);
  assert.equal(s.score, 100);
  assert.deepEqual(s.excluded.map((e) => e.id), ['u']);
  assert.equal(s.evaluatedChecks, 1); assert.equal(s.totalChecks, 2);
});

test('scoring: category weights add up to 100', () => {
  const s = computeScore([]);
  assert.equal(s.categories.reduce((sum, c) => sum + c.weight, 0), 100);
});

test('scoring: band boundaries', () => {
  for (const [score, level] of [[100, 'Low'], [85, 'Low'], [84, 'Moderate'], [60, 'Moderate'], [59, 'High'], [35, 'High'], [34, 'Critical'], [0, 'Critical']]) {
    assert.equal(levelFor(score).name, level, `${score} -> ${level}`);
  }
});

test('scoring: a Critical finding cannot hide behind a good score', () => {
  const s = computeScore([fakeCheck('cert', 'certificate', 'FAIL', [d(20, 'Critical')], 'Critical')]);
  assert.equal(s.score, 80);
  assert.equal(s.level, 'High');
  assert.match(s.levelNote, /Critical finding/);
});

test('scoring: the same evidence always gives the same result', () => {
  const make = () => computeScore([fakeCheck('a', 'headers', 'FAIL', [d(10)]), fakeCheck('b', 'transport', 'WARN', [d(4)])]);
  assert.deepEqual(make(), make());
});

test('scoring: no website or domain is named anywhere in the scoring rules', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'scoring.js'), 'utf8').toLowerCase();
  for (const name of ['google', 'microsoft', 'github', 'amazon', 'facebook', 'apple', '.com']) {
    assert.equal(src.includes(name), false, `scoring.js must not mention "${name}"`);
  }
});
