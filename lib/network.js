'use strict';
// The three things SecureScan does on the network: fetch pages (following redirects),
// read a TLS certificate, and probe a few TCP ports.

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const { ScanError, checkUrl, resolveHost } = require('./safety');

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 6;
const MAX_BODY_BYTES = 64 * 1024; // enough to find a <meta> CSP tag in <head>

// A limited, predefined list. Nothing else is ever probed.
const PORTS = [21, 22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 8443];

const bareHost = (hostname) => hostname.replace(/^\[|\]$/g, '');

function describeNetError(err) {
  const code = err.code || err.name;
  if (err.name === 'AbortError' || err.name === 'TimeoutError' || code === 'ABORT_ERR' || code === 'ETIMEDOUT') {
    return new ScanError('timeout', 'The site took too long to respond');
  }
  if (code === 'ECONNREFUSED') return new ScanError('connect', 'The site refused the connection');
  if (code === 'ECONNRESET') return new ScanError('connect', 'The connection was reset by the site');
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') {
    return new ScanError('connect', 'The site could not be reached from this server');
  }
  if (/^ERR_SSL|^ERR_TLS|EPROTO/.test(String(code))) {
    return new ScanError('tls', 'The site did not complete a TLS (HTTPS) handshake');
  }
  return new ScanError('connect', `Could not connect to the site (${code || 'unknown error'})`);
}

// One HTTP(S) request to an IP we already validated. We connect to the IP, and send the
// real host name as the Host header / TLS server name. Certificates are NOT enforced here
// (we want headers even from sites with a bad certificate); the certificate is judged
// separately in getCertificate().
function requestOnce(u, ip, { timeoutMs }) {
  return new Promise((resolve, reject) => {
    const host = bareHost(u.hostname);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({
      method: 'GET',
      host: ip,
      port: u.port || undefined,
      path: (u.pathname || '/') + u.search,
      servername: net.isIP(host) ? undefined : host,
      headers: {
        Host: u.host,
        'User-Agent': 'SecureScan/2.0 (educational security scanner)',
        Accept: 'text/html,*/*;q=0.8',
        'Accept-Encoding': 'identity',
      },
      rejectUnauthorized: false,
      signal: AbortSignal.timeout(timeoutMs), // hard cap for the whole request
    });

    req.on('response', (res) => {
      const redirects = REDIRECT_CODES.has(res.statusCode) && res.headers.location;
      const isHtml = /text\/html|application\/xhtml/i.test(res.headers['content-type'] || '');
      if (redirects || !isHtml) {
        res.destroy(); // headers are all we need
        return resolve({ status: res.statusCode, headers: res.headers, body: '' });
      }
      // HTML page: read a limited amount so we can look for a <meta> CSP tag
      let body = '';
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        res.destroy();
        resolve({ status: res.statusCode, headers: res.headers, body });
      };
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; if (body.length >= MAX_BODY_BYTES) finish(); });
      res.on('end', finish);
      res.on('close', finish);
      res.on('error', finish);
    });
    req.on('error', (err) => reject(describeNetError(err)));
    req.end();
  });
}

// Follows redirects and records every hop. Every hop is re-validated: scheme, port,
// DNS result and IP address, so a redirect cannot lead us to a private address.
// Problems on the FIRST request are fatal (nothing to report). Problems on a LATER hop
// stop the chain and mark it incomplete, so we never judge the wrong response.
async function fetchChain(firstUrl, deps = {}) {
  const maxRedirects = deps.maxRedirects ?? MAX_REDIRECTS;
  const deadline = Date.now() + (deps.totalTimeoutMs ?? 15000);
  const hops = [];
  const seen = new Set();
  let url = firstUrl;
  let problem = null;

  for (let i = 0; ; i++) {
    seen.add(url.href);
    try {
      const ip = await resolveHost(url.hostname, deps);
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new ScanError('timeout', 'The scan took too long');
      const resp = await requestOnce(url, ip, { timeoutMs: Math.min(deps.hopTimeoutMs ?? 8000, remaining) });
      hops.push({
        url: url.href, host: bareHost(url.hostname), port: url.port, ip,
        status: resp.status, headers: resp.headers, body: resp.body,
      });
    } catch (err) {
      if (i === 0 || !(err instanceof ScanError)) throw err;
      problem = `Hop ${i + 1} (${url.href}) failed: ${err.message}`;
      break;
    }

    const hop = hops[hops.length - 1];
    const location = REDIRECT_CODES.has(hop.status) && hop.headers.location;
    if (!location) break; // a normal (final) response

    let next;
    try {
      next = new URL(location, url);
      checkUrl(next, deps);
    } catch (err) {
      problem = `The redirect to "${String(location).slice(0, 120)}" was not followed: ${err.message}`;
      break;
    }
    hop.redirectTo = next.href;
    if (seen.has(next.href)) { problem = 'Redirect loop detected'; break; }
    if (hops.length > maxRedirects) { problem = `More than ${maxRedirects} redirects`; break; }
    url = next;
  }
  return { hops, complete: !problem, problem };
}

// Reads the TLS certificate and checks whether this scanner's trust store accepts it.
function getCertificate(hostname, ip, port, deps = {}) {
  return new Promise((resolve) => {
    const host = bareHost(hostname);
    let finished = false;
    const done = (value) => { if (!finished) { finished = true; resolve(value); } };
    const socket = tls.connect({
      host: ip,
      port: Number(port) || 443,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false, // we read the verdict from socket.authorized below
      ca: deps.ca,               // normally unset (system trust store); tests supply a test CA
      timeout: deps.certTimeoutMs ?? 6000,
    }, () => {
      const cert = socket.getPeerCertificate();
      const validTo = cert && cert.valid_to ? new Date(cert.valid_to) : null;
      done({
        ok: true,
        trusted: socket.authorized,
        errorCode: socket.authorizationError ? String(socket.authorizationError.code || socket.authorizationError) : null,
        issuer: (cert.issuer && (cert.issuer.O || cert.issuer.CN)) || 'unknown',
        subject: (cert.subject && cert.subject.CN) || 'unknown',
        altNames: cert.subjectaltname || '',
        validFrom: cert.valid_from || null,
        validTo: cert.valid_to || null,
        daysLeft: validTo ? Math.floor((validTo - Date.now()) / 86400000) : null,
        protocol: socket.getProtocol(),
      });
      socket.end();
    });
    socket.on('error', (err) => done({ ok: false, reason: `TLS handshake failed (${err.code || err.message})` }));
    socket.on('timeout', () => { socket.destroy(); done({ ok: false, reason: 'TLS handshake timed out' }); });
  });
}

// Probes one TCP port and reports WHAT happened, not just open/closed:
//   open      - the connection was accepted
//   closed    - the host actively refused (nothing is listening)
//   filtered  - no answer before the timeout (usually a firewall dropping packets)
//   error     - something else went wrong (network unreachable, etc.)
function probePort(ip, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: ip, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => { socket.destroy(); resolve({ port, state: 'open' }); });
    socket.once('timeout', () => { socket.destroy(); resolve({ port, state: 'filtered' }); });
    socket.once('error', (err) => {
      socket.destroy();
      resolve({ port, state: err.code === 'ECONNREFUSED' ? 'closed' : 'error', code: err.code });
    });
  });
}

function scanPorts(ip, ports = PORTS, timeoutMs = 2000) {
  return Promise.all(ports.map((p) => probePort(ip, p, timeoutMs)));
}

module.exports = { PORTS, MAX_REDIRECTS, fetchChain, getCertificate, scanPorts };
