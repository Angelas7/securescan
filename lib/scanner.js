'use strict';
// Runs one scan: validate the address, follow redirects, read the certificate, probe ports,
// analyse the evidence, score it, and return a complete explainable report.

const { parseTarget } = require('./safety');
const { PORTS, fetchChain, getCertificate, scanPorts } = require('./network');
const A = require('./analysis');
const { computeScore } = require('./scoring');

const SECURITY_HEADERS = [
  'strict-transport-security', 'content-security-policy', 'content-security-policy-report-only',
  'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy',
];

const LIMITATIONS = [
  'Headers are read from one GET request to one address, using the scanner\'s own User-Agent. Sites can send different headers to different paths, countries or browsers.',
  'Only 11 predefined TCP ports are probed, once. A closed or filtered result does not prove nothing is listening.',
  'TLS is judged by certificate trust, host name match and expiry. Supported protocol versions, cipher suites and revocation status are not tested.',
  'Whether plain http:// redirects to HTTPS is only tested when an http:// address is scanned.',
  'This is a passive check of the security posture visible from outside. It does not test for application vulnerabilities such as SQL injection or XSS.',
  'The score only reflects what this scanner can observe. It is not a verdict on a website\'s overall security.',
];

async function scan(input, deps = {}) {
  const started = Date.now();
  const firstUrl = parseTarget(input, deps); // throws ScanError on bad input
  const chain = await fetchChain(firstUrl, deps);
  const firstHop = chain.hops[0];

  // Certificate: for the last HTTPS host in the chain (the site the user ends up on).
  // Ports: only for the host the user typed. We never port-probe a host that merely appeared in a redirect.
  const certHop = [...chain.hops].reverse().find((h) => h.url.startsWith('https:'));
  const [cert, portResults] = await Promise.all([
    certHop ? getCertificate(certHop.host, certHop.ip, certHop.port || 443, deps) : null,
    scanPorts(firstHop.ip, deps.ports || PORTS, deps.portTimeoutMs ?? 2000),
  ]);

  const [certTrust, certExpiry] = A.analyzeCertificate(chain, cert);
  const portsCheck = A.analyzePorts(portResults, firstHop);

  const checks = [
    A.analyzeHttps(chain, firstUrl),
    A.analyzeHsts(chain),
    certTrust,
    certExpiry,
    A.analyzeCsp(chain),
    A.analyzeFrame(chain),
    A.analyzeXcto(chain),
    A.analyzeReferrer(chain),
    A.analyzePermissions(chain),
    portsCheck,
    A.analyzeDisclosure(chain),
  ];
  const score = computeScore(checks);

  const fixes = checks
    .filter((c) => c.status === 'FAIL' || c.status === 'WARN')
    .sort((a, b) => A.SEVERITY_RANK[b.severity] - A.SEVERITY_RANK[a.severity])
    .map((c) => ({ id: c.id, name: c.name, severity: c.severity, status: c.status, problem: c.deductions.map((d) => d.reason).join('; ') || c.detected, fix: c.fix, example: c.example }));

  const redirects = chain.hops.map((h, i) => ({
    step: i + 1, url: h.url, status: h.status, ip: h.ip, redirectTo: h.redirectTo || null,
    securityHeadersPresent: SECURITY_HEADERS.filter((name) => h.headers[name]),
  }));

  const ports = portsCheck.table;
  delete portsCheck.table;

  return {
    target: { entered: input.trim(), url: firstUrl.href, ip: firstHop.ip, scannedAt: new Date().toISOString() },
    scan: {
      status: chain.complete ? 'complete' : 'partial',
      problem: chain.problem,
      durationMs: Date.now() - started,
      note: chain.complete
        ? 'All steps finished. Checks marked UNKNOWN could not be evaluated and are not penalised.'
        : 'The redirect chain did not finish, so checks about the final page are UNKNOWN and are not penalised.',
    },
    finalUrl: chain.complete ? chain.hops[chain.hops.length - 1].url : null,
    redirects,
    score: { ...score, final: score.score },
    checks,
    ports,
    fixes,
    limitations: LIMITATIONS,
  };
}

module.exports = { scan };
