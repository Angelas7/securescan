'use strict';
// Turns raw evidence (redirect chain, certificate, port results) into checks.
// Every check has:
//   status       PASS | WARN | FAIL | UNKNOWN   (UNKNOWN = could not be evaluated, never penalised)
//   severity     Critical | High | Medium | Low | Info | None   (None when the check passes)
//   detected     what we actually observed
//   expected     what a well-configured site would show
//   implication  why it matters
//   fix, example how to fix it
//   deductions   [{ amount, severity, reason }]  points taken off (the scoring file applies caps)

const last = (arr) => arr[arr.length - 1];
const isHttps = (hop) => hop.url.startsWith('https:');
const ded = (amount, severity, reason) => ({ amount, severity, reason });

function build(base) {
  return {
    status: 'UNKNOWN', severity: 'None', detected: '', expected: '', implication: '',
    fix: '', example: '', deductions: [], notes: [], unknownReason: null, ...base,
  };
}
function unknown(base, reason) {
  return build({ ...base, status: 'UNKNOWN', detected: 'Not evaluated', unknownReason: reason });
}
const chainUnfinished = (chain) => `The redirect chain did not finish (${chain.problem}), so the final page could not be identified`;

// ---------------------------------------------------------------- HTTPS
function analyzeHttps(chain, firstUrl) {
  const base = {
    id: 'https', name: 'HTTPS in use', category: 'transport',
    expected: 'The final page is served over HTTPS, and plain HTTP requests redirect to HTTPS',
    implication: 'Without HTTPS, anyone on the network path can read or change the traffic (logins, cookies, page content).',
    fix: 'Serve the site over HTTPS and redirect every HTTP request to HTTPS.',
    example: 'nginx:  server { listen 80; return 301 https://$host$request_uri; }',
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));

  const hops = chain.hops;
  const final = last(hops);
  if (!isHttps(final)) {
    return build({
      ...base, status: 'FAIL', severity: 'Critical',
      detected: `The final page is served over plain HTTP (${final.url})`,
      deductions: [ded(15, 'Critical', 'Final page is served over plain HTTP')],
    });
  }
  const downgraded = hops.some((h, i) => i > 0 && !isHttps(h) && isHttps(hops[i - 1]));
  const notes = [];
  if (firstUrl.protocol === 'https:') {
    notes.push('Whether plain http:// on this host redirects to HTTPS was not tested, because an https:// address was scanned.');
  }
  if (downgraded) {
    return build({
      ...base, status: 'WARN', severity: 'High', notes,
      detected: 'The redirect chain passes through plain HTTP before ending on HTTPS',
      deductions: [ded(5, 'High', 'A redirect moves from HTTPS down to HTTP')],
    });
  }
  return build({
    ...base, status: 'PASS', notes,
    detected: firstUrl.protocol === 'http:' ? 'The HTTP request redirects to HTTPS' : 'The final page is served over HTTPS',
  });
}

// ---------------------------------------------------------------- HSTS
function parseHsts(value) {
  const out = { maxAge: null, includeSubDomains: false, preload: false };
  for (const part of String(value).split(';')) {
    const [rawKey, rawVal] = part.trim().split('=');
    const key = (rawKey || '').toLowerCase();
    if (key === 'max-age') {
      const n = Number(String(rawVal || '').replace(/"/g, ''));
      out.maxAge = Number.isInteger(n) && n >= 0 ? n : null;
    } else if (key === 'includesubdomains') out.includeSubDomains = true;
    else if (key === 'preload') out.preload = true;
  }
  return out;
}
const HSTS_MIN_SECONDS = 15768000; // about 6 months (Mozilla's recommended minimum)

function analyzeHsts(chain) {
  const base = {
    id: 'hsts', name: 'Strict-Transport-Security (HSTS)', category: 'transport',
    expected: `max-age of at least ${HSTS_MIN_SECONDS} seconds (6 months); ideally 31536000 with includeSubDomains`,
    implication: 'HSTS tells browsers to always use HTTPS for this host, which stops "SSL stripping" attacks on the first plain-HTTP request.',
    fix: 'Send the Strict-Transport-Security header on every HTTPS response.',
    example: 'nginx:  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const final = last(chain.hops);
  if (!isHttps(final)) return unknown(base, 'Not applicable: the final page is not served over HTTPS (browsers ignore HSTS sent over HTTP)');

  // Browsers remember HSTS from ANY HTTPS response, including redirects, for the host that sent it
  // (and its subdomains when includeSubDomains is present). So look at every HTTPS hop.
  const candidates = chain.hops.filter(isHttps).filter((h) => {
    const value = h.headers['strict-transport-security'];
    if (!value) return false;
    if (h.host === final.host) return true;
    return parseHsts(value).includeSubDomains && final.host.endsWith('.' + h.host);
  });
  const found = last(candidates);
  if (!found) {
    return build({
      ...base, status: 'FAIL', severity: 'Medium',
      detected: 'Header not present on any HTTPS response for this host',
      deductions: [ded(8, 'Medium', 'HSTS header is missing')],
    });
  }
  const value = found.headers['strict-transport-security'];
  const p = parseHsts(value);
  const where = found === final ? 'final response' : `redirect response from ${found.host}`;
  const notes = [`Header found on the ${where}`];
  if (p.maxAge !== null && p.maxAge >= HSTS_MIN_SECONDS) {
    if (!p.includeSubDomains) notes.push('includeSubDomains is not set (optional; protects subdomains too)');
    if (!p.preload) notes.push('preload is not set (optional; needed to join the browser preload list)');
  }
  const detected = `Strict-Transport-Security: ${String(value).slice(0, 200)}`;
  if (p.maxAge === null || p.maxAge === 0) {
    return build({
      ...base, status: 'FAIL', severity: 'Medium', detected, notes,
      deductions: [ded(8, 'Medium', p.maxAge === 0 ? 'HSTS max-age=0 switches HSTS off' : 'HSTS header has no valid max-age, so browsers ignore it')],
    });
  }
  if (p.maxAge < HSTS_MIN_SECONDS) {
    return build({
      ...base, status: 'WARN', severity: 'Low', detected, notes,
      deductions: [ded(4, 'Low', `HSTS max-age (${p.maxAge}s) is shorter than 6 months`)],
    });
  }
  return build({ ...base, status: 'PASS', detected, notes });
}

// ---------------------------------------------------------------- Certificate
const TRUST_TEXT = {
  DEPTH_ZERO_SELF_SIGNED_CERT: 'self-signed certificate',
  SELF_SIGNED_CERT_IN_CHAIN: 'self-signed certificate in the chain',
  ERR_TLS_CERT_ALTNAME_INVALID: 'certificate does not match the host name',
  CERT_NOT_YET_VALID: 'certificate is not valid yet',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'certificate chain incomplete (missing intermediate certificate)',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'issuer not found in the scanner trust store (incomplete chain or private CA)',
};

function analyzeCertificate(chain, cert) {
  const trustBase = {
    id: 'cert-trust', name: 'TLS certificate trust', category: 'certificate',
    expected: 'A certificate from a public CA that matches the host name',
    implication: 'Browsers show a full-page warning for untrusted certificates, and users cannot tell a real site from an impostor.',
    fix: 'Install a certificate from a public CA (for example Let\'s Encrypt) that covers this host name, with the full chain.',
    example: 'certbot --nginx -d example.com -d www.example.com',
  };
  const expiryBase = {
    id: 'cert-expiry', name: 'TLS certificate expiry', category: 'certificate',
    expected: 'More than 14 days of validity remaining, with automatic renewal',
    implication: 'An expired certificate makes browsers block the site.',
    fix: 'Renew the certificate and set up automatic renewal.',
    example: 'certbot renew --dry-run   (and schedule it with cron or a systemd timer)',
  };
  const httpsHops = chain.hops.filter(isHttps);
  if (!httpsHops.length) {
    const why = 'Not applicable: no HTTPS response was received, so there is no certificate to evaluate';
    return [unknown(trustBase, why), unknown(expiryBase, why)];
  }
  if (!cert || !cert.ok) {
    const why = `The certificate could not be read: ${cert ? cert.reason : 'no result'}`;
    return [unknown(trustBase, why), unknown(expiryBase, why)];
  }

  const who = `issued by ${cert.issuer} to ${cert.subject}`;
  let trust;
  if (cert.trusted) {
    trust = build({ ...trustBase, status: 'PASS', detected: `Trusted, ${who}`, notes: cert.protocol ? [`Negotiated protocol: ${cert.protocol}`] : [] });
  } else if (cert.errorCode === 'CERT_HAS_EXPIRED') {
    trust = unknown(trustBase, 'Verification stopped at the expiry error, so the rest of the chain was not judged (see the expiry check)');
  } else if (['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY'].includes(cert.errorCode)) {
    trust = build({
      ...trustBase, status: 'WARN', severity: 'Medium',
      detected: `Not verified: ${TRUST_TEXT[cert.errorCode]} (${who})`,
      notes: ['Some browsers can fetch a missing intermediate certificate themselves, so real users may or may not see an error. This scanner cannot, so it reports a warning rather than a failure.'],
      deductions: [ded(8, 'Medium', 'Certificate chain could not be verified (likely a missing intermediate certificate)')],
    });
  } else {
    const text = TRUST_TEXT[cert.errorCode] || `verification error ${cert.errorCode}`;
    trust = build({
      ...trustBase, status: 'FAIL', severity: 'Critical',
      detected: `Not trusted: ${text} (${who})`,
      deductions: [ded(20, 'Critical', `Certificate is not trusted: ${text}`)],
    });
  }

  let expiry;
  const expiredNow = cert.errorCode === 'CERT_HAS_EXPIRED' || (cert.daysLeft !== null && cert.daysLeft < 0);
  if (cert.daysLeft === null) {
    expiry = unknown(expiryBase, 'The certificate has no readable expiry date');
  } else if (expiredNow) {
    expiry = build({
      ...expiryBase, status: 'FAIL', severity: 'Critical',
      detected: `Expired on ${cert.validTo}`,
      deductions: [ded(20, 'Critical', 'The certificate has expired')],
    });
  } else if (cert.daysLeft <= 14) {
    expiry = build({
      ...expiryBase, status: 'WARN', severity: 'Medium',
      detected: `Expires in ${cert.daysLeft} days (${cert.validTo})`,
      deductions: [ded(4, 'Medium', `Certificate expires in ${cert.daysLeft} days`)],
    });
  } else {
    expiry = build({ ...expiryBase, status: 'PASS', detected: `Valid for another ${cert.daysLeft} days (until ${cert.validTo})` });
  }
  return [trust, expiry];
}

// ---------------------------------------------------------------- CSP
function evaluateCspPolicy(policy) {
  const directives = {};
  for (const part of policy.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens.shift().toLowerCase();
    if (!(name in directives)) directives[name] = tokens; // browsers use the first occurrence
  }
  const issues = [];
  const infos = [];
  const scriptDirective = directives['script-src'] ? 'script-src' : 'default-src';
  const scripts = directives['script-src'] || directives['default-src'];
  if (!scripts) {
    issues.push('No script-src or default-src directive, so script sources are not restricted');
  } else {
    const vals = scripts.map((v) => v.toLowerCase());
    const hasNonceOrHash = vals.some((v) => /^'(nonce-|sha256-|sha384-|sha512-)/.test(v));
    const strictDynamic = vals.includes("'strict-dynamic'");
    // A nonce or hash makes browsers ignore 'unsafe-inline', so only flag it when neither is present
    if (vals.includes("'unsafe-inline'") && !hasNonceOrHash) issues.push(`${scriptDirective} allows 'unsafe-inline' (injected inline scripts would run)`);
    if (vals.includes("'unsafe-eval'")) issues.push(`${scriptDirective} allows 'unsafe-eval' (eval() and similar are permitted)`);
    // With 'strict-dynamic' browsers ignore host and scheme sources, so they are not a weakness there
    const broad = vals.filter((v) => ['*', 'https:', 'http:', 'data:'].includes(v));
    if (broad.length && !strictDynamic) issues.push(`${scriptDirective} allows scripts from very broad sources (${broad.join(' ')})`);
  }
  if (!directives['object-src'] && !directives['default-src']) infos.push("object-src is not restricted (recommended: object-src 'none')");
  if (!directives['base-uri']) infos.push("base-uri is not set (recommended: base-uri 'none' or 'self')");
  return { directives, issues, infos };
}

// A header can carry several comma-separated policies; the browser enforces all of them,
// so the result is at least as strict as the best one.
function evaluateCsp(value) {
  const results = String(value).split(',').map((s) => s.trim()).filter(Boolean).map(evaluateCspPolicy);
  results.sort((a, b) => a.issues.length - b.issues.length);
  return results[0] || { directives: {}, issues: ['Empty policy'], infos: [] };
}

function findMetaCsp(html) {
  if (!html) return null;
  const clean = html.replace(/<!--[\s\S]*?-->/g, '');
  for (const tag of clean.match(/<meta\b[^>]*>/gi) || []) {
    if (/http-equiv\s*=\s*["']?\s*content-security-policy\b/i.test(tag)) {
      const m = tag.match(/content\s*=\s*"([^"]*)"/i) || tag.match(/content\s*=\s*'([^']*)'/i);
      if (m) return m[1];
    }
  }
  return null;
}

function analyzeCsp(chain) {
  const base = {
    id: 'csp', name: 'Content-Security-Policy (CSP)', category: 'headers',
    expected: "An enforced policy that restricts script sources, e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    implication: 'CSP limits which scripts the browser may run, so it is the main defence-in-depth against cross-site scripting (XSS).',
    fix: 'Send a Content-Security-Policy header that restricts script sources without unsafe-inline or unsafe-eval.',
    example: `nginx:  add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;`,
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const final = last(chain.hops);
  const enforcing = final.headers['content-security-policy'];
  const reportOnly = final.headers['content-security-policy-report-only'];
  const meta = enforcing ? null : findMetaCsp(final.body);

  if (enforcing) {
    const r = evaluateCsp(enforcing);
    const detected = `Content-Security-Policy: ${String(enforcing).slice(0, 220)}`;
    const notes = [...r.infos];
    if (r.issues.length) {
      return build({
        ...base, status: 'WARN', severity: 'Medium', detected, notes: [...r.issues, ...notes],
        deductions: [ded(5, 'Medium', `CSP is present but weak: ${r.issues[0]}`)],
      });
    }
    return build({ ...base, status: 'PASS', detected, notes });
  }
  if (reportOnly) {
    return build({
      ...base, status: 'WARN', severity: 'Low',
      detected: `Only Content-Security-Policy-Report-Only: ${String(reportOnly).slice(0, 180)}`,
      notes: ['Report-only policies log violations but do not block anything. They are a normal step towards an enforced policy.'],
      deductions: [ded(6, 'Low', 'CSP is report-only, so it is not enforced')],
    });
  }
  if (meta) {
    const r = evaluateCsp(meta);
    return build({
      ...base, status: 'WARN', severity: 'Low',
      detected: `CSP delivered through a <meta> tag: ${meta.slice(0, 180)}`,
      notes: ['A meta CSP only applies from the point where the browser parses the tag, and it cannot use frame-ancestors, report-uri or sandbox. An HTTP header is stronger.', ...r.issues, ...r.infos],
      deductions: [ded(r.issues.length ? 5 : 4, 'Low', 'CSP is only delivered through a <meta> tag, not an HTTP header')],
    });
  }
  const truncated = final.body && final.body.length >= 64 * 1024;
  return build({
    ...base, status: 'FAIL', severity: 'Medium',
    detected: truncated ? 'No CSP header, and no CSP <meta> tag in the first 64 KB of the page' : 'No CSP header and no CSP <meta> tag',
    deductions: [ded(10, 'Medium', 'No Content-Security-Policy')],
  });
}

// ---------------------------------------------------------------- Clickjacking
function analyzeFrame(chain) {
  const base = {
    id: 'frame', name: 'X-Frame-Options / frame-ancestors', category: 'headers',
    expected: "X-Frame-Options: DENY or SAMEORIGIN, or a CSP frame-ancestors directive such as frame-ancestors 'none'",
    implication: 'Without frame protection another site can embed this page invisibly and trick users into clicking (clickjacking).',
    fix: "Send X-Frame-Options or, preferably, a CSP frame-ancestors directive. Either one is enough: they are not penalised twice.",
    example: `nginx:  add_header X-Frame-Options "DENY" always;   # or add frame-ancestors 'none' to your CSP`,
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const h = last(chain.hops).headers;
  // frame-ancestors only counts from an enforced HTTP header (not report-only, not <meta>)
  let ancestors = null;
  if (h['content-security-policy']) {
    for (const policy of String(h['content-security-policy']).split(',')) {
      const d = evaluateCspPolicy(policy).directives['frame-ancestors'];
      if (d) { ancestors = d; break; }
    }
  }
  const xfo = h['x-frame-options'];

  if (ancestors) {
    if (ancestors.includes('*')) {
      return build({
        ...base, status: 'WARN', severity: 'Medium',
        detected: `frame-ancestors ${ancestors.join(' ')}`,
        notes: ['frame-ancestors * lets any site embed this page'],
        deductions: [ded(3, 'Medium', 'frame-ancestors allows every site to embed the page')],
      });
    }
    return build({
      ...base, status: 'PASS', detected: `CSP frame-ancestors ${ancestors.join(' ')}` + (xfo ? `; X-Frame-Options: ${xfo}` : ''),
      notes: xfo ? [] : ['X-Frame-Options is not needed when frame-ancestors is enforced'],
    });
  }
  if (xfo) {
    const values = [...new Set(String(xfo).split(',').map((v) => v.trim().toUpperCase()))];
    if (values.length === 1 && (values[0] === 'DENY' || values[0] === 'SAMEORIGIN')) {
      return build({ ...base, status: 'PASS', detected: `X-Frame-Options: ${xfo}` });
    }
    if (values.length === 1 && values[0].startsWith('ALLOW-FROM')) {
      return build({
        ...base, status: 'WARN', severity: 'Low', detected: `X-Frame-Options: ${xfo}`,
        notes: ['ALLOW-FROM is obsolete and ignored by modern browsers. Use CSP frame-ancestors instead.'],
        deductions: [ded(3, 'Low', 'X-Frame-Options ALLOW-FROM is ignored by modern browsers')],
      });
    }
    return build({
      ...base, status: 'FAIL', severity: 'Medium', detected: `X-Frame-Options: ${xfo}`,
      notes: ['The value is invalid or contradictory, so browsers ignore the header'],
      deductions: [ded(6, 'Medium', 'X-Frame-Options has an invalid value, so it gives no protection')],
    });
  }
  return build({
    ...base, status: 'FAIL', severity: 'Medium',
    detected: 'Neither X-Frame-Options nor an enforced CSP frame-ancestors directive was found on the final response',
    deductions: [ded(6, 'Medium', 'No clickjacking protection')],
  });
}

// ---------------------------------------------------------------- X-Content-Type-Options
function analyzeXcto(chain) {
  const base = {
    id: 'xcto', name: 'X-Content-Type-Options', category: 'headers',
    expected: 'nosniff',
    implication: 'Without nosniff, browsers may guess a file\'s type and run an uploaded file as a script (MIME sniffing).',
    fix: 'Send X-Content-Type-Options: nosniff.',
    example: 'nginx:  add_header X-Content-Type-Options "nosniff" always;',
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const value = last(chain.hops).headers['x-content-type-options'];
  if (!value) {
    return build({ ...base, status: 'FAIL', severity: 'Low', detected: 'Header not present on the final response', deductions: [ded(5, 'Low', 'X-Content-Type-Options is missing')] });
  }
  if (String(value).trim().toLowerCase() !== 'nosniff') {
    return build({ ...base, status: 'FAIL', severity: 'Low', detected: `X-Content-Type-Options: ${value}`, notes: ['Browsers only honour the exact value "nosniff"'], deductions: [ded(5, 'Low', 'X-Content-Type-Options has a value browsers ignore')] });
  }
  return build({ ...base, status: 'PASS', detected: `X-Content-Type-Options: ${value}` });
}

// ---------------------------------------------------------------- Referrer-Policy
const REFERRER_VALUES = ['no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url'];

function analyzeReferrer(chain) {
  const base = {
    id: 'referrer', name: 'Referrer-Policy', category: 'headers',
    expected: 'strict-origin-when-cross-origin (or stricter: same-origin, strict-origin, no-referrer)',
    implication: 'The Referer header can leak full page addresses (which may contain tokens or private paths) to other sites.',
    fix: 'Send an explicit Referrer-Policy header.',
    example: 'nginx:  add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const value = last(chain.hops).headers['referrer-policy'];
  // When several values are listed the browser uses the last one it understands
  const tokens = value ? String(value).split(',').map((t) => t.trim().toLowerCase()).filter((t) => REFERRER_VALUES.includes(t)) : [];
  const effective = last(tokens);
  if (!effective) {
    return build({
      ...base, status: 'WARN', severity: 'Low',
      detected: value ? `Referrer-Policy: ${value} (no recognised value)` : 'Header not present on the final response',
      notes: ['Modern browsers default to strict-origin-when-cross-origin, so the real-world impact of a missing header is small.'],
      deductions: [ded(2, 'Low', 'No explicit Referrer-Policy (browser defaults apply)')],
    });
  }
  const detected = `Referrer-Policy: ${value}`;
  if (effective === 'unsafe-url') {
    return build({ ...base, status: 'FAIL', severity: 'Low', detected, notes: ['unsafe-url sends the full URL, including the query string, to every other site'], deductions: [ded(5, 'Low', 'Referrer-Policy unsafe-url leaks full URLs to other sites')] });
  }
  if (effective === 'no-referrer-when-downgrade') {
    return build({ ...base, status: 'WARN', severity: 'Low', detected, notes: ['This older default still sends full URLs to other HTTPS sites'], deductions: [ded(3, 'Low', 'Referrer-Policy no-referrer-when-downgrade leaks full URLs to other HTTPS sites')] });
  }
  return build({ ...base, status: 'PASS', detected, notes: tokens.length > 1 ? [`Effective value (last recognised): ${effective}`] : [] });
}

// ---------------------------------------------------------------- Permissions-Policy
const SENSITIVE_FEATURES = ['camera', 'microphone', 'geolocation'];

function analyzePermissions(chain) {
  const base = {
    id: 'permissions', name: 'Permissions-Policy', category: 'headers',
    expected: 'A policy that restricts sensitive features, e.g. camera=(), microphone=(), geolocation=()',
    implication: 'The header limits which browser features (camera, microphone, location) the page and its embedded content may use. It is defence in depth: browsers already deny these features to third-party frames by default.',
    fix: 'Send a Permissions-Policy header that disables features the site does not use.',
    example: 'nginx:  add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
  };
  if (!chain.complete) return unknown(base, chainUnfinished(chain));
  const value = last(chain.hops).headers['permissions-policy'];
  if (!value) {
    return build({
      ...base, status: 'WARN', severity: 'Low', detected: 'Header not present on the final response',
      deductions: [ded(2, 'Low', 'No Permissions-Policy header')],
    });
  }
  const open = [];
  const restricted = [];
  for (const item of String(value).split(',')) {
    const [feature, allow = ''] = item.split('=').map((s) => s.trim());
    if (!SENSITIVE_FEATURES.includes(feature.toLowerCase())) continue;
    (allow === '*' ? open : restricted).push(feature.toLowerCase());
  }
  const detected = `Permissions-Policy: ${String(value).slice(0, 200)}`;
  if (open.length) {
    return build({
      ...base, status: 'WARN', severity: 'Low', detected,
      notes: [`Allowed for every origin: ${open.join(', ')}`],
      deductions: [ded(4, 'Low', `Permissions-Policy allows ${open.join(', ')} for every origin`)],
    });
  }
  return build({ ...base, status: 'PASS', detected, notes: restricted.length ? [`Restricted: ${restricted.join(', ')}`] : [] });
}

// ---------------------------------------------------------------- Technology disclosure
const KNOWN_SERVERS = {
  gws: 'Google Web Server: the custom web server software Google runs in front of its own sites. It reveals the hosting stack but no version number, so it gives an attacker almost nothing to work with.',
  nginx: 'nginx web server or reverse proxy.',
  apache: 'Apache HTTP Server.',
  cloudflare: 'Cloudflare\'s network (a CDN / reverse proxy sitting in front of the real server).',
  'microsoft-iis': 'Microsoft IIS web server.',
  amazons3: 'Amazon S3 storage service.',
  envoy: 'Envoy proxy.',
  caddy: 'Caddy web server.',
  openresty: 'OpenResty (nginx with Lua).',
  'github.com': 'GitHub\'s own front-end servers.',
};
const DISCLOSURE_HEADERS = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator'];

function analyzeDisclosure(chain) {
  const base = {
    id: 'disclosure', name: 'Technology disclosure', category: 'disclosure',
    expected: 'No software version numbers in response headers',
    implication: 'Version numbers help an attacker look up known vulnerabilities for that exact release. A product name alone is only low-value reconnaissance.',
    fix: 'Hide version numbers in the server configuration.',
    example: 'nginx: server_tokens off;   Apache: ServerTokens Prod   Express: app.disable("x-powered-by")',
  };
  const headers = last(chain.hops).headers;
  const seen = DISCLOSURE_HEADERS.filter((h) => headers[h]).map((h) => ({ header: h, value: String(headers[h]) }));
  if (!seen.length) {
    if (!chain.complete) return unknown(base, chainUnfinished(chain));
    return build({ ...base, status: 'PASS', detected: 'No server or framework identification headers' });
  }
  const versioned = seen.filter((s) => /\d+\.\d+/.test(s.value) || /\/\d/.test(s.value));
  const notes = seen.map((s) => {
    const token = s.value.split('/')[0].trim().toLowerCase();
    return `${s.header}: ${s.value}. ${KNOWN_SERVERS[token] || 'Unrecognised identifier; it names the software but is not by itself a vulnerability.'}`;
  });
  const detected = seen.map((s) => `${s.header}: ${s.value}`).join('; ');
  if (versioned.length) {
    return build({
      ...base, status: 'WARN', severity: 'Low', detected, notes,
      deductions: [ded(3, 'Low', `Response reveals a software version (${versioned.map((s) => s.value).join(', ')})`)],
    });
  }
  return build({
    ...base, status: 'PASS', severity: 'Info', detected, notes,
    implication: 'The response names the server software but gives no version. That is informational only and usually needs no action.',
  });
}

// ---------------------------------------------------------------- Ports
// What each probed port is normally used for, and how worried to be if it is open to the internet.
const PORT_INFO = {
  21:   { service: 'FTP', use: 'File transfer, unencrypted by default', level: 'risky', severity: 'High', amount: 8, advice: 'Use SFTP or FTPS instead and close port 21, or restrict it to known IP addresses.' },
  22:   { service: 'SSH', use: 'Remote administration', level: 'review', severity: 'Medium', amount: 3, advice: 'Allow SSH only from known IP addresses or through a VPN, and use key-based logins only.' },
  23:   { service: 'Telnet', use: 'Remote login with no encryption', level: 'risky', severity: 'Critical', amount: 10, advice: 'Disable Telnet and use SSH.' },
  80:   { service: 'HTTP', use: 'Public web traffic', level: 'expected' },
  443:  { service: 'HTTPS', use: 'Public encrypted web traffic', level: 'expected' },
  3306: { service: 'MySQL / MariaDB', use: 'Database', level: 'risky', severity: 'High', amount: 10, advice: 'Databases should listen on private networks only. Close this port in the firewall.' },
  3389: { service: 'RDP', use: 'Windows remote desktop', level: 'risky', severity: 'High', amount: 10, advice: 'Do not expose RDP to the internet. Use a VPN or a gateway.' },
  5432: { service: 'PostgreSQL', use: 'Database', level: 'risky', severity: 'High', amount: 10, advice: 'Databases should listen on private networks only. Close this port in the firewall.' },
  6379: { service: 'Redis', use: 'In-memory database / cache', level: 'risky', severity: 'High', amount: 10, advice: 'Redis often has no password. Bind it to localhost or a private network and close this port.' },
  8080: { service: 'HTTP (alternate)', use: 'Alternative web port: proxies, dev servers or admin consoles', level: 'info' },
  8443: { service: 'HTTPS (alternate)', use: 'Alternative secure web port', level: 'info' },
};
const SEVERITY_RANK = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1, None: 0 };

function analyzePorts(results, firstHop) {
  const base = {
    id: 'ports', name: 'Network exposure (open ports)', category: 'exposure',
    expected: 'Only the public web ports (80/443) reachable; databases, remote-access and file-transfer services closed or restricted',
    implication: 'An open port is not a vulnerability by itself. It matters when it exposes a service that should not be public (databases, Telnet, FTP, remote administration).',
    fix: 'Close ports you do not need in the firewall or security group, and restrict administration ports to known IP addresses.',
    example: 'AWS security group: remove the inbound rule for the port, or limit its source to your own IP (x.x.x.x/32).',
  };
  const counts = { open: 0, closed: 0, filtered: 0, error: 0 };
  results.forEach((r) => { counts[r.state] += 1; });
  const summary = `${results.length} ports probed: ${counts.open} open, ${counts.closed} closed (connection refused), ${counts.filtered} no response (filtered/firewalled), ${counts.error} probe errors`;

  const table = results.map((r) => {
    const info = PORT_INFO[r.port] || { service: 'Unknown', use: '', level: 'info' };
    let classification = { open: info.level === 'expected' ? 'expected public service' : info.level === 'info' ? 'review: confirm it is intended' : info.level === 'review' ? 'review: restrict access' : 'should not be public', closed: 'closed', filtered: 'no response', error: 'probe error' }[r.state];
    if (r.state === 'open' && info.level === 'risky') classification = 'should not be public';
    return { port: r.port, service: info.service, use: info.use, state: r.state, classification };
  });

  // The scanner already connected to this host on one port to fetch the page. If that port
  // does not show as open, the probe itself is unreliable (for example outbound traffic is blocked).
  const fetchedPort = Number(firstHop.port) || (firstHop.url.startsWith('https:') ? 443 : 80);
  const probe = results.find((r) => r.port === fetchedPort);
  if (counts.error === results.length || (probe && probe.state !== 'open')) {
    return { ...unknown(base, `The port probes look unreliable (${summary}). The scanner could fetch the page on port ${fetchedPort}, yet that port did not show as open, so the probe results were not used.`), notes: [summary], table };
  }

  const open = results.filter((r) => r.state === 'open');
  const deductions = [];
  const notes = [summary];
  let worst = 'None';
  let status = 'PASS';
  for (const r of open) {
    const info = PORT_INFO[r.port];
    if (!info) continue;
    if (info.level === 'expected') notes.push(`Port ${r.port} (${info.service}) is open: ${info.use}. This is normal for a public website.`);
    else if (info.level === 'info') notes.push(`Port ${r.port} (${info.service}) is open: ${info.use}. Confirm it is intended.`);
    else {
      notes.push(`Port ${r.port} (${info.service}) is open: ${info.use}. ${info.advice}`);
      deductions.push(ded(info.amount, info.severity, `Port ${r.port} (${info.service}) is reachable from the internet`));
      if (SEVERITY_RANK[info.severity] > SEVERITY_RANK[worst]) worst = info.severity;
      status = info.level === 'risky' ? 'FAIL' : (status === 'FAIL' ? 'FAIL' : 'WARN');
    }
  }
  notes.push('Limits: only the 11 listed ports were probed, once, from one location. A closed result does not prove a service is not running elsewhere.');
  return {
    ...build({
      ...base, status, severity: worst, deductions, notes,
      detected: open.length ? `Open: ${open.map((r) => `${r.port}/${(PORT_INFO[r.port] || {}).service || '?'}`).join(', ')}` : 'None of the probed ports is open',
    }),
    table,
  };
}

module.exports = {
  analyzeHttps, analyzeHsts, analyzeCertificate, analyzeCsp, analyzeFrame, analyzeXcto,
  analyzeReferrer, analyzePermissions, analyzeDisclosure, analyzePorts,
  // exported for the unit tests
  parseHsts, evaluateCspPolicy, evaluateCsp, findMetaCsp, SEVERITY_RANK,
};
