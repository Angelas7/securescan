# SecureScan scoring methodology (version 2.0)

The score answers one question: **how much of the security posture that this scanner can observe from outside is in good shape?**
It is not a verdict on a website's overall security, and it never contains special cases for any website or domain.

**Rule:** start at 100, subtract documented deductions, show every deduction. Higher is better.

## 1. Evidence rules

| Result | Meaning | Effect on score |
|---|---|---|
| PASS | Observed and correctly configured | none |
| WARN | Observed, but weak, partial or low impact | small deduction |
| FAIL | Observed to be missing or wrong | larger deduction |
| UNKNOWN | Could not be evaluated (redirect chain unfinished, no HTTPS to inspect, unreliable port probe, certificate unreadable) | **none**, and listed under "Not scored" |

A header is only reported missing if the scanner reached the final response and did not find it there.
Headers are judged on the **final** response (the page a browser displays). HSTS is also accepted from earlier HTTPS responses, as browsers do.

## 2. Categories and weights

A category can never lose more than its weight, so related findings cannot be counted again and again.

| Category | Weight | What is in it |
|---|---:|---|
| HTTPS and transport security | 25 | HTTPS in use (15), HSTS (10) |
| TLS certificate | 20 | trust and host name (up to 20), expiry (up to 20), capped at 20 together |
| HTTP security headers | 30 | CSP (10), framing protection (6), nosniff (5), Referrer-Policy (5), Permissions-Policy (4) |
| Network exposure | 20 | risky ports that are open |
| Information disclosure | 5 | software version numbers in headers |
| **Total** | **100** | |

### Why these weights differ from the suggested starting weights
* **HSTS moved from headers to transport (20 to 25).** HSTS is what makes HTTPS enforceable, so it belongs with the HTTPS check.
* **Information disclosure lowered from 10 to 5.** A version number helps an attacker but is not a vulnerability. A product name alone costs nothing.
* **Certificate (20), headers (30) and exposure (20) kept.** An invalid or expired certificate makes browsers block the site, so it justifies a full 20. Headers are many separate controls, so 30 is spread across five of them. Exposed databases or Telnet are serious, so exposure keeps 20.

These are judgement calls, not an industry standard. They are written down so they can be challenged.

## 3. Every deduction

| Check | Finding | Severity | Points |
|---|---|---|---:|
| HTTPS in use | Final page is plain HTTP | Critical | 15 |
| | Redirect goes from HTTPS down to HTTP | High | 5 |
| HSTS | Missing, no valid max-age, or max-age=0 | Medium | 8 |
| | max-age under 6 months (15,768,000 s) | Low | 4 |
| | includeSubDomains / preload absent | note only | 0 |
| Certificate trust | Self-signed, wrong host name, not yet valid, other failure | Critical | 20 |
| | Chain incomplete (missing intermediate) | Medium | 8 |
| Certificate expiry | Expired | Critical | 20 |
| | Expires within 14 days | Medium | 4 |
| CSP | None (header or meta) | Medium | 10 |
| | Report-only | Low | 6 |
| | Present but weak (unsafe-inline without nonce/hash, unsafe-eval, `*`/`https:`/`http:`/`data:` script sources, no script control) | Medium | 5 |
| | Only in a `<meta>` tag | Low | 4 (5 if also weak) |
| Framing | No X-Frame-Options and no enforced frame-ancestors | Medium | 6 |
| | Invalid or contradictory X-Frame-Options | Medium | 6 |
| | ALLOW-FROM (obsolete) or frame-ancestors * | Low / Medium | 3 |
| X-Content-Type-Options | Missing or not `nosniff` | Low | 5 |
| Referrer-Policy | Missing (browsers default to a safe value) | Low | 2 |
| | no-referrer-when-downgrade | Low | 3 |
| | unsafe-url | Low | 5 |
| Permissions-Policy | Missing | Low | 2 |
| | Camera/microphone/geolocation allowed for every origin | Low | 4 |
| Open ports | Telnet (23) | Critical | 10 |
| | FTP (21) | High | 8 |
| | MySQL 3306, PostgreSQL 5432, Redis 6379, RDP 3389 | High | 10 each |
| | SSH (22) | Medium | 3 |
| | 80, 443, 8080, 8443 | expected / informational | 0 |
| Disclosure | Version number in Server / X-Powered-By etc. | Low | 3 |
| | Product name only (e.g. `gws`, `nginx`) | Info | 0 |

Within one check only the worst applicable finding is charged (for example CSP is either missing, report-only, weak or meta-only, not several at once). X-Frame-Options and frame-ancestors are one check, so equivalent protections are never charged twice.

## 4. Risk levels

| Score | Level |
|---|---|
| 85 - 100 | Low |
| 60 - 84 | Moderate |
| 35 - 59 | High |
| 0 - 34 | Critical |

**Critical-finding rule:** if any check FAILs with severity Critical (plain HTTP, untrusted or expired certificate, Telnet exposed), the level is at least High, whatever the number says. The report states when this rule changed the level.

### Why the bands differ from the suggested 90 / 70 / 40
The bands were chosen by working through example sites **before** scanning real ones:
* Valid HTTPS and certificate but none of the hardening headers: 100 - 33 = **67**. That is a hardening gap, not a High risk, so it must land in Moderate. With a 70 line it would have been High.
* Plain HTTP with no headers: 100 - 15 - 20 = about 60. The Critical-finding rule makes it High.
* Plain HTTP plus an exposed database and FTP, no headers: about 30, which is Critical.

## 5. What changed from version 1

| | Version 1 | Version 2 |
|---|---|---|
| Response judged | First response, even if it was a redirect | Final response, full redirect chain recorded |
| Header checks | Present / absent | Value is evaluated (strength, weakness, alternatives) |
| Weights | Every failed check 8 points, any failure | Weighted by security impact, with category caps |
| Meaning of the number | Risk points shown as "x/100" (higher = worse) | Security score (higher = better) |
| Could not check | Counted as failed | UNKNOWN, not scored |
| Ports | open / not open | open, closed, filtered, error; services explained |
| Explanation | None | Every deduction listed, arithmetic shown |

## 6. Known limits
See "Limitations of this scan" in every report. The most important: one request from one location, 11 ports, no TLS protocol or cipher testing, no application-level vulnerability testing, and a host's purpose (API versus website) is not known to the scanner.
