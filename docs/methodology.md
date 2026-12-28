# Assessment Methodology

## Objective
Provide an educational, low-impact first-pass review of a web application's externally observable security configuration.

## Authorization and scope
1. Obtain written permission and define exact hostnames, IP ranges, ports, and testing windows.
2. Use a dedicated lab whenever possible.
3. Do not assess third-party systems without explicit authorization.
4. Stop if the service becomes unstable or the scope is unclear.

## Workflow
1. Validate the target URL and require an explicit authorization confirmation flag.
2. Request the target page using a standard HTTP GET with a short timeout.
3. Review response status, redirects, server banner, common security headers, and cookies.
4. For HTTPS, establish a certificate-validated TLS connection and record negotiated protocol and certificate metadata.
5. Request robots.txt and the well-known security.txt location.
6. If specifically enabled, run Nmap TCP connect discovery, WhatWeb, or Nikto.
7. Export findings to JSON, Markdown, and HTML for review.

## Severity interpretation
- Critical: reserved for a verified critical issue; this toolkit does not currently assign this rating automatically.
- High: potentially significant configuration weakness requiring prompt review.
- Medium: meaningful defense-in-depth weakness.
- Low: hardening recommendation.
- Info: observation or item requiring human interpretation.

Severity is indicative, not a formal risk score. Consider exploitability, exposure, business impact, compensating controls, and asset criticality.

## Known limitations
- No authenticated testing, source-code review, JavaScript analysis, API schema testing, or business-logic testing.
- Header absence does not automatically mean a vulnerability exists.
- Cookie handling in automated clients may not represent every browser behavior.
- TLS checks reflect the negotiated connection from the assessment host.
- External tool output is captured for analyst review and is not automatically interpreted as a confirmed vulnerability.
