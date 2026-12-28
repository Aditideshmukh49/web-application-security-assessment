#!/usr/bin/env python3
"""Low-impact web application security assessment toolkit.

Only use against systems you own or are explicitly authorized to assess.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse, urljoin

import requests

TIMEOUT = 8
USER_AGENT = "WebAssess-Portfolio/1.0 (authorized defensive assessment)"
SECURITY_HEADERS = {
    "Content-Security-Policy": ("High", "Define a restrictive Content-Security-Policy appropriate to the application."),
    "Strict-Transport-Security": ("Medium", "Enable HSTS on HTTPS after confirming all subdomains support HTTPS."),
    "X-Content-Type-Options": ("Low", "Set X-Content-Type-Options: nosniff."),
    "X-Frame-Options": ("Medium", "Set frame-ancestors in CSP; use X-Frame-Options for legacy browser support."),
    "Referrer-Policy": ("Low", "Set a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin."),
    "Permissions-Policy": ("Low", "Explicitly disable browser features the application does not need."),
}


def add_finding(findings, title, severity, evidence, remediation):
    findings.append({"title": title, "severity": severity, "evidence": str(evidence)[:1000], "remediation": remediation})


def validate_url(value):
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must include http:// or https:// and a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not accepted.")
    return parsed


def request(session, url):
    return session.get(url, timeout=TIMEOUT, allow_redirects=True, headers={"User-Agent": USER_AGENT})


def check_http(url, findings, session):
    result = {"requested_url": url}
    try:
        response = request(session, url)
        result.update({
            "status_code": response.status_code,
            "final_url": response.url,
            "redirect_count": len(response.history),
            "server_header": response.headers.get("Server"),
            "headers": dict(response.headers),
        })
        if response.url.startswith("http://") and url.startswith("https://"):
            add_finding(findings, "HTTPS redirect not retained", "Medium",
                        f"Final URL is {response.url}", "Ensure the entire application remains on HTTPS.")
        if response.status_code >= 500:
            add_finding(findings, "Server error response", "Info", response.status_code,
                        "Review server logs and error handling; avoid exposing internal details.")
        server = response.headers.get("Server")
        if server:
            add_finding(findings, "Server banner disclosed", "Info", server,
                        "Consider minimizing version and platform details in response headers.")
        for header, (severity, fix) in SECURITY_HEADERS.items():
            if header not in response.headers:
                add_finding(findings, f"Missing security header: {header}", severity,
                            f"{header} was not present in the response.", fix)
        if url.startswith("https://") and "Strict-Transport-Security" not in response.headers:
            pass
        for cookie in response.cookies:
            raw = cookie._rest or {}
            if url.startswith("https://") and not cookie.secure:
                add_finding(findings, f"Cookie missing Secure: {cookie.name}", "Medium",
                            "Cookie was set without the Secure attribute.", "Set Secure on cookies served over HTTPS.")
            if not raw.get("httponly", False):
                add_finding(findings, f"Cookie missing HttpOnly: {cookie.name}", "Low",
                            "Cookie was set without HttpOnly.", "Set HttpOnly unless client-side access is explicitly required.")
            if not raw.get("samesite"):
                add_finding(findings, f"Cookie missing SameSite: {cookie.name}", "Low",
                            "SameSite attribute was not observed.", "Set an appropriate SameSite=Lax or Strict policy.")
    except requests.RequestException as exc:
        result["error"] = str(exc)
        add_finding(findings, "HTTP assessment failed", "Info", exc,
                    "Confirm the target is reachable and the assessment machine is permitted to connect.")
    return result


def check_tls(url, findings):
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"skipped": "Target URL does not use HTTPS."}
    host = parsed.hostname
    port = parsed.port or 443
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                cert = conn.getpeercert()
                result = {
                    "hostname": host,
                    "port": port,
                    "tls_version": conn.version(),
                    "cipher": conn.cipher()[0] if conn.cipher() else None,
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                }
                add_finding(findings, "TLS certificate details collected", "Info",
                            f"Negotiated {result['tls_version']} with {result['cipher']}.",
                            "Review certificate lifecycle and supported TLS configuration regularly.")
                return result
    except (OSError, ssl.SSLError) as exc:
        add_finding(findings, "TLS connection or certificate validation failed", "High", exc,
                    "Use a valid certificate for the hostname and review TLS configuration.")
        return {"error": str(exc)}


def check_discovery(url, findings, session):
    base = url.rstrip("/") + "/"
    output = {}
    for path in ("robots.txt", ".well-known/security.txt"):
        target = urljoin(base, path)
        try:
            response = session.get(target, timeout=TIMEOUT, allow_redirects=True,
                                   headers={"User-Agent": USER_AGENT})
            output[path] = {"status_code": response.status_code, "url": response.url,
                            "content_preview": response.text[:1500] if response.ok else ""}
        except requests.RequestException as exc:
            output[path] = {"error": str(exc)}
    return output


def run_optional_tool(name, command, findings):
    executable = shutil.which(name)
    if not executable:
        return {"available": False, "message": f"{name} is not installed."}
    try:
        completed = subprocess.run(command(executable), capture_output=True, text=True,
                                   timeout=180, check=False)
        output = (completed.stdout + "\n" + completed.stderr).strip()
        return {"available": True, "return_code": completed.returncode, "output": output[:12000]}
    except (subprocess.TimeoutExpired, OSError) as exc:
        add_finding(findings, f"{name} execution issue", "Info", exc,
                    "Check the optional tool installation and run it manually within the approved scope.")
        return {"available": True, "error": str(exc)}


def severity_counts(findings):
    levels = ("Critical", "High", "Medium", "Low", "Info")
    return {level: sum(1 for f in findings if f["severity"] == level) for level in levels}


def markdown_report(data):
    lines = ["# Web Application Security Assessment", "",
             f"- Target: {data['target']}", f"- Date (UTC): {data['timestamp_utc']}",
             "- Scope: Low-impact checks; optional tools only when explicitly enabled.", "",
             "## Summary", "", "| Severity | Count |", "|---|---:|"]
    lines += [f"| {k} | {v} |" for k, v in data["summary"].items()]
    lines += ["", "## Findings", ""]
    if not data["findings"]:
        lines.append("No findings were recorded by the enabled checks.")
    for item in data["findings"]:
        lines += [f"### [{item['severity']}] {item['title']}", "",
                  f"**Evidence:** {item['evidence']}", "",
                  f"**Remediation:** {item['remediation']}", ""]
    lines += ["## Technical details", "", "```json",
              json.dumps(data["checks"], indent=2), "```", "",
              "> Automated results require manual validation. Absence of a finding does not prove security."]
    return "\n".join(lines) + "\n"


def html_report(data):
    rows = []
    for f in data["findings"]:
        rows.append("<tr><td>" + html.escape(f["severity"]) + "</td><td>" +
                    html.escape(f["title"]) + "</td><td>" + html.escape(f["evidence"]) +
                    "</td><td>" + html.escape(f["remediation"]) + "</td></tr>")
    summary = "".join(f"<li>{html.escape(k)}: {v}</li>" for k, v in data["summary"].items())
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
            "content='width=device-width,initial-scale=1'><title>Web Assessment Report</title>"
            "<style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.6rem;text-align:left}"
            "th{background:#eee}code,pre{overflow-wrap:anywhere}</style></head><body>"
            "<h1>Web Application Security Assessment</h1><p>Target: " + html.escape(data["target"]) +
            "</p><p>UTC: " + html.escape(data["timestamp_utc"]) + "</p><h2>Summary</h2><ul>" +
            summary + "</ul><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Finding</th>"
            "<th>Evidence</th><th>Remediation</th></tr></thead><tbody>" + "".join(rows) +
            "</tbody></table><h2>Technical details</h2><pre>" +
            html.escape(json.dumps(data["checks"], indent=2)) +
            "</pre><p>Automated results require manual validation.</p></body></html>")


def main():
    parser = argparse.ArgumentParser(description="Low-impact authorized web security assessment.")
    parser.add_argument("--url", required=True, help="Full target URL, e.g. https://your-lab.local")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="Confirm you own the target or have explicit permission.")
    parser.add_argument("--output", default="reports", help="Directory for generated reports.")
    parser.add_argument("--nmap", action="store_true", help="Run optional conservative Nmap TCP connect scan.")
    parser.add_argument("--whatweb", action="store_true", help="Run optional WhatWeb fingerprinting.")
    parser.add_argument("--nikto", action="store_true", help="Run optional Nikto checks; may send many requests.")
    args = parser.parse_args()

    if not args.confirm_authorized:
        parser.error("Safety gate: pass --confirm-authorized only for an owned or explicitly authorized target.")
    try:
        validate_url(args.url)
    except ValueError as exc:
        parser.error(str(exc))

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    findings = []
    checks = {}
    checks["http"] = check_http(args.url, findings, session)
    checks["tls"] = check_tls(args.url, findings)
    checks["discovery"] = check_discovery(args.url, findings, session)

    host = urlparse(args.url).hostname
    if args.nmap:
        checks["nmap"] = run_optional_tool("nmap",
            lambda exe: [exe, "-sT", "-T2", "-F", "--host-timeout", "90s", host], findings)
    if args.whatweb:
        checks["whatweb"] = run_optional_tool("whatweb",
            lambda exe: [exe, "--color=never", "--log-brief=-", args.url], findings)
    if args.nikto:
        checks["nikto"] = run_optional_tool("nikto",
            lambda exe: [exe, "-host", args.url, "-nointeractive", "-maxtime", "2m"], findings)

    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    data = {"project": "WebAssess", "target": args.url,
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "summary": severity_counts(findings), "findings": findings, "checks": checks}
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": out / f"assessment_{timestamp}.json",
        "markdown": out / f"assessment_{timestamp}.md",
        "html": out / f"assessment_{timestamp}.html",
    }
    paths["json"].write_text(json.dumps(data, indent=2), encoding="utf-8")
    paths["markdown"].write_text(markdown_report(data), encoding="utf-8")
    paths["html"].write_text(html_report(data), encoding="utf-8")
    print("Assessment completed. Review results and manually validate each finding.")
    for kind, path in paths.items():
        print(f"{kind.upper()} report: {path}")
    print("Summary:", json.dumps(data["summary"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
