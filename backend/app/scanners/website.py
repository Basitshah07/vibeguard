"""Website security scanning (FR-08) — safe, non-destructive checks only.

SSRF guard (SRS 9.4/9.5): the target host must not resolve to private,
loopback, link-local or metadata addresses, unless ALLOW_PRIVATE_SCAN_TARGETS=1
is set (local testing only). No exploitation, no destructive requests — only
GET requests for the page itself and a small list of well-known public files.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, status

from ..config import get_settings
from .common import make_finding

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
EXPOSED_FILES = [
    ("/.env", "Exposed .env file", "critical", "A public /.env file can leak database passwords and API keys."),
    ("/.git/config", "Exposed .git directory", "high", "A public /.git/config means the whole source repository may be downloadable."),
    ("/.aws/credentials", "Exposed AWS credentials file", "critical", "A public credentials file exposes cloud account keys."),
    ("/wp-config.php.bak", "Backup of wp-config.php exposed", "high", "Config backups commonly contain database credentials."),
]
SECURITY_HEADERS = [
    ("strict-transport-security", "Missing HSTS header", "medium",
     "Without HSTS, browsers may still connect over plain HTTP first, allowing downgrade attacks.",
     "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    ("content-security-policy", "Missing Content-Security-Policy header", "medium",
     "CSP is a strong second line of defence against XSS; without it injected markup runs freely.",
     "Define a Content-Security-Policy that only allows scripts/styles from trusted origins."),
    ("x-content-type-options", "Missing X-Content-Type-Options header", "low",
     "Without 'nosniff', browsers may MIME-sniff responses into executable content.",
     "Add 'X-Content-Type-Options: nosniff'."),
    ("x-frame-options", "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)", "low",
     "Without framing protection, the site can be embedded in an attacker's page for clickjacking.",
     "Add 'X-Frame-Options: DENY' or a CSP frame-ancestors directive."),
]


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def validate_scan_url(url: str, allow_private: bool | None = None) -> str:
    """Validate a website/repo URL against the SSRF guard. Returns the URL.

    Raises HTTPException(400) for non-http(s) schemes, blocked hostnames, and
    hosts resolving to private addresses (unless private targets are allowed).
    If DNS resolution fails, the URL is allowed here — the fetch itself will
    fail safely later; we cannot prove it is private.
    """
    if allow_private is None:
        allow_private = get_settings().allow_private_scan_targets
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "URL must be a valid http:// or https:// address")
    host = parsed.hostname.lower()
    if host in BLOCKED_HOSTNAMES and not allow_private:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Scanning local/internal hostnames is not allowed")
    try:
        ip = ipaddress.ip_address(host)
        if _is_private_ip(str(ip)) and not allow_private:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Scanning private/internal IP addresses is not allowed (SSRF protection)")
        return url
    except ValueError:
        pass  # hostname, resolve below
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return url
    for info in infos:
        ip_str = info[4][0]
        if _is_private_ip(ip_str) and not allow_private:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "Target resolves to a private/internal address (SSRF protection)")
    return url


def _tls_info(host: str, port: int = 443) -> tuple[bool, str]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return True, f"TLS {tls.version()}, expires {cert.get('notAfter')}"
    except Exception as exc:  # noqa: BLE001 - report as a finding, never crash
        return False, str(exc)[:200]


def scan_website(url: str) -> tuple[list[dict], list[str]]:
    """Run the safe checks. Returns (findings, coverage_notes)."""
    validate_scan_url(url)
    findings: list[dict] = []
    coverage: list[str] = []
    parsed = urlparse(url)
    allow_private = get_settings().allow_private_scan_targets

    if parsed.scheme != "https":
        findings.append(make_finding(
            title="Site is not served over HTTPS", vuln_type="tls_issue", severity="high",
            confidence="high",
            description="Traffic to this site can be read or modified in transit.",
            remediation="Serve the site over HTTPS with a valid certificate and redirect HTTP to HTTPS.",
            scanner_name="vibeguard-website"))
    else:
        ok, detail = (True, "skipped for private test target") if allow_private else _tls_info(parsed.hostname, parsed.port or 443)
        if not ok:
            findings.append(make_finding(
                title="TLS certificate problem", vuln_type="tls_issue", severity="high",
                confidence="high", description=f"The TLS certificate could not be validated: {detail}",
                remediation="Install a valid, unexpired certificate from a trusted CA.",
                scanner_name="vibeguard-website"))
        coverage.append(f"TLS check: {detail}" if ok else "TLS check failed (see finding)")

    try:
        # trust_env=False: scan traffic must not be routed through ambient
        # proxy env vars (also avoids malformed NO_PROXY entries crashing httpx).
        with httpx.Client(timeout=10.0, follow_redirects=True, trust_env=False,
                          headers={"User-Agent": "VibeGuard/1.0 (safe security check)"}) as client:
            resp = client.get(url)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.text[:20000]

            for header, title, severity, desc, fix in SECURITY_HEADERS:
                if header == "x-frame-options":
                    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
                        findings.append(make_finding(
                            title=title, vuln_type="missing_security_header", severity=severity,
                            confidence="high", description=desc, remediation=fix,
                            scanner_name="vibeguard-website"))
                    continue
                if header not in headers:
                    findings.append(make_finding(
                        title=title, vuln_type="missing_security_header", severity=severity,
                        confidence="high", description=desc, remediation=fix,
                        scanner_name="vibeguard-website"))

            if "server" in headers:
                findings.append(make_finding(
                    title="Server header discloses software information",
                    vuln_type="information_disclosure", severity="low", confidence="high",
                    description=f"The Server header reveals: {headers['server'][:100]}",
                    remediation="Remove or genericise the Server header to avoid fingerprinting.",
                    scanner_name="vibeguard-website"))

            # Cookies
            set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
            for cookie in set_cookies:
                low = cookie.lower()
                name = cookie.split("=", 1)[0]
                missing = [attr for attr, present in
                           (("Secure", "secure" in low), ("HttpOnly", "httponly" in low),
                            ("SameSite", "samesite" in low)) if not present]
                if missing:
                    findings.append(make_finding(
                        title=f"Cookie '{name}' missing security attributes: {', '.join(missing)}",
                        vuln_type="insecure_cookie", severity="medium", confidence="high",
                        description="Cookies without Secure/HttpOnly/SameSite can be stolen or sent cross-site.",
                        remediation="Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.",
                        scanner_name="vibeguard-website"))

            if "index of /" in body.lower() and "<a href" in body.lower():
                findings.append(make_finding(
                    title="Directory listing appears to be enabled",
                    vuln_type="directory_listing", severity="medium", confidence="medium",
                    description="The response looks like an auto-generated directory listing.",
                    remediation="Disable directory listing in the web server configuration.",
                    scanner_name="vibeguard-website"))

            # Exposed public files (safe GETs, only flag on clear signatures)
            for path, title, severity, desc in EXPOSED_FILES:
                try:
                    r = client.get(url.rstrip("/") + path)
                except httpx.HTTPError:
                    continue
                if r.status_code == 200 and len(r.text.strip()) > 0:
                    signature_ok = True
                    if path == "/.env":
                        signature_ok = "=" in r.text and ("KEY" in r.text.upper() or "SECRET" in r.text.upper()
                                                         or "PASSWORD" in r.text.upper() or "DATABASE" in r.text.upper())
                    if path == "/.git/config":
                        signature_ok = "[core]" in r.text or "repositoryformatversion" in r.text
                    if signature_ok:
                        findings.append(make_finding(
                            title=title, vuln_type="exposed_file", severity=severity, confidence="high",
                            description=desc, evidence=f"GET {path} returned HTTP 200",
                            remediation="Block public access to this file in the web server / deployment config, and rotate any secrets inside it.",
                            scanner_name="vibeguard-website"))
            coverage.append("Checked HTTPS/TLS, 4 security headers, cookies, directory listing and 4 known exposed files (safe GET requests only).")
    except httpx.HTTPError as exc:
        findings.append(make_finding(
            title="Website could not be reached", vuln_type="availability", severity="info",
            confidence="high", description=f"The scan could not fetch the site: {str(exc)[:200]}",
            remediation="Check the URL is correct and publicly reachable, then re-run the scan.",
            scanner_name="vibeguard-website"))
        coverage.append("Website fetch failed — only the URL/TLS checks could run.")
    return findings, coverage
