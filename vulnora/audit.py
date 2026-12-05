"""SSL/TLS, HTTPS, security headers and cookie audit."""
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from .core import Finding

M = "Security Audit"
HEADERS = [
    ("Content-Security-Policy", "medium", "Add a CSP, starting in report-only mode."),
    ("X-Content-Type-Options", "low", "Set: X-Content-Type-Options: nosniff"),
    ("Referrer-Policy", "low", "Set: Referrer-Policy: strict-origin-when-cross-origin"),
    ("Permissions-Policy", "info", "Disable browser features you do not use."),
]


def check_tls(url, timeout=10):
    parts = urlsplit(url)
    if parts.scheme != "https":
        return []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((parts.hostname, parts.port or 443), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as exc:
        return [Finding(M, "high", "Invalid TLS certificate", exc.verify_message,
                        "Install a valid certificate with the full chain.", url, "A04")]
    except OSError as exc:
        return [Finding(M, "info", "TLS check could not connect", str(exc),
                        "Check the host and port.", url)]
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    out = [Finding(M, "info", f"TLS version {version}, certificate expires in {days} days",
                   f"Expiry: {cert['notAfter']}", "No action needed if renewal is automatic.", url)]
    if days < 30:
        out.append(Finding(M, "high" if days < 7 else "medium", "Certificate expires soon",
                           f"{days} days left.", "Renew the certificate.", url, "A04"))
    if version in ("TLSv1", "TLSv1.1"):
        out.append(Finding(M, "high", "Outdated TLS version", version,
                           "Enable only TLS 1.2 and 1.3.", url, "A04"))
    return out


def check_https_redirect(client, url):
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.port:
        return []
    try:
        page = client.get(f"http://{parts.hostname}/")
    except requests.RequestException:
        return []
    if page.url.startswith("https://"):
        return []
    return [Finding(M, "medium", "HTTP does not redirect to HTTPS", f"Ended at {page.url}",
                    "Redirect all HTTP traffic to HTTPS (301).", page.url, "A04")]


def check_page(page):
    found = []

    def add(sev, title, detail, fix, owasp="A02"):
        found.append(Finding(M, sev, title, detail, fix, page.url, owasp))

    https = page.url.startswith("https://")
    if not https:
        add("high", "Site is not using HTTPS", "Traffic is unencrypted.",
            "Install a TLS certificate and redirect to HTTPS.", "A04")
    elif "Strict-Transport-Security" not in page.headers:
        add("medium", "Missing Strict-Transport-Security", "HSTS is not set.",
            "Set: Strict-Transport-Security: max-age=31536000", "A04")
    for name, sev, fix in HEADERS:
        if name not in page.headers:
            add(sev, f"Missing {name}", f"{name} header not present in the response.", fix)
    csp = page.headers.get("Content-Security-Policy", "")
    if "X-Frame-Options" not in page.headers and "frame-ancestors" not in csp:
        add("medium", "No clickjacking protection", "The page can be framed by other sites.",
            "Set CSP frame-ancestors 'self' or X-Frame-Options: SAMEORIGIN.")
    for name in ("Server", "X-Powered-By"):
        value = page.headers.get(name, "")
        if re.search(r"\d+\.\d+", value):
            add("low", f"{name} header reveals a version", value, "Hide version numbers.")
    if page.headers.get("Access-Control-Allow-Origin") == "*":
        add("info", "CORS allows any origin", "Fine for public data only.",
            "Restrict to trusted origins if the data is private.")

    for raw in page.set_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = {p.strip().split("=")[0].lower() for p in raw.split(";")[1:]}
        missing = [label for key, label in
                   (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite"))
                   if key not in attrs]
        if missing:
            add("medium" if "Secure" in missing and https else "low",
                f"Cookie '{name}' missing {', '.join(missing)}", "Weak cookie attributes.",
                "Add the missing attributes (HttpOnly may not suit cookies read by JavaScript).")

    soup = BeautifulSoup(page.text, "html.parser")
    for node in soup.find_all("script", src=True):
        host = urlsplit(node["src"]).netloc
        if host and host != urlsplit(page.url).netloc and not node.get("integrity"):
            add("low", "External script without integrity hash", node["src"],
                "Add Subresource Integrity, or self-host the file.", "A08")
    return found
