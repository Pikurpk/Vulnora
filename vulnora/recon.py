"""Subdomain inventory from certificate transparency logs, and technology detection."""
import re

import requests

from .core import Finding

SIGNS = [
    ("WordPress", r"/wp-content/|/wp-includes/"), ("Laravel", r"laravel_session"),
    ("PHP", r"PHPSESSID|x-powered-by: php"), ("ASP.NET", r"asp\.net"), ("Django", r"csrfmiddlewaretoken"),
    ("Next.js", r"/_next/static/"), ("React", r"react(?:-dom)?[.@-][\w.]*js|data-reactroot"),
    ("jQuery", r"jquery[\w.@/-]*\.js"), ("Bootstrap", r"bootstrap[\w.@/-]*\.(?:css|js)"),
    ("Cloudflare", r"server: cloudflare|cf-ray:"), ("nginx", r"server: nginx"), ("Apache", r"server: apache"),
    ("LiteSpeed", r"server: litespeed"), ("Google Analytics", r"googletagmanager\.com|google-analytics\.com"),
]


def subdomains(zone):
    m = "Subdomain Finder"
    url = "https://crt.sh/"
    try:
        r = requests.get(url, params={"q": f"%.{zone}", "output": "json"}, timeout=30)
        r.raise_for_status()
        names = {n.strip().lower().removeprefix("*.") for row in r.json() for n in row["name_value"].split("\n")}
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return [Finding(m, "info", "Subdomain lookup unavailable", "crt.sh did not return data.",
                        "Try again later.", url, confidence="Needs review")]
    names = sorted(n for n in names if n.endswith("." + zone) and "@" not in n)
    if not names:
        return [Finding(m, "info", "No subdomains in certificate logs", zone, "No action needed.", url)]
    shown = ", ".join(names[:100]) + (f" and {len(names) - 100} more" if len(names) > 100 else "")
    return [Finding(m, "info", f"{len(names)} subdomain(s) found in certificate logs", shown,
                    "Remove unused DNS records and keep test or admin hosts protected.", url,
                    confidence="Likely", evidence="Public certificate transparency data; hosts may be offline")]


def technologies(pages):
    if not pages:
        return []
    page = pages[0]
    headers = "\n".join(f"{k}: {v}" for k, v in page.headers.items())
    text = "\n".join([headers, *page.set_cookies, *(p.text for p in pages)])
    names = [name for name, pattern in SIGNS if re.search(pattern, text, re.I)]
    return [Finding("Technology Detector", "info",
                    f"Detected: {', '.join(names)}" if names else "No known technology detected",
                    "Based on headers, cookies and page source.",
                    "Keep every detected component updated.", page.url, confidence="Likely")]
