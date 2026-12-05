from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from . import audit, bugs, dnscheck, owasp, vuln
from .core import SEVERITIES, Client, Finding, normalize_url
from .crawler import crawl

MODULES = {"vuln": "Vulnerability Scanner", "audit": "Security Audit", "bugs": "Bug Hunter",
           "owasp": "OWASP Checker", "dns": "DNS & Domain"}


def scan(target, modules=tuple(MODULES), max_pages=20, delay=0.2):
    url = normalize_url(target)
    wanted = set(modules)
    needs_all = "owasp" in wanted
    run = lambda key: needs_all or key in wanted
    findings, records, errors, pages = [], {}, [], []

    if run("audit"):
        findings += audit.check_tls(url)
    if wanted - {"dns"}:
        client = Client(url, delay=delay)
        try:
            pages, broken, redirects = crawl(client, url, max_pages=max_pages)
        except requests.RequestException as exc:
            errors.append(f"Could not load the website: {exc}")
        else:
            if run("vuln"):
                findings += vuln.check(pages)
            if run("audit"):
                findings += audit.check_https_redirect(client, url)
                for page in pages:
                    findings += audit.check_page(page)
            if run("bugs"):
                findings += bugs.check(pages, broken, redirects)
    if run("dns"):
        records, dns_findings = dnscheck.check(urlsplit(url).hostname)
        findings += dns_findings

    # Report each site-wide issue once, with a count of affected pages.
    grouped = {}
    for f in findings:
        key = (f.module, f.severity, f.title, f.detail if f.module != "Bug Hunter" else f.url)
        grouped.setdefault(key, [f, set()])[1].add(f.url)
    ordered = sorted(grouped.values(), key=lambda g: SEVERITIES.index(g[0].severity))
    unique = [g[0] for g in ordered]
    return {
        "target": url,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pages_scanned": len(pages),
        "errors": errors,
        "summary": {s: sum(f.severity == s for f in unique) for s in SEVERITIES},
        "findings": [{**g[0].to_dict(), "affected": len(g[1])} for g in ordered],
        "owasp": owasp.summarize(unique) if needs_all and pages else [],
        "dns_records": records,
    }
