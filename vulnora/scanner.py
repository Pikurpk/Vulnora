import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from . import audit, bugs, dnscheck, extra, owasp, ports, recon, verify, vuln
from .bangla import explain
from .core import SEVERITIES, Client, Finding, normalize_url
from .crawler import crawl

MODULES = {"vuln": "Vulnerability Scanner", "audit": "Security Audit", "bugs": "Bug Hunter",
           "owasp": "OWASP Checker", "dns": "DNS & Domain", "ports": "Port Scanner",
           "subs": "Subdomain Finder", "tech": "Technology Detector"}


def score(summary):
    value = max(0, 100 - 15 * summary["high"] - 7 * summary["medium"] - 2 * summary["low"])
    grade = next(g for limit, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if value >= limit)
    return value, grade


class NotVerified(ValueError):
    pass


def finding_key(f):
    title = re.sub(r"\d+ days", "N days", f["title"])
    return (f["module"], title, f["url"] if f["module"] == "Bug Hunter" else "")


def compare(old, new):
    """What changed since an earlier report of the same target."""
    before = {finding_key(f): f for f in old["findings"]}
    after = {finding_key(f): f for f in new["findings"]}
    return {"previous_time": old["time"],
            "previous_score": old.get("score"),
            "new": [after[k]["title"] for k in after.keys() - before.keys()],
            "resolved": [before[k]["title"] for k in before.keys() - after.keys()]}


def scan(target, modules=tuple(MODULES), max_pages=20, delay=0.2, progress=lambda pct, step: None):
    url = normalize_url(target)
    progress(2, "Verifying ownership")
    if not verify.is_verified(url):
        raise NotVerified("Domain ownership is not verified")
    wanted = set(modules)
    needs_all = "owasp" in wanted
    run = lambda key: needs_all or key in wanted
    findings, records, errors, pages = [], {}, [], []

    progress(5, "Checking TLS certificate")
    if run("audit"):
        findings += audit.check_tls(url)
    if wanted - {"dns", "ports", "subs"}:
        progress(20, "Crawling the website")
        client = Client(url, delay=delay)
        try:
            pages, broken, redirects = crawl(client, url, max_pages=max_pages)
        except requests.RequestException as exc:
            errors.append(f"Could not load the website: {exc}")
        else:
            progress(65, "Analyzing pages")
            if run("vuln"):
                findings += vuln.check(pages) + extra.check_libraries(pages)
            if run("audit"):
                findings += audit.check_https_redirect(client, url)
                findings += extra.check_files(client, pages[0].url)
                for page in pages:
                    findings += audit.check_page(page)
            if run("bugs"):
                findings += bugs.check(pages, broken, redirects)
            if "tech" in wanted:
                findings += recon.technologies(pages)
    progress(85, "Checking DNS and domain")
    if run("dns"):
        records, dns_findings = dnscheck.check(urlsplit(url).hostname)
        findings += dns_findings
        if records.get("NS"):
            findings += extra.check_expiry(dnscheck.find_zone(urlsplit(url).hostname))

    host = urlsplit(url).hostname
    if "ports" in wanted:
        progress(90, "Checking common ports")
        if verify.has_file(url):
            findings += ports.check(host)
        else:
            findings.append(Finding(ports.M, "info", "Port check skipped: file verification needed",
                                    "A DNS record does not show control of the server.",
                                    f"Add the token file at {verify.FILE_PATH} and scan again.", url,
                                    confidence="Needs review"))
    if "subs" in wanted:
        progress(95, "Searching certificate logs")
        findings += recon.subdomains(dnscheck.find_zone(host).removeprefix("www."))

    # Report each site-wide issue once, with a count of affected pages.
    grouped = {}
    for f in findings:
        key = (f.module, f.severity, f.title, f.detail if f.module != "Bug Hunter" else f.url)
        grouped.setdefault(key, [f, set()])[1].add(f.url)
    ordered = sorted(grouped.values(), key=lambda g: SEVERITIES.index(g[0].severity))
    unique = [g[0] for g in ordered]
    summary = {s: sum(f.severity == s for f in unique) for s in SEVERITIES}
    # Unproven findings are listed but do not lower the score.
    proven = [f for f in unique if f.confidence != "Needs review"]
    value, grade = (None, "-") if errors else score({s: sum(f.severity == s for f in proven) for s in SEVERITIES})
    progress(100, "Done")
    return {
        "score": value,
        "grade": grade,
        "target": url,
        "modules": sorted(wanted),
        "max_pages": max_pages,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pages_scanned": len(pages),
        "errors": errors,
        "summary": summary,
        "needs_review": len(unique) - len(proven),
        "findings": [{**g[0].to_dict(), "affected": len(g[1]), "bangla": explain(g[0].title)} for g in ordered],
        "owasp": owasp.summarize(unique) if needs_all and pages else [],
        "dns_records": records,
    }
