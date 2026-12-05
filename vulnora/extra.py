"""Exposed files, security.txt, outdated libraries and domain expiry."""
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from .core import Finding

SENSITIVE = [
    ("/.env", re.compile(r"^(?:export )?[A-Z][A-Z0-9_]{2,}=", re.M), "Environment file is public"),
    ("/.git/HEAD", re.compile(r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"), "Git repository is public"),
]
LIBRARIES = [
    ("jQuery", re.compile(r"jquery[-@/.]v?(\d+\.\d+\.\d+)", re.I), lambda v: v < (3, 5, 0)),
    ("Bootstrap", re.compile(r"bootstrap[-@/.]v?(\d+\.\d+\.\d+)", re.I),
     lambda v: v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1)),
    ("AngularJS", re.compile(r"angular(?:js)?[-@/.]v?(1\.\d+\.\d+)", re.I), lambda v: True),
]


def check_files(client, base):
    """Looks for two commonly leaked files. File contents are never stored in the report."""
    found = []
    for path, pattern, title in SENSITIVE:
        try:
            page = client.get(urljoin(base, path), read_any=True)
        except requests.RequestException:
            continue
        if page.status == 200 and "<html" not in page.text[:500].lower() and pattern.search(page.text):
            found.append(Finding("Security Audit", "high", title, "A sensitive file can be downloaded.",
                                 "Block access to it and rotate any exposed secrets.", page.url, "A02",
                                 evidence="HTTP 200 with matching file format (content not saved)"))
    try:
        page = client.get(urljoin(base, "/.well-known/security.txt"), read_any=True)
        if page.status != 200 or "contact:" not in page.text.lower():
            found.append(Finding("Security Audit", "info", "No security.txt",
                                 "Researchers have no published way to report issues.",
                                 "Publish /.well-known/security.txt with a Contact line.", page.url,
                                 evidence=f"HTTP {page.status}, no Contact field"))
    except requests.RequestException:
        pass
    return found


def check_libraries(pages):
    found = []
    for page in pages:
        for node in BeautifulSoup(page.text, "html.parser").find_all("script", src=True):
            for name, pattern, outdated in LIBRARIES:
                m = pattern.search(node["src"])
                if m and outdated(tuple(map(int, m.group(1).split(".")))):
                    found.append(Finding("Vulnerability Scanner", "medium", f"Outdated {name} {m.group(1)}",
                                         "This version is old or no longer supported.",
                                         f"Upgrade {name} to a supported release.", page.url, "A03",
                                         "Likely", f"Script address: {node['src'][:150]}"))
    return found


def check_expiry(domain, now=None):
    url = f"https://rdap.org/domain/{domain}"
    try:
        r = requests.get(url, timeout=10)
        r.raise_for_status()
        date = next(e["eventDate"] for e in r.json()["events"] if e["eventAction"] == "expiration")
        expires = datetime.fromisoformat(date.replace("Z", "+00:00"))
        days = (expires - (now or datetime.now(timezone.utc))).days
    except (requests.RequestException, ValueError, KeyError, TypeError, StopIteration):
        return [Finding("DNS & Domain", "info", "Domain expiry could not be checked",
                        "No usable RDAP data for this domain.", "Check the expiry date at your registrar.",
                        url, confidence="Needs review")]
    severity = "high" if days < 14 else "medium" if days < 45 else "info"
    return [Finding("DNS & Domain", severity, f"Domain expires in {days} days", f"Expiry: {date}",
                    "Enable auto-renewal at your registrar.", url, evidence="RDAP expiration event")]
