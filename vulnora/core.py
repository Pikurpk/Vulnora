import ipaddress
import socket
import time
from dataclasses import asdict, dataclass
from urllib.parse import urljoin, urlsplit

import requests

SEVERITIES = ["high", "medium", "low", "info"]
USER_AGENT = "Vulnora/2.0 (authorized security check)"
MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Finding:
    module: str
    severity: str
    title: str
    detail: str
    fix: str
    url: str
    owasp: str = ""
    confidence: str = "Confirmed"
    evidence: str = ""

    def to_dict(self):
        return asdict(self)


def normalize_url(target):
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Enter a valid http/https website address")
    return target


def is_private_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return False
    return any(not ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)


def is_local_host(host):
    """True only if every address of the host is non-public."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return False
    return all(not ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)


def same_site(a, b):
    return (a or "").lower().removeprefix("www.") == (b or "").lower().removeprefix("www.")


@dataclass
class Page:
    url: str
    status: int
    headers: object
    text: str
    chain: list
    set_cookies: list


class Client:
    """Small rate-limited GET client. Redirects are followed manually so each hop is checked."""

    def __init__(self, target, delay=0.2, timeout=10):
        self.delay = delay
        self.timeout = timeout
        # A public target must not be able to bounce the scanner into a private network.
        self.allow_private = is_local_host(urlsplit(target).hostname)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def get(self, url, max_redirects=8, read_any=False):
        chain, cookies = [], []
        for _ in range(max_redirects + 1):
            if not self.allow_private and is_private_host(urlsplit(url).hostname):
                raise requests.RequestException("Blocked: link points to a private address")
            time.sleep(self.delay)
            with self.session.get(url, timeout=self.timeout, allow_redirects=False, stream=True) as r:
                cookies += r.raw.headers.getlist("Set-Cookie")
                location = r.headers.get("Location")
                if r.is_redirect and location:
                    chain.append((url, r.status_code))
                    url = urljoin(url, location)
                    if urlsplit(url).scheme not in ("http", "https"):
                        raise requests.RequestException("Redirect to unsupported scheme")
                    continue
                body = b""
                if read_any or "text" in r.headers.get("Content-Type", ""):
                    for chunk in r.iter_content(65536):
                        body += chunk
                        if len(body) >= MAX_BYTES:
                            break
                text = body.decode(r.encoding or "utf-8", errors="replace")
                return Page(url, r.status_code, r.headers, text, chain, cookies)
        raise requests.TooManyRedirects("Too many redirects (possible loop)")
