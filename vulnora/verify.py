"""Proof of domain ownership, required before scanning any public website."""
import hashlib
import hmac
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import requests

from .core import Client, is_local_host
from .dnscheck import query

KEY_FILE = Path(".vulnora-key")
FILE_PATH = "/.well-known/vulnora-verify.txt"


def token_for(host):
    if not KEY_FILE.exists():
        KEY_FILE.write_text(secrets.token_hex(32), encoding="utf-8")
    key = KEY_FILE.read_text(encoding="utf-8").strip().encode()
    return "vulnora-verify=" + hmac.new(key, host.lower().encode(), hashlib.sha256).hexdigest()[:32]


def is_verified(url):
    """Local/private targets are allowed; public ones need a DNS TXT record or a file."""
    parts = urlsplit(url)
    if is_local_host(parts.hostname):
        return True
    token = token_for(parts.hostname)
    if token in (query(f"_vulnora.{parts.hostname}", "TXT") or []):
        return True
    try:
        page = Client(url, delay=0).get(f"{parts.scheme}://{parts.netloc}{FILE_PATH}", read_any=True)
    except requests.RequestException:
        return False
    return (page.status == 200 and urlsplit(page.url).hostname == parts.hostname
            and page.text.strip() == token)


def instructions(url):
    parts = urlsplit(url)
    return {"host": parts.hostname, "token": token_for(parts.hostname),
            "dns_name": f"_vulnora.{parts.hostname}",
            "file_url": f"{parts.scheme}://{parts.netloc}{FILE_PATH}"}
