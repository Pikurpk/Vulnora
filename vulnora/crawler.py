import time
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

from .core import USER_AGENT, same_site

RECHECK = (408, 425, 429, 500, 502, 503, 504)
SKIP_WORDS = ("logout", "signout", "delete", "remove", "unsubscribe")


def extract_links(page):
    soup = BeautifulSoup(page.text, "html.parser")
    links = []
    for tag, attr in (("a", "href"), ("img", "src"), ("script", "src"), ("link", "href")):
        for node in soup.find_all(tag):
            value = node.get(attr)
            if not value or (tag == "link" and "stylesheet" not in (node.get("rel") or [])):
                continue
            url = urldefrag(urljoin(page.url, value.strip()))[0]
            if urlsplit(url).scheme in ("http", "https"):
                links.append((tag, url))
    return soup, links


def load_robots(client, base):
    robots = RobotFileParser()
    try:
        page = client.get(urljoin(base, "/robots.txt"))
        robots.parse(page.text.splitlines() if page.status == 200 else [])
    except requests.RequestException:
        robots.parse([])
    return robots


def fetch(client, url):
    """Try a failing address a second time so a short glitch is not reported as broken."""
    try:
        page = client.get(url)
        if page.status not in RECHECK:
            return page
    except requests.RequestException:
        pass
    time.sleep(min(client.delay * 5, 2))
    return client.get(url)


def crawl(client, start, max_pages=20, max_links=100):
    """Returns (pages, broken, redirects). Only same-host pages are crawled."""
    first = client.get(start)
    if not same_site(urlsplit(start).hostname, urlsplit(first.url).hostname):
        raise requests.RequestException(
            f"The site redirects to another domain ({urlsplit(first.url).hostname}). Verify and scan it directly.")
    host = urlsplit(first.url).netloc
    robots = load_robots(client, first.url)
    pages, broken, redirects = [], [], []
    queue, seen = [(first.url, "start")], {first.url}
    checked = 0
    while queue and checked < max_links:
        url, source = queue.pop(0)
        checked += 1
        try:
            page = first if url == first.url else fetch(client, url)
        except requests.RequestException as exc:
            broken.append((url, source, type(exc).__name__))
            continue
        if page.chain:
            redirects.append((url, page.url, len(page.chain)))
        if page.status >= 400:
            broken.append((url, source, f"HTTP {page.status}"))
        is_html = "html" in page.headers.get("Content-Type", "")
        if not is_html or urlsplit(page.url).netloc != host or len(pages) >= max_pages:
            continue
        if page.status >= 400 and url != first.url:
            pages.append(page)  # keep error pages for leak checks
            continue
        soup, links = extract_links(page)
        pages.append(page)
        for _, link in links:
            if urlsplit(link).netloc == host and not robots.can_fetch(USER_AGENT, link):
                continue
            if link not in seen and not any(w in link.lower() for w in SKIP_WORDS):
                seen.add(link)
                queue.append((link, page.url))
    return pages, broken, redirects
