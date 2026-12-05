from urllib.parse import urldefrag, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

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


def crawl(client, start, max_pages=20, max_links=100):
    """Returns (pages, broken, redirects). Only same-host pages are crawled."""
    first = client.get(start)
    host = urlsplit(first.url).netloc
    pages, broken, redirects = [], [], []
    queue, seen = [(first.url, "start")], {first.url}
    checked = 0
    while queue and checked < max_links:
        url, source = queue.pop(0)
        checked += 1
        try:
            page = first if url == first.url else client.get(url)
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
            if link not in seen and not any(w in link.lower() for w in SKIP_WORDS):
                seen.add(link)
                queue.append((link, page.url))
    return pages, broken, redirects
