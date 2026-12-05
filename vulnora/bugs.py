"""Broken links, missing pages, mixed content and redirect problems."""
from bs4 import BeautifulSoup

from .core import Finding
from .crawler import extract_links

M = "Bug Hunter"


def check(pages, broken, redirects):
    found = []
    for url, source, reason in broken:
        if reason in ("HTTP 404", "HTTP 410") or reason.startswith("HTTP 5"):
            title = "Missing page (404)" if reason == "HTTP 404" else f"Broken link ({reason})"
            found.append(Finding(M, "medium", title, f"Linked from: {source}",
                                 "Fix or remove the link, or restore the page.", url,
                                 evidence=f"Server answered {reason}"))
        else:
            # Bot protection, logins and timeouts do not prove that a link is broken.
            found.append(Finding(M, "info", f"Link could not be verified ({reason})", f"Linked from: {source}",
                                 "Open the link in a browser to check it.", url, confidence="Needs review"))
    for start, end, hops in redirects:
        if start.startswith("https://") and end.startswith("http://"):
            found.append(Finding(M, "high", "Redirect downgrades HTTPS to HTTP", f"Ends at {end}",
                                 "Keep redirects on HTTPS.", start, "A04"))
        elif hops > 1:
            found.append(Finding(M, "low", f"Redirect chain ({hops} hops)", f"Ends at {end}",
                                 "Redirect straight to the final address.", start))
    for page in pages:
        if not page.url.startswith("https://"):
            continue
        for tag, link in extract_links(page)[1]:
            if tag != "a" and link.startswith("http://"):
                active = tag in ("script", "link")
                found.append(Finding(M, "high" if active else "low", "Mixed content", link,
                                     "Load this resource over HTTPS.", page.url, "A04"))
        for node in BeautifulSoup(page.text, "html.parser").find_all(["iframe", "video", "audio", "source"], src=True):
            if node["src"].startswith("http://"):
                found.append(Finding(M, "high" if node.name == "iframe" else "low", "Mixed content",
                                     node["src"], "Load this resource over HTTPS.", page.url, "A04"))
    return found
