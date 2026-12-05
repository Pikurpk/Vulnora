"""Passive indicators of SQLi, XSS, CSRF and misconfiguration. No payloads are sent."""
import re
from urllib.parse import parse_qsl, urlsplit

from bs4 import BeautifulSoup

from .core import Finding

M = "Vulnerability Scanner"
SQL_ERRORS = re.compile(
    r"you have an error in your sql syntax|warning: mysqli?_|unclosed quotation mark|"
    r"pg_query\(\)|sqlite3?\.OperationalError|ORA-\d{5}|SQLSTATE\[", re.I)
DEBUG_TRACES = re.compile(
    r"Traceback \(most recent call last\)|Werkzeug Debugger|Fatal error:.{0,200}on line|"
    r"You're seeing this error because you have <code>DEBUG = True", re.I | re.S)
DOM_SINKS = re.compile(r"(innerHTML\s*=|document\.write\(|\beval\()[^;\n]{0,120}location\.(hash|search|href)")
CSRF_NAMES = re.compile(r"csrf|xsrf|authenticity|requestverificationtoken|^_token$|nonce", re.I)


def check(pages):
    found = []
    for page in pages:
        def add(sev, title, detail, fix, owasp, confidence="Needs review", evidence=""):
            found.append(Finding(M, sev, title, detail, fix, page.url, owasp, confidence, evidence))

        sql, trace = SQL_ERRORS.search(page.text), DEBUG_TRACES.search(page.text)
        if sql:
            add("high", "Database error message exposed (possible SQL injection risk)",
                "The page shows text that looks like a database error.",
                "Use parameterized queries and show a generic error page.", "A05",
                "Likely", f"Matched text: {sql.group(0)[:80]}")
        if trace:
            add("high", "Debug output or stack trace exposed",
                "Internal code details are visible to visitors.",
                "Turn off debug mode in production.", "A10", "Likely",
                f"Matched text: {trace.group(0)[:80]}")

        soup = BeautifulSoup(page.text, "html.parser")
        for script in soup.find_all("script"):
            if DOM_SINKS.search(script.string or ""):
                add("medium", "Possible DOM-based XSS pattern",
                    "A script appears to pass URL data into an HTML or code sink.",
                    "Use textContent, or sanitize the value before use.", "A05")
                break

        for key, value in parse_qsl(urlsplit(page.url).query):
            if len(value) >= 4 and re.search(r"[A-Za-z]", value) and value in page.text:
                add("info", f"URL parameter '{key}' is reflected in the page",
                    "Reflection alone is not a vulnerability. Review how the value is encoded.",
                    "Apply context-aware output encoding.", "A05")

        for form in soup.find_all("form"):
            method = (form.get("method") or "get").lower()
            action = form.get("action") or page.url
            if method == "post":
                names = [i.get("name", "") for i in form.find_all("input", type="hidden")]
                if not any(CSRF_NAMES.search(n) for n in names) and not soup.find(
                        "meta", attrs={"name": re.compile("csrf", re.I)}):
                    add("medium", "POST form without a visible CSRF token",
                        f"Form action: {action}. Protection may exist elsewhere; please verify.",
                        "Add a per-session CSRF token and SameSite cookies.", "A01")
            if form.find("input", type="password"):
                if method == "get":
                    add("high", "Password form uses GET",
                        "Passwords can end up in URLs and logs.", "Use POST over HTTPS.", "A07")
                if page.url.startswith("http://") or action.startswith("http://"):
                    add("high", "Password sent without HTTPS", f"Form action: {action}",
                        "Serve the page and the form action over HTTPS.", "A04", "Confirmed",
                        "Password input found on an HTTP page or form action")

        if re.search(r"<title>\s*Index of /", page.text, re.I):
            add("medium", "Directory listing enabled", "Folder contents are browsable.",
                "Disable auto-indexing on the web server.", "A02")
    return found
