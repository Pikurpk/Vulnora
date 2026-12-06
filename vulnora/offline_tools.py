"""Tools that analyse text you paste or a file you pick. They never contact any website
and nothing is saved, so no ownership verification is needed."""
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import string
from datetime import datetime, timezone
from email import utils as mailutils
from email.parser import HeaderParser
from urllib.parse import parse_qsl, urlsplit

from requests.structures import CaseInsensitiveDict

from . import audit
from .core import Page


def finding(severity, title, detail, fix=""):
    return {"severity": severity, "title": title, "detail": detail, "fix": fix}


def result(verdict, tone, facts, findings, note=""):
    return {"verdict": verdict, "tone": tone, "facts": facts, "findings": findings, "note": note}


def tone_for(findings, bad=("high",), warn=("medium",)):
    sev = {f["severity"] for f in findings}
    return "bad" if sev & set(bad) else "warn" if sev & set(warn) else "good"


# ---------------------------------------------------------------- password

COMMON = set("""password 123456 123456789 12345678 1234567 12345 1234567890 qwerty qwerty123 abc123 password1
111111 000000 123123 654321 iloveyou admin welcome letmein monkey dragon football baseball sunshine princess
login passw0rd master hello freedom whatever qazwsx trustno1 1q2w3e4r zaq12wsx superman shadow michael jesus
ninja mustang access flower starwars cheese computer internet bangladesh dhaka allah bismillah mobile
asdfgh asdfghjkl zxcvbnm lucifer pass root toor test guest changeme default secret""".split())
ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def humanize(seconds):
    if seconds < 1:
        return "instantly"
    for limit, unit in ((60, "seconds"), (3600, "minutes"), (86400, "hours"), (86400 * 365, "days"),
                        (86400 * 365 * 100, "years")):
        if seconds < limit:
            div = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400, "years": 86400 * 365}[unit]
            return f"about {max(1, round(seconds / div))} {unit}"
    return "centuries or more"


def has_run(text, size=3):
    """Keyboard rows or alphabet/number runs such as abc, 123, qwe, in either direction."""
    t = text.lower()
    seqs = ROWS + [string.ascii_lowercase]
    for seq in seqs:
        for s in (seq, seq[::-1]):
            if any(s[i:i + size] in t for i in range(len(s) - size + 1)):
                return True
    return False


def password_check(pw):
    if not pw:
        return result("Enter a password to check.", "warn", [], [])
    pool = sum(n for ok, n in ((re.search(r"[a-z]", pw), 26), (re.search(r"[A-Z]", pw), 26),
                               (re.search(r"\d", pw), 10), (re.search(r"[^A-Za-z0-9]", pw), 33)) if ok)
    issues, penalty = [], 0
    low = pw.lower()
    base = re.sub(r"[\d\W_]+$", "", low) or low
    if low in COMMON or base in COMMON:
        issues.append(finding("high", "Very common password", "Attackers try passwords like this first.",
                              "Choose something unique that is not a known word."))
        penalty = len(pw)
    if len(pw) < 12:
        issues.append(finding("medium" if len(pw) >= 8 else "high", f"Only {len(pw)} characters",
                              "Length matters more than symbols.", "Use at least 12 characters, 16 or more is better."))
    if re.search(r"(.)\1{2,}", pw):
        penalty += 3
        issues.append(finding("low", "Repeated characters", "Patterns like aaa are easy to guess.", "Avoid repeats."))
    if has_run(pw):
        penalty += 4
        issues.append(finding("low", "Keyboard or alphabet sequence", "Runs such as qwe, abc or 123 are guessed early.",
                              "Break up sequences."))
    if re.search(r"(19|20)\d\d", pw):
        penalty += 2
        issues.append(finding("low", "Contains a year", "Birth years and current years are common guesses.",
                              "Use random characters instead."))
    if not (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw) and re.search(r"\d", pw)):
        issues.append(finding("info", "Limited character mix", "Mixing upper, lower and digits widens the search.",
                              "A long passphrase of random words also works well."))
    bits = 0 if penalty >= len(pw) else max(0, (len(pw) - penalty)) * math.log2(max(pool, 2))
    verdict, tone = (("Very weak", "bad") if bits < 28 else ("Weak", "bad") if bits < 40 else
                     ("Fair", "warn") if bits < 60 else ("Strong", "good") if bits < 80 else ("Very strong", "good"))
    facts = [("Length", str(len(pw))), ("Estimated strength", f"{bits:.0f} bits"),
             ("Offline cracking time", humanize(2 ** bits / 2 / 1e10) if bits else "instantly")]
    return result(verdict, tone, facts, issues,
                  "Estimate assumes 10 billion guesses per second against a fast hash. It is a rough guide, not a guarantee. "
                  "The password is checked on this computer and is not stored.")


def generate_password(length=18):
    length = min(max(length, 12), 64)
    sets = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+?"]
    chars = [secrets.choice(s) for s in sets]
    pool = "".join(sets)
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# -------------------------------------------------------------------- hash

ALGOS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def hash_stream(chunks, expected=""):
    hashes = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256", "sha512")}
    size = 0
    for chunk in chunks:
        size += len(chunk)
        for h in hashes.values():
            h.update(chunk)
    digests = {name: h.hexdigest() for name, h in hashes.items()}
    facts = [("Size", f"{size:,} bytes")] + [(name.upper(), digest) for name, digest in digests.items()]
    findings, expected = [], expected.strip().lower().replace(" ", "")
    verdict, tone = "Hashes calculated", "good"
    if expected:
        algo = ALGOS.get(len(expected))
        if not algo or not re.fullmatch(r"[0-9a-f]+", expected):
            verdict, tone = "Expected hash not recognised", "warn"
            findings.append(finding("medium", "Unusual hash format", "Expected 32, 40, 64 or 128 hex characters.",
                                    "Copy the full hash from the publisher."))
        elif hmac.compare_digest(digests[algo], expected):
            verdict = f"Match: the file equals the published {algo.upper()}"
            if algo in ("md5", "sha1"):
                findings.append(finding("low", f"{algo.upper()} is weak", "It proves accidental changes only, not tampering.",
                                        "Prefer a SHA-256 value if the publisher offers one."))
        else:
            verdict, tone = f"No match: the file differs from the published {algo.upper()}", "bad"
            findings.append(finding("high", "Hash mismatch", "The file is corrupted or was changed.",
                                    "Download it again from the official source. Do not run it."))
    return result(verdict, tone, facts, findings,
                  "The file is read in memory on this computer and is not saved or uploaded anywhere else.")


# ------------------------------------------------------------ email header

def org_domain(address):
    host = address.rpartition("@")[2].lower().strip("<> ")
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "gov", "edu", "ac"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def email_headers(raw):
    raw = raw.strip()
    if ":" not in raw:
        return result("Paste the full email headers.", "warn", [], [],
                      "In Gmail: open the message, three dots, Show original.")
    msg = HeaderParser().parsestr(raw)
    findings, facts = [], []
    name, addr = mailutils.parseaddr(msg.get("From", ""))
    _, reply = mailutils.parseaddr(msg.get("Reply-To", ""))
    _, ret = mailutils.parseaddr(msg.get("Return-Path", ""))
    for label, key in (("From", "From"), ("Reply-To", "Reply-To"), ("Return-Path", "Return-Path"),
                       ("Message-ID", "Message-ID"), ("Date", "Date")):
        if msg.get(key):
            facts.append((label, " ".join(msg[key].split())[:200]))
    auth = " ".join(msg.get_all("Authentication-Results") or []).lower()
    spf_hdr = (msg.get("Received-SPF") or "").split(" ")[0].lower()
    checks = {"SPF": re.search(r"spf=(\w+)", auth) or (spf_hdr and re.match(r"(.*)", spf_hdr)),
              "DKIM": re.search(r"dkim=(\w+)", auth), "DMARC": re.search(r"dmarc=(\w+)", auth)}
    for label, m in checks.items():
        value = m.group(1) if m else ""
        if not value:
            findings.append(finding("info", f"No {label} result found",
                                    "The receiving server did not record this check, or the header was removed.",
                                    "Check the original message in the mail service."))
        elif value == "pass":
            facts.append((label, "pass"))
        else:
            facts.append((label, value))
            findings.append(finding("high" if value in ("fail", "softfail", "permerror") else "medium",
                                    f"{label} result: {value}", "The sender could not be fully verified.",
                                    "Treat the message with suspicion. Do not click links or open attachments."))
    if addr and reply and org_domain(addr) != org_domain(reply):
        findings.append(finding("medium", "Reply-To goes to a different domain",
                                f"From {org_domain(addr)} but replies go to {org_domain(reply)}.",
                                "Confirm with the sender through another channel before replying."))
    if addr and ret and org_domain(addr) != org_domain(ret):
        findings.append(finding("low", "Return-Path domain differs from From",
                                f"{org_domain(ret)} versus {org_domain(addr)}. Mailing services do this legitimately.",
                                "Check together with the SPF and DKIM results."))
    if name and "@" in name and org_domain(name.split()[-1]) != org_domain(addr or "x@x"):
        findings.append(finding("medium", "Display name shows a different address",
                                "The visible name contains an email address that is not the real sender.",
                                "Look at the real address, not the display name."))
    hops = list(reversed(msg.get_all("Received") or []))
    for i, hop in enumerate(hops, 1):
        frm = re.search(r"from\s+(\S+)", hop, re.I)
        by = re.search(r"by\s+(\S+)", hop, re.I)
        facts.append((f"Hop {i}", f"{frm.group(1) if frm else '?'} to {by.group(1) if by else '?'}"))
    if not hops:
        findings.append(finding("info", "No Received lines", "The route cannot be traced from these headers.", ""))
    try:
        sent = mailutils.parsedate_to_datetime(msg["Date"])
        last = mailutils.parsedate_to_datetime(hops[-1].rsplit(";", 1)[1].strip()) if hops else None
        if last and sent.tzinfo and last.tzinfo and abs((last - sent).total_seconds()) > 86400:
            findings.append(finding("low", "Sent date and delivery time are far apart",
                                    "More than a day between the Date header and delivery.",
                                    "Check whether the message was delayed or the date was forged."))
    except (TypeError, ValueError, IndexError, KeyError):
        pass
    tone = tone_for(findings, warn=("medium",))
    verdict = {"bad": "Warning signs found", "warn": "A few things to check", "good": "No obvious warning signs"}[tone]
    return result(verdict, tone, facts, findings,
                  "Only the lines added by your own mail provider are fully trustworthy. Older lines can be forged. "
                  "No warning signs does not prove an email is genuine.")


# --------------------------------------------------------------------- url

BRANDS = ["paypal", "google", "facebook", "microsoft", "apple", "amazon", "netflix", "instagram", "whatsapp",
          "bkash", "nagad", "rocket", "dutchbangla", "binance", "metamask", "dhl", "fedex", "linkedin"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "rb.gy"}
RISKY_TLDS = {"zip", "mov", "top", "click", "country", "work", "gq", "tk", "ml", "cf", "ga", "support", "xyz"}
BAIT = ("login", "signin", "verify", "secure", "update", "account", "password", "wallet", "bonus", "gift", "prize",
        "suspend", "confirm", "recover")


def url_check(raw):
    raw = raw.strip()
    if not raw:
        return result("Paste a link to check.", "warn", [], [])
    url = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return result("This is not a valid link.", "warn", [], [finding("medium", "Malformed address", raw[:100], "")])
    if not host:
        return result("This is not a valid link.", "warn", [], [])
    f, labels = [], host.split(".")
    reg = org_domain(host)
    facts = [("Host", host), ("Main domain", reg), ("Scheme", parts.scheme)]
    if parts.scheme == "http":
        f.append(finding("medium", "Not using HTTPS", "Traffic can be read or changed on the way.",
                         "Do not enter passwords or card details."))
    if parts.username is not None:
        f.append(finding("high", "Address contains a username part (@)",
                         "Everything before @ is ignored by the browser, a common trick to fake a trusted name.",
                         "Do not open it."))
    try:
        ipaddress.ip_address(host)
        f.append(finding("high", "Uses a raw IP address", "Legitimate services rarely ask you to log in at an IP.",
                         "Do not open it."))
    except ValueError:
        pass
    if "xn--" in host:
        f.append(finding("high", "Internationalised (punycode) domain",
                         "It can display look-alike letters, such as a Cyrillic a in place of a Latin a.",
                         "Type the real address yourself."))
    for brand in BRANDS:
        if brand in host and not reg.startswith(brand + "."):
            f.append(finding("high", f"Mentions {brand} but is not {brand}'s domain",
                             f"The real domain is {reg}, not a {brand} site.", "Go to the official site by typing it yourself."))
            break
    if reg in SHORTENERS:
        f.append(finding("medium", "Link shortener", "The real destination is hidden.",
                         "Use a link expander before opening, or ask the sender for the full link."))
    if labels[-1] in RISKY_TLDS:
        f.append(finding("low", f".{labels[-1]} is often abused",
                         "Many honest sites use it too, so this alone proves nothing.", "Judge it with other signs."))
    if len(labels) > 4:
        f.append(finding("medium", "Many subdomain levels", f"{len(labels)} parts in the host name.",
                         "Read the main domain, the last two parts."))
    if host.count("-") >= 3:
        f.append(finding("low", "Many hyphens in the host name", "Fake domains often chain words with hyphens.", ""))
    if len(url) > 120:
        f.append(finding("low", "Very long address", f"{len(url)} characters.", "Long links can hide the real target."))
    bait = [w for w in BAIT if w in (host + parts.path).lower()]
    if bait:
        f.append(finding("low", "Account-related words", ", ".join(bait[:4]),
                         "Be careful if the link came in an unexpected message."))
    if port and port not in (80, 443):
        f.append(finding("low", f"Unusual port {port}", "", ""))
    if url.lower().count("%") > 6:
        f.append(finding("low", "Heavy percent-encoding", "It can hide the real text of the address.", ""))
    if any(v.lower().startswith(("http://", "https://", "//")) for _, v in parse_qsl(parts.query)):
        f.append(finding("info", "Another web address inside the link",
                         "This can be a redirect that sends you elsewhere.", "Check where it ends up."))
    tone = tone_for(f)
    verdict = {"bad": "High risk signs", "warn": "Be careful", "good": "No warning signs in the address"}[tone]
    return result(verdict, tone, facts, f,
                  "Only the text of the link is analysed. The site is never opened, so this cannot tell whether "
                  "the page itself is dangerous.")


# --------------------------------------------------------------------- jwt

def b64json(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def when(value):
    try:
        return datetime.fromtimestamp(int(value), timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def jwt_inspect(token):
    token = token.strip().removeprefix("Bearer ").strip()
    parts = token.split(".")
    if len(parts) not in (2, 3):
        return result("This does not look like a JWT.", "warn", [], [finding("info", "Expected 3 parts separated by dots", "", "")])
    try:
        head, body = b64json(parts[0]), b64json(parts[1])
    except (ValueError, UnicodeDecodeError):
        return result("The token could not be decoded.", "warn", [], [])
    if not isinstance(head, dict) or not isinstance(body, dict):
        return result("The token could not be decoded.", "warn", [], [])
    f, facts = [], []
    alg = str(head.get("alg", ""))
    facts.append(("Algorithm", alg or "missing"))
    for key in ("typ", "kid"):
        if key in head:
            facts.append((key, str(head[key])[:80]))
    for key in ("iss", "sub", "aud"):
        if key in body:
            facts.append((key, str(body[key])[:120]))
    now = datetime.now(timezone.utc)
    times = {k: when(body.get(k)) for k in ("iat", "nbf", "exp")}
    for k, v in times.items():
        if v:
            facts.append((k, v.strftime("%Y-%m-%d %H:%M UTC")))
    if alg.lower() == "none" or len(parts) == 2 or not parts[2]:
        f.append(finding("high", "Token is not signed", "alg none or an empty signature means anyone can forge it.",
                         "The server must reject unsigned tokens."))
    elif alg.upper().startswith("HS"):
        f.append(finding("info", f"{alg} uses a shared secret", "Anyone who knows the secret can create tokens.",
                         "Use a long random secret, or switch to RS256 or ES256."))
    if "exp" not in body:
        f.append(finding("medium", "No expiry (exp)", "A stolen token would work forever.", "Add a short expiry."))
    elif times["exp"] and times["exp"] < now:
        f.append(finding("info", "Token has expired", times["exp"].strftime("%Y-%m-%d %H:%M UTC"), ""))
    elif times["exp"] and times["iat"] and (times["exp"] - times["iat"]).days > 30:
        f.append(finding("medium", "Very long lifetime", f"{(times['exp'] - times['iat']).days} days.",
                         "Use short-lived access tokens with refresh tokens."))
    if times["nbf"] and times["nbf"] > now:
        f.append(finding("info", "Not valid yet (nbf is in the future)", "", ""))
    if any(k in head for k in ("jku", "x5u", "jwk")):
        f.append(finding("medium", "Header points to a key source",
                         "jku, x5u or jwk headers let a forged token supply its own key if the server trusts them.",
                         "The server must use only keys it already trusts."))
    secret = [k for k in body if re.search(r"pass|pwd|secret|ssn|card|cvv|token", k, re.I)]
    if secret:
        f.append(finding("high", "Sensitive-looking claims in the payload", ", ".join(secret[:5]),
                         "JWT payloads are only encoded, not encrypted. Anyone can read them."))
    tone = tone_for(f)
    verdict = {"bad": "Problems found", "warn": "Worth improving", "good": "No obvious problems in the token"}[tone]
    return result(verdict, tone, facts, f,
                  "The signature is not verified here because the key is not available. Decoding happens on this computer. "
                  "Treat real tokens as passwords.")


# --------------------------------------------------------- response headers

def headers_check(raw, https=True):
    headers, cookies = CaseInsensitiveDict(), []
    for line in raw.replace("\r", "").split("\n"):
        if ":" not in line or line.lower().startswith("http/"):
            continue
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        if name.lower() == "set-cookie":
            cookies.append(value)
        elif name:
            headers[name] = value
    if not headers and not cookies:
        return result("Paste the response headers.", "warn", [], [],
                      "In Chrome: DevTools, Network tab, click the page request, Response Headers.")
    page = Page(f"{'https' if https else 'http'}://pasted.invalid/", 200, headers, "", [], cookies)
    findings = [{"severity": x.severity, "title": x.title, "detail": x.detail, "fix": x.fix}
                for x in audit.check_page(page)]
    present = [h for h in ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
                           "Referrer-Policy", "Permissions-Policy", "X-Frame-Options") if h in headers]
    facts = [("Headers read", str(len(headers))), ("Cookies read", str(len(cookies))),
             ("Security headers present", ", ".join(present) or "none")]
    tone = tone_for(findings)
    verdict = {"bad": "Important gaps", "warn": "Some gaps", "good": "Looks well configured"}[tone]
    return result(verdict, tone, facts, findings,
                  "Only the pasted headers are checked. Pages that load other content may need more review.")
