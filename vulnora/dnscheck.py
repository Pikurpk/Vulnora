"""DNS records and email/domain security settings."""
import ipaddress

import dns.exception
import dns.flags
import dns.resolver

from .core import Finding

M = "DNS & Domain"


def query(name, rtype):
    """List of record strings, [] if none exist, None if the lookup failed."""
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=6)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.DNSException:
        return None
    if rtype == "TXT":
        return [b"".join(r.strings).decode(errors="replace") for r in answer]
    return [r.to_text() for r in answer]


def find_zone(host):
    labels = host.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        if query(name, "NS"):
            return name
    return host


def check(host):
    try:
        ipaddress.ip_address(host)
        return {}, []
    except ValueError:
        pass
    if "." not in host:
        return {}, []
    zone = find_zone(host)
    records = {t: query(host if t in ("A", "AAAA", "CNAME") else zone, t)
               for t in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "DNSKEY")}
    found = []

    def add(sev, title, detail, fix):
        found.append(Finding(M, sev, title, detail, fix, zone, "A02"))

    failed = [t for t, v in records.items() if v is None]
    if failed:
        add("info", "Some DNS lookups failed", ", ".join(failed), "Retry or check your resolver.")
    if records["TXT"] is not None:
        spf = [t for t in records["TXT"] if t.lower().startswith("v=spf1")]
        if not spf:
            add("medium", "No SPF record", "Email spoofing is easier.",
                "Publish a TXT record such as: v=spf1 -all (if the domain sends no mail).")
        elif len(spf) > 1:
            add("medium", "Multiple SPF records", "SPF evaluation will fail.", "Keep only one.")
        elif "+all" in spf[0]:
            add("high", "SPF allows any sender", spf[0], "Replace +all with ~all or -all.")
    dmarc = query(f"_dmarc.{zone}", "TXT")
    if dmarc is not None:
        policy = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
        if not policy:
            add("medium", "No DMARC record", "No policy for spoofed email.",
                "Add _dmarc TXT: v=DMARC1; p=none; rua=mailto:you@yourdomain")
        elif "p=none" in policy[0].replace(" ", "").lower().split(";"):
            add("low", "DMARC is monitor-only", policy[0], "Move to p=quarantine or p=reject.")
    if records["CAA"] == []:
        add("low", "No CAA record", "Any certificate authority may issue certificates.",
            "Add CAA records for your certificate authority.")
    if records["DNSKEY"] == []:
        add("info", "DNSSEC not detected", "DNS answers are not signed.",
            "Enable DNSSEC at your DNS provider.")
    if records["NS"] is not None and len(records["NS"]) == 1:
        add("low", "Only one name server", records["NS"][0], "Add a second name server.")
    return {t: v for t, v in records.items() if v}, found
