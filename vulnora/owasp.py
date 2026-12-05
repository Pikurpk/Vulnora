"""Groups findings by OWASP Top 10:2025."""
CATEGORIES = {
    "A01": ("Broken Access Control", "Check permissions on the server for every request."),
    "A02": ("Security Misconfiguration", "Harden defaults, headers and error settings."),
    "A03": ("Software Supply Chain Failures", "Audit dependencies, e.g. with pip-audit or npm audit."),
    "A04": ("Cryptographic Failures", "Use HTTPS everywhere and modern TLS."),
    "A05": ("Injection", "Parameterize queries and encode output."),
    "A06": ("Insecure Design", "Threat-model important flows."),
    "A07": ("Authentication Failures", "Use MFA, rate limits and safe session handling."),
    "A08": ("Software or Data Integrity Failures", "Verify integrity of scripts and updates."),
    "A09": ("Security Logging and Alerting Failures", "Log security events and alert on them."),
    "A10": ("Mishandling of Exceptional Conditions", "Fail safely and never leak internals."),
}
NOT_TESTABLE = {"A03", "A06", "A09"}


def summarize(findings):
    rows = []
    for code, (name, advice) in CATEGORIES.items():
        count = sum(f.owasp == code and f.severity != "info" for f in findings)
        if count:
            status = f"{count} issue(s)"
        elif code in NOT_TESTABLE:
            status = "Needs manual review"
        else:
            status = "No indicator found"
        rows.append({"code": f"{code}:2025", "name": name, "status": status,
                     "count": count, "advice": advice})
    return rows
