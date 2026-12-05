"""Names and descriptions shown in the dashboard."""
TOOLS = {
    "vuln": {"name": "Vulnerability Scanner", "code": "VS", "tag": "Find risky weak points",
             "checks": ["SQL injection indicators", "XSS patterns", "Missing CSRF tokens", "Debug leaks",
                        "Directory listing", "Outdated JavaScript"]},
    "audit": {"name": "Security Audit", "code": "SA", "tag": "Check how well the site is protected",
              "checks": ["TLS certificate", "HTTPS redirect", "Security headers", "Cookie flags",
                         "Exposed .env / .git", "security.txt"]},
    "bugs": {"name": "Bug Hunter", "code": "BH", "tag": "Find what is broken",
             "checks": ["Broken links", "404 pages", "Mixed content", "Redirect chains"]},
    "owasp": {"name": "OWASP Checker", "code": "OW", "tag": "Map risks to the OWASP Top 10:2025",
              "checks": ["Top 10 status table", "Issue count per category", "Fix advice"]},
    "dns": {"name": "DNS & Domain", "code": "DN", "tag": "Inspect domain and email security",
            "checks": ["DNS records", "SPF and DMARC", "CAA and DNSSEC", "Domain expiry"]},
}
