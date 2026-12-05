# Vulnora

Website security checks in one local dashboard. **Lucifer Tools**, developed by Foysal.

## Modules
| Module | Checks |
|---|---|
| Vulnerability Scanner | Signs of SQL injection, XSS, CSRF and misconfiguration |
| Security Audit | TLS certificate, HTTPS, security headers, cookies, script integrity |
| Bug Hunter | Broken links, 404s, mixed content, redirect problems |
| OWASP Checker | Findings grouped by OWASP Top 10:2025 with advice |
| DNS & Domain | A, AAAA, CNAME, MX, NS, TXT, CAA, DNSKEY, SPF, DMARC |

## Dashboard
Security score and grade, live scan progress, scan history, severity filters, and reports as HTML, PDF (browser print) or JSON. History is stored locally in `reports/`.

## Run
    pip install -r requirements.txt
    python main.py                      # dashboard at http://127.0.0.1:5000
    python main.py https://your-site.com --authorized --json report.json

## Test
    python -m unittest discover tests

## Limits
- Checks are passive: only GET requests, no attack payloads, no form submission.
- Findings are indicators and need manual verification. A clean report does not prove a site is secure.
- JavaScript-rendered pages and pages behind login are not covered.
- Only scan websites you own or have written permission to test.
