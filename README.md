<div align="center">

# 🛡️ VULNORA

**Website security assessment toolkit**

`Python 3.10+` · `Flask` · `Non-destructive` · `OWASP Top 10:2025`

*Lucifer Tools · Developed by Foysal*

![Vulnora dashboard](docs/dashboard.png)

</div>

---

## ✨ Features

| Module | What it checks |
|---|---|
| 🔍 **Vulnerability Scanner** | Signs of SQL injection, XSS and CSRF, debug leaks, directory listing, outdated JavaScript libraries |
| 🔐 **Security Audit** | TLS certificate, HTTPS, security headers, cookies, script integrity, public `.env` / `.git`, `security.txt` |
| 🐞 **Bug Hunter** | Broken links, 404 pages, mixed content (including iframe and media), redirect problems |
| 📋 **OWASP Checker** | Findings grouped by OWASP Top 10:2025 with advice |
| 🌐 **DNS & Domain** | DNS records, SPF, DMARC, CAA, DNSSEC, domain expiry (RDAP) |
| 🔌 **Port Scanner** | 26 common TCP ports (connect check only). Public targets need the **file** verification |
| 🧭 **Subdomain Finder** | Subdomains seen in public certificate logs (crt.sh) |
| 🧩 **Technology Detector** | CMS, framework, web server, CDN and libraries |

### Offline tools (no permission needed)

These run on your computer, never contact a website and store nothing.

| Tool | What it does |
|---|---|
| 🔑 **Password Strength Checker** | Estimates strength and cracking time, flags common patterns, generates strong passwords |
| 🧬 **File Hash Checker** | SHA-256 / SHA-1 / MD5 of a file, optionally compared with the hash you expect |
| ✉️ **Email Header Analyzer** | SPF / DKIM / DMARC results, mismatched sender and reply-to, relay path |
| 🔗 **URL Safety Checker** | Spots look-alike domains, IP hosts, odd TLDs and tricks. Never opens the link |
| 🪪 **JWT Inspector** | Decodes a token and flags weak algorithms and missing expiry |
| 📑 **Header Analyzer** | Paste HTTP response headers and get a security review |

### Victim safety

For people whose private images were shared or used for blackmail. Vulnora cannot remove images by itself, so it points to the services that can and helps you keep proof.

- **Victim safety page:** step-by-step plan, links to StopNCII.org (18+), Take It Down (under 18), Google removal and the Bangladesh Police Cyber Support for Women hotline, a checklist and a takedown message template.
- **Evidence Saver:** records link, platform, time and a SHA-256 of a screenshot. Nothing is uploaded or stored.
- **Assistant:** answers questions about blackmail, leaked images, deepfakes and hacked accounts offline.

**Reporting:** score and grade · executive summary · confidence and evidence · comparison with the last scan · HTML, PDF and JSON export

---

## 🚀 Quick start

```bash
git clone https://github.com/Pikurpk/Vulnora.git
cd Vulnora
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Open **http://127.0.0.1:5000**

---

## ✅ Verify your domain

Public websites can be scanned only after you prove control of them. Start a scan and Vulnora shows your token. Use **one** method:

| Method | What to add |
|---|---|
| DNS | TXT record `_vulnora.your-domain.com` with the token |
| File | `https://your-domain.com/.well-known/vulnora-verify.txt` containing the token |

Local and private network addresses do not need verification. The token is derived from `.vulnora-key`, created on first use. Keep that file private.

---

## 🤖 AI assistant (optional)

Every report page has a chat box. It explains the findings, suggests what to fix first and answers questions about how Vulnora works. All answers are in English.

1. Create a free key at Groq (console.groq.com/keys) or Google AI Studio.
2. Copy `.env.example` to `.env` and paste the key after `GROQ_API_KEY=` or `GEMINI_API_KEY=`.
3. Restart `python main.py`.

Without a key, the **Assistant** page and every report chat still work offline: a built-in knowledge base (about 45 topics: XSS, SQL injection, CSRF, headers, nginx/Apache fixes, SPF/DKIM/DMARC, ports, passwords, phishing, OWASP, legal use and more) answers general security questions and explains your findings. With a key, the report (findings, score and evidence, never your key or verification token) is sent to that provider. Free tiers may have looser data policies, so avoid them for confidential client reports. `.env` is ignored by git.

---

## 💻 Command line

```bash
python main.py https://your-domain.com --authorized
python main.py https://your-domain.com --authorized --modules audit dns --json report.json
python main.py https://your-domain.com --authorized --pages 50 --delay 1
```

| Option | Meaning | Default |
|---|---|---|
| `--modules` | `vuln` `audit` `bugs` `owasp` `dns` `ports` `subs` `tech` | all |
| `--pages` | Maximum pages to crawl | 20 |
| `--delay` | Seconds between requests | 0.2 |
| `--json` | Save the report to a file | off |

Scan comparison is available in the dashboard.

---

## 📊 Reading the report

| Confidence | Meaning |
|---|---|
| **Confirmed** | Directly observed in a response or record |
| **Likely** | Strong pattern match, worth checking soon |
| **Needs review** | Possible risk that a person must verify |

Reports include a plain Bangla explanation for each finding. Failing links are tried twice.

**Score** = 100 − 15 per high − 7 per medium − 2 per low, ignoring "Needs review" findings. This is Vulnora's own simple measure, not an industry standard.

---

## 🔒 Source protection

The Python source on GitHub is obfuscated with PyArmor (compiled, encrypted bytecode). It runs exactly like normal
Python — nothing to set up — but the `.py` files cannot be read or edited as they are. The editable source is kept privately.

Works on **Linux (including Kali)**, **Windows**, and **Termux on Android** (x86-64 and ARM64 builds are bundled).

Opens with a short intro animation (logo draw-in, then the Vulnora wordmark and "Developed by Foysal Islam"), once per browser session.

## 🧱 Project layout

```
main.py              entry point (dashboard and CLI)
vulnora/
  scanner.py         runs modules, scoring, comparison
  verify.py          domain ownership proof
  crawler.py         same-site crawler, respects robots.txt
  vuln.py audit.py bugs.py owasp.py dnscheck.py extra.py
  safety.py          victim safety guide and evidence records
  offline_tools.py   password, hash, email, URL, JWT, header tools
  knowledge.py       built-in answers for the offline assistant
  assistant.py       AI providers + offline fallback
  web.py             Flask dashboard
tests/               automated tests
```

```bash
python -m unittest discover tests
```

---

## ⚠️ Limits and responsible use

- Web checks send GET requests only; the port check only opens TCP connections. No attack payloads or form submission.
- On shared hosting, open ports belong to the hosting server. Get the provider's permission before port scanning.
- Findings are indicators. A clean report does not prove a site is secure.
- JavaScript-rendered content and pages behind login are not covered.
- OWASP A03 is only partly covered; A06 and A09 need manual review.
- Scan only systems you own or have written permission to test.
