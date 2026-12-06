"""Built-in security answers used when no AI key is set, or the AI is unavailable."""
import re

# (title, keywords, answer). Keywords are matched as whole words or phrases.
TOPICS = [
    ("Cross-site scripting (XSS)", ["xss", "cross site scripting", "cross-site scripting", "script injection"],
     "XSS lets an attacker run their own JavaScript in your visitors' browsers, for example to steal sessions.\n"
     "Fix:\n- Encode all user data when printing it into HTML.\n- Use textContent instead of innerHTML in JavaScript.\n"
     "- Add a Content-Security-Policy.\n- Mark session cookies HttpOnly."),
    ("SQL injection", ["sql injection", "sqli", "sql", "database injection", "parameterized", "prepared statement"],
     "SQL injection happens when user input is glued into a database query, so an attacker can change the query.\n"
     "Fix:\n- Use parameterized queries (prepared statements) everywhere.\n- Never build SQL by joining strings.\n"
     "- Give the database user only the permissions it needs.\n- Show a generic error page, not database errors."),
    ("CSRF", ["csrf", "xsrf", "cross site request forgery", "cross-site request forgery", "request forgery"],
     "CSRF tricks a logged-in user's browser into sending an unwanted request, such as changing an email or paying.\n"
     "Fix:\n- Add a secret CSRF token to every form that changes data.\n- Set cookies with SameSite=Lax or Strict.\n"
     "- Check the Origin header on sensitive requests."),
    ("Clickjacking", ["clickjacking", "x-frame-options", "frame-ancestors", "iframe attack", "framing"],
     "Clickjacking hides your page inside another site's frame so users click things they cannot see.\n"
     "Fix: send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN)."),
    ("HSTS", ["hsts", "strict-transport-security", "strict transport security"],
     "HSTS tells browsers to always use HTTPS for your site, which blocks downgrade attacks.\n"
     "Fix: send Strict-Transport-Security: max-age=31536000; includeSubDomains after HTTPS works everywhere. "
     "Test with a short max-age first."),
    ("Content-Security-Policy", ["csp", "content-security-policy", "content security policy"],
     "CSP lists which scripts, styles and images a page may load, so injected scripts are blocked.\n"
     "Start with: Content-Security-Policy-Report-Only: default-src 'self'. Fix what it reports, then switch to enforcing. "
     "Avoid 'unsafe-inline' where you can."),
    ("HTTPS and TLS", ["https", "tls", "ssl", "encryption in transit", "certificate", "lets encrypt", "let's encrypt"],
     "HTTPS encrypts traffic between visitors and your site. A TLS certificate proves the site's identity.\n"
     "Fix: install a certificate (Let's Encrypt is free), redirect all HTTP to HTTPS with a 301, allow only TLS 1.2 and 1.3, "
     "and renew before expiry (automatic renewal is best)."),
    ("Security headers overview", ["security headers", "headers", "http headers", "x-content-type-options", "nosniff"],
     "Important headers: Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options: nosniff, "
     "Referrer-Policy: strict-origin-when-cross-origin, Permissions-Policy, and frame-ancestors (clickjacking).\n"
     "They cost nothing and block whole classes of attacks. Ask: how do I add security headers in nginx."),
    ("Add headers in nginx or Apache", ["nginx", "apache", "htaccess", ".htaccess", "add header", "configure headers",
                                        "add security headers", "set headers"],
     "nginx (inside server { }):\n  add_header X-Content-Type-Options nosniff always;\n"
     "  add_header Referrer-Policy strict-origin-when-cross-origin always;\n"
     "  add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
     "  add_header Content-Security-Policy \"frame-ancestors 'self'\" always;\n"
     "Apache (.htaccess, needs mod_headers):\n  Header always set X-Content-Type-Options \"nosniff\"\n"
     "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
     "  Header always set Strict-Transport-Security \"max-age=31536000\"\n"
     "Reload the server and test again. On shared hosting use the control panel or ask the provider."),
    ("Cookie security", ["cookie", "cookies", "httponly", "samesite", "secure flag", "session cookie"],
     "Set three flags on session cookies: Secure (HTTPS only), HttpOnly (hidden from JavaScript), "
     "SameSite=Lax or Strict (limits cross-site sending).\nCookies read by your own JavaScript cannot be HttpOnly."),
    ("CORS", ["cors", "cross-origin", "access-control-allow-origin"],
     "CORS controls which other websites may read your responses from the browser. "
     "Access-Control-Allow-Origin: * is fine for public data only. For private data, list exact trusted origins and "
     "never reflect the request's Origin blindly."),
    ("SPF", ["spf", "sender policy framework"],
     "SPF is a DNS TXT record listing which servers may send email for your domain.\n"
     "Example: v=spf1 include:_spf.google.com ~all. Use only one SPF record. A domain that sends no mail can use v=spf1 -all."),
    ("DKIM", ["dkim", "domainkeys"],
     "DKIM adds a digital signature to outgoing email. Your mail provider gives you a public key to publish as a DNS TXT record. "
     "Receivers use it to check the message was not changed and really came from your domain."),
    ("DMARC", ["dmarc"],
     "DMARC tells receivers what to do when SPF and DKIM fail, and sends you reports.\n"
     "Start: _dmarc TXT v=DMARC1; p=none; rua=mailto:you@yourdomain. After reviewing reports, move to p=quarantine, then p=reject."),
    ("DNS, CAA and DNSSEC", ["dns", "caa", "dnssec", "nameserver", "name server", "dns records", "domain security"],
     "CAA records say which certificate authorities may issue certificates for your domain. DNSSEC signs DNS answers so they "
     "cannot be forged. Use at least two name servers. Enable DNSSEC and CAA at your DNS provider."),
    ("Domain expiry", ["domain expiry", "domain expires", "domain renewal", "rdap", "whois", "auto renew", "auto-renew"],
     "An expired domain takes your site and email offline and can be bought by someone else. "
     "Turn on auto-renewal, keep the registrar account secured with MFA, and use a contact email you actually read."),
    ("Open ports and firewalls", ["port", "ports", "open port", "nmap", "port scan", "firewall", "port scanner"],
     "A port is a numbered door to a service. Only ports you need should be reachable from the internet (usually 80 and 443).\n"
     "Close or restrict databases (3306, 5432, 6379, 27017, 9200), RDP (3389), VNC (5900) and Telnet (23) with a firewall or VPN. "
     "On shared hosting, open ports belong to the provider."),
    ("SSH hardening", ["ssh", "secure shell", "ssh keys", "fail2ban"],
     "Use SSH keys instead of passwords, disable root login, allow only needed users, keep it updated, and consider "
     "fail2ban or a different source-IP allowlist."),
    ("Remote Desktop (RDP)", ["rdp", "remote desktop", "3389"],
     "RDP exposed to the internet is a top ransomware entry point. Put it behind a VPN, require MFA and Network Level Authentication, "
     "and never leave it open to everyone."),
    ("Exposed .env and .git", [".env", "env file", ".git", "git folder", "exposed files", "secrets exposed", "leaked secrets"],
     "A public .env or .git folder can leak passwords, API keys and your source code.\n"
     "Fix: block these paths in the web server, move secrets outside the web root, then rotate every exposed password and key."),
    ("Directory listing", ["directory listing", "index of", "autoindex", "folder listing"],
     "Directory listing shows visitors the files in a folder. Turn it off: nginx autoindex off; Apache Options -Indexes."),
    ("security.txt", ["security.txt", "disclosure", "vulnerability disclosure", "report a vulnerability"],
     "security.txt at /.well-known/security.txt tells researchers how to report problems. Add a line like "
     "Contact: mailto:security@yourdomain and an Expires date."),
    ("OWASP Top 10", ["owasp", "top 10", "top ten", "owasp top 10"],
     "OWASP Top 10:2025 groups the most common web risks: access control, misconfiguration, supply chain, cryptographic failures, "
     "injection, insecure design, authentication failures, integrity failures, logging failures and exceptional conditions. "
     "Vulnora maps its findings to these. A03, A06 and A09 need manual review."),
    ("Broken access control", ["access control", "idor", "authorization", "privilege escalation", "broken access"],
     "Users must only reach what they are allowed to. Check permissions on the server for every request, not only in the "
     "interface. Test by changing IDs in URLs (IDOR) while logged in as a normal user, on your own system."),
    ("Authentication and passwords", ["authentication", "login security", "brute force", "credential stuffing", "rate limit",
                                      "rate limiting", "account lockout"],
     "Protect logins with rate limiting, MFA, breached-password checks and generic error messages. Store passwords with "
     "bcrypt, scrypt or Argon2, never plain text or plain MD5/SHA."),
    ("Strong passwords", ["strong password", "password policy", "password manager", "passphrase", "good password", "weak password"],
     "Length beats complexity: use 14 or more characters or a random passphrase, unique for every account, stored in a "
     "password manager. Try the Password Strength Checker tool."),
    ("Multi-factor authentication", ["mfa", "2fa", "two factor", "two-factor", "multi factor", "authenticator", "otp"],
     "MFA adds a second proof, so a stolen password alone is not enough. Prefer authenticator apps or hardware keys over SMS. "
     "Turn it on for email, hosting, domain registrar and admin accounts first."),
    ("Phishing", ["phishing", "fake email", "scam email", "suspicious email", "spoofing", "fake login"],
     "Phishing tricks you into giving up passwords or money. Check the real sender address and domain, do not click urgent "
     "links, and type the site address yourself. Use the Email Header Analyzer and URL Safety Checker tools."),
    ("Ransomware and backups", ["ransomware", "backup", "backups", "restore", "disaster recovery"],
     "Keep regular backups, store one copy offline or in another account, and test restoring. Patch systems, restrict RDP, "
     "and use MFA to reduce ransomware risk."),
    ("WAF and CDN", ["waf", "web application firewall", "cloudflare", "cdn", "ddos protection"],
     "A WAF filters malicious web traffic, and a CDN like Cloudflare also hides your server and absorbs floods. "
     "They help but do not replace fixing the application. Keep the origin server locked to the CDN's addresses."),
    ("Vulnerability scan vs penetration test", ["pentest", "penetration test", "penetration testing", "vulnerability scan",
                                                 "difference between scan"],
     "A vulnerability scan finds known weak spots automatically. A penetration test has a person actively trying to break in "
     "with written permission. Vulnora does the first kind, passively."),
    ("Permission and legal use", ["permission", "legal", "authorized", "authorised", "bug bounty", "hackerone", "bugcrowd",
                                  "is it legal", "allowed to scan", "ethical hacking"],
     "Only test systems you own or have written permission to test. Bug bounty programs (HackerOne, Bugcrowd, Intigriti) publish "
     "a scope that states what is allowed. Scanning without permission can be illegal even with good intentions."),
    ("Domain ownership verification", ["verify ownership", "verification", "token file", "vulnora token", "verify domain",
                                        "txt record verification"],
     "Vulnora scans public sites only after you prove you control them: add the shown TXT record at _vulnora.yourdomain, or "
     "place the token in /.well-known/vulnora-verify.txt. Port scans need the file method."),
    ("Subdomain takeover", ["subdomain takeover", "dangling dns", "dangling", "subdomain", "subdomains"],
     "A subdomain pointing at a deleted cloud service can be claimed by an attacker. Remove unused DNS records, and keep "
     "test or admin hosts protected."),
    ("Mixed content", ["mixed content", "insecure content", "http resources"],
     "Mixed content is an HTTP file loaded on an HTTPS page. Browsers may block it and attackers can alter it. "
     "Change every http:// resource to https://."),
    ("Redirects", ["redirect", "redirects", "open redirect", "redirect chain", "301", "302"],
     "Redirect straight to the final address with a 301. Never redirect HTTPS to HTTP. Check that redirect targets in URLs "
     "(?next=...) are validated, or attackers can use your site to send people elsewhere."),
    ("JSON Web Tokens", ["jwt", "json web token", "bearer token", "alg none"],
     "A JWT is signed, not encrypted: anyone can read the payload. Reject alg none, verify the signature with a trusted key, "
     "use short expiry, and keep secrets out of claims. Try the JWT Inspector tool."),
    ("Hashing vs encryption", ["hash", "hashing", "encryption", "encrypt", "checksum", "sha256", "sha-256", "md5", "sha1", "sha-1"],
     "Hashing is one-way and is used for integrity checks and password storage. Encryption is two-way and needs a key. "
     "MD5 and SHA-1 are broken for security, so use SHA-256 or better. Passwords need slow hashes: bcrypt, scrypt or Argon2."),
    ("Software updates and patching", ["patch", "patching", "update software", "outdated", "outdated software", "cve", "updates"],
     "Most attacks use known flaws in old software. Update the CMS, plugins, libraries and server regularly, remove what you "
     "do not use, and subscribe to security advisories for your stack."),
    ("Dependencies and supply chain", ["dependency", "dependencies", "supply chain", "npm audit", "pip-audit", "packages",
                                       "third party scripts", "sri", "subresource integrity"],
     "Third-party code can carry flaws or be tampered with. Audit with npm audit or pip-audit, pin versions, use Subresource "
     "Integrity (integrity attribute) on external scripts, and remove unused packages."),
    ("Logging and monitoring", ["logging", "logs", "monitoring", "siem", "alerting", "incident response"],
     "Log logins, access failures and admin actions, keep logs safe from tampering, and alert on unusual activity. "
     "Without logs you cannot tell what happened after an incident."),
    ("WordPress security", ["wordpress", "wp-admin", "wp-login", "plugin", "plugins", "cms security"],
     "Keep core, themes and plugins updated, delete unused plugins, use strong unique admin passwords with MFA, limit login "
     "attempts, back up regularly, and hide nothing by obscurity alone."),
    ("Server version disclosure", ["server header", "x-powered-by", "version disclosure", "banner", "version number"],
     "Headers like Server: nginx/1.18.0 tell attackers which versions to target. Hide version numbers "
     "(nginx server_tokens off; Apache ServerTokens Prod; remove X-Powered-By)."),
    ("robots.txt", ["robots.txt", "robots", "crawler rules"],
     "robots.txt asks well-behaved crawlers to stay away. It is not security: anyone can read it and it can reveal secret "
     "paths. Protect sensitive pages with logins instead."),
    ("False positives", ["false positive", "false positives", "false alarm", "wrong finding", "not accurate", "accuracy",
                         "needs review", "confidence"],
     "A scanner reports indicators, not proof. Confirmed means directly seen, Likely means a strong pattern, Needs review means "
     "a person must check. Always verify before changing production, and treat a clean report as 'no indicators found', not 'secure'."),
    ("CVE and CVSS", ["cve", "cvss", "exploit", "zero day", "zero-day", "vulnerability meaning", "what is a vulnerability"],
     "A vulnerability is a weakness. An exploit is a method that uses it. A CVE is a public ID for a known flaw, and CVSS is "
     "a 0 to 10 severity score. Patch high-scoring CVEs in software you run first."),
    ("Shared hosting", ["shared hosting", "cpanel", "hosting provider", "vps", "who owns the server"],
     "On shared hosting the server belongs to the provider. You can fix your own site (updates, headers, passwords) but not "
     "the server's open ports. Ask the provider before port scanning."),
    ("VPN", ["vpn", "virtual private network", "tunnel"],
     "A VPN encrypts traffic between you and the VPN server and can hide your address from sites. It does not make you "
     "anonymous or protect against phishing or malware. Companies use VPNs to keep internal services off the open internet."),
    ("Blackmail with private photos (sextortion)", ["blackmail", "blackmailing", "sextortion", "threatening to leak", "threatens to leak",
                                                     "nude photos", "nudes", "nude pic", "intimate photos", "private photos"],
     "I'm sorry this is happening. It is not your fault, and the person threatening you is committing abuse.\n"
     "Do now:\n- Do not pay and stop replying. Payment usually leads to more demands.\n"
     "- Keep proof: links, usernames, messages, dates. Do not delete them. The Evidence Saver tool can help.\n"
     "- Make a hash so platforms can block the image: StopNCII.org (18+) or takeitdown.ncmec.org (under 18). The image is not uploaded.\n"
     "- Lock your accounts: change passwords, turn on two-step login, set profiles to private.\n"
     "- Tell one trusted person and contact the police. In Bangladesh, the PCSW hotline is 01320000888.\n"
     "Open the Victim safety page in the sidebar for the full steps and a takedown message."),
    ("Leaked or shared intimate images (NCII)", ["ncii", "stopncii", "revenge porn", "leaked photos", "leaked images", "image abuse",
                                                  "intimate image", "intimate images", "take it down", "takeitdown", "remove my photos",
                                                  "photos leaked", "pictures leaked"],
     "Non-consensual intimate images (NCII) are images shared without the person's consent. It is abuse, not the victim's fault.\n"
     "How to get them blocked: create a hash on StopNCII.org (18+) or Take It Down (under 18). Your device makes the fingerprint, "
     "the image is never uploaded, and partner platforms block matches. Then report each page to the platform, ask Google to remove "
     "search results, and keep proof. Open Victim safety in the sidebar. Vulnora cannot remove images by itself."),
    ("Deepfakes and fake images", ["deepfake", "deepfakes", "fake nude", "fake photo of me", "ai generated nude", "morphed"],
     "Fake or edited intimate images made with AI are abuse too. Save the links, report them as non-consensual or synthetic "
     "intimate imagery on each platform, use StopNCII.org where it accepts the image, and contact the police. "
     "The Evidence Saver and Victim safety pages in the sidebar explain what to keep."),
    ("Hacked account", ["hacked", "account hacked", "account stolen", "someone logged in", "account takeover", "recover account"],
     "Act fast:\n- Change the password from a safe device and sign out all sessions.\n- Turn on two-step login (an app, not SMS if possible).\n"
     "- Check recovery email, phone and connected apps for changes.\n- Warn contacts not to trust messages sent from the account.\n"
     "- Use the platform's account recovery page if you are locked out."),
    ("Mobile and app privacy", ["android", "apk", "mobile security", "app permissions", "adb"],
     "Install apps only from trusted stores, review permissions, keep the OS updated, and avoid sideloading unknown APKs. "
     "Debug features such as ADB should be off when not in use."),
]

QUICK = ["blackmail with photos", "XSS", "SQL injection", "CSRF", "HSTS", "CSP", "cookies", "SPF / DKIM / DMARC", "open ports",
         "strong passwords", "phishing", "OWASP Top 10", "adding headers in nginx"]


def lookup(question, limit=2):
    """Returns the best matching topics as (title, answer, score), best first."""
    q = question.lower()
    scored = []
    for title, keywords, answer in TOPICS:
        score = sum(len(k.split()) + 1 for k in keywords if re.search(rf"(?<![\w.-]){re.escape(k)}(?![\w-])", q))
        if score:
            scored.append((score, title, answer))
    scored.sort(key=lambda s: -s[0])
    return [(t, a, s) for s, t, a in scored[:limit]]


def no_answer():
    return ("I don't have a built-in answer for that yet. I can explain topics such as: " + ", ".join(QUICK) +
            ".\nFor open questions, add a free Groq or Gemini key to the .env file.")


FIXES = {
    "Content-Security-Policy": "nginx: add_header Content-Security-Policy-Report-Only \"default-src 'self'\" always;",
    "Strict-Transport-Security": "nginx: add_header Strict-Transport-Security \"max-age=31536000\" always;\nApache: Header always set Strict-Transport-Security \"max-age=31536000\"",
    "X-Content-Type-Options": "nginx: add_header X-Content-Type-Options nosniff always;\nApache: Header always set X-Content-Type-Options \"nosniff\"",
    "Referrer-Policy": "nginx: add_header Referrer-Policy strict-origin-when-cross-origin always;",
    "clickjacking": "nginx: add_header Content-Security-Policy \"frame-ancestors 'self'\" always;",
    "redirect to HTTPS": "nginx: server { listen 80; return 301 https://$host$request_uri; }",
    "versions": "nginx: server_tokens off;  Apache: ServerTokens Prod",
    "Directory listing": "nginx: autoindex off;  Apache: Options -Indexes",
    "SPF": "DNS TXT: v=spf1 include:your-mail-provider ~all (only one SPF record)",
    "DMARC": "DNS TXT at _dmarc: v=DMARC1; p=none; rua=mailto:you@yourdomain",
    "HTTP does not": "nginx: server { listen 80; return 301 https://$host$request_uri; }",
}


def fix_snippet(title):
    for key, snippet in FIXES.items():
        if key.lower() in title.lower():
            return snippet
    return ""
