# WebSleuth

A modular Python web pentesting framework. Performs technology
fingerprinting, directory enumeration, form/input discovery, safe
harmless-payload injection testing (XSS, SQLi, SSTI, open redirect),
JavaScript/HTML secret scanning, security header & cookie checks,
and TLS certificate validation — with automated HTML/PDF reports
mapped to CWE and OWASP Top 10 categories.

**For authorized security testing only.** Only scan systems you own
or have explicit written permission to test.

## Install

```bash
cd websleuth
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

`weasyprint` (for `--pdf`) has extra system dependencies (Pango,
Cairo). If you don't need PDF output, you can skip installing it —
everything else works without it.

## Usage

```bash
# Public website, full scan, default confirmation prompt
python websleuth.py -u https://example.com

# Same, but skip the interactive prompt (CI / scripted use)
python websleuth.py -u https://example.com --i-have-permission

# Private/internal site with your own CA bundle (preferred)
python websleuth.py -u https://internal.company.local --i-have-permission \
    --ca-bundle /path/to/internal-ca.pem

# Private/internal site: WebSleuth tries to verify the cert first. If that
# fails (no CA resolves it), it tells you why and asks to confirm before
# proceeding without verification - you don't need to know this upfront.
python websleuth.py -u https://internal.company.local --i-have-permission

# Same, but skip the confirmation prompt too (CI / unattended runs)
python websleuth.py -u https://internal.company.local --i-have-permission \
    --auto-fallback-tls

# Skip verification from the start, no probe or prompt at all
python websleuth.py -u https://internal.company.local --i-have-permission \
    --no-verify-tls

# Also produce a PDF (requires weasyprint)
python websleuth.py -u https://example.com --i-have-permission --pdf

# Tune enumeration speed / politeness
python websleuth.py -u https://example.com --i-have-permission \
    --threads 20 --delay 0.1 --max-pages 100
```

### Useful flags

| Flag | Purpose |
|---|---|
| `--i-have-permission` | Skip the interactive authorization prompt |
| `--wordlist PATH` | Use a custom directory wordlist (e.g. SecLists) |
| `--threads N` | Directory enumeration concurrency |
| `--delay SECONDS` | Delay between requests (politeness/rate limiting) |
| `--max-pages N` | Cap on crawled pages |
| `--ca-bundle PATH` | Internal CA bundle for private sites |
| `--auto-fallback-tls` | If cert verification fails, proceed without it automatically (no prompt) |
| `--no-verify-tls` | Skip certificate validation from the start, no probe or prompt |
| `--debug` | Show the real connection error (DNS/TLS/timeout/refused) instead of a generic message |
| `--no-subdomains` | Restrict crawl/enum to the exact host only |
| `--skip-dirs` / `--skip-crawl` / `--skip-tls` | Skip a stage |
| `--output PATH` | Custom HTML report path |
| `--pdf` | Also render a PDF |

## Remediation Plan

Every HTML report and CLI run ends with a deduplicated **Remediation
Plan**: one row per distinct issue (not per instance), sorted by
severity, with the concrete fix. This is separate from the detailed
per-finding list, which still shows every instance with its URL,
parameter and evidence.

## What it checks

- **Fingerprinting:** server, framework, CMS, JS libraries
- **Directory enumeration:** common paths, with built-in severity for
  sensitive hits like `.env`, `.git/config`, backup files
- **Crawling:** discovers forms and their fields, and upload fields
- **Injection (harmless payloads only):**
  - Reflected XSS (marker reflection, no real script execution)
  - SQL injection: error-based, boolean-based, time-based (`SLEEP`)
  - Server-side template injection (`{{7*7}}` → `49`)
  - Open redirect
  - Upload fields are flagged for manual review, not actually abused
- **Sensitive data scan:** AWS/Google/Stripe/GitHub/Slack keys, JWTs,
  private key blocks, exposed source maps, internal IPs, emails,
  and generic high-entropy strings
- **Headers & cookies:** CSP, HSTS, X-Frame-Options, etc.; cookie
  `Secure`/`HttpOnly`/`SameSite` flags
- **TLS:** certificate validity, expiry, protocol version; explicit
  handling for public vs. private/internal certificates

## Testing it safely

Try it against intentionally vulnerable targets first:
- Your own local app (see `test/testapp.py` for a minimal example)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [DVWA](https://github.com/digininja/DVWA)
- `http://testphp.vulnweb.com` (a public legal test target)

## Project structure

```
websleuth/
├── websleuth.py              # CLI entry point
├── core/
│   ├── http_client.py        # shared session, rate limiting, TLS verify
│   ├── scope.py               # keeps requests inside the target domain
│   ├── finding.py             # shared Finding data structure
│   └── cli_output.py          # structured CLI reporting (rich, with fallback)
├── modules/
│   ├── fingerprint.py
│   ├── direnum.py
│   ├── crawler.py
│   ├── injection.py
│   ├── js_secrets.py
│   ├── tls_check.py
│   └── headers_cookies.py
├── reports/
│   ├── generator.py           # HTML/PDF rendering
│   └── templates/report.html.j2
└── wordlists/common_dirs.txt
```

## Limitations

Automated scanning misses logic flaws (broken access control,
business logic abuse) and struggles with logins and heavy
JavaScript apps. This is a good base to extend with authenticated
scanning (session cookie support), a headless-browser crawler for
SPA sites, and CI integration.
