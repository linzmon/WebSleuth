"""
modules/js_secrets.py
Scans HTML and linked JavaScript for hardcoded secrets, private
keys, and other sensitive data left in client-visible code.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from core.finding import Finding

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "Critical"),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "High"),
    ("Stripe Secret Key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "Critical"),
    ("GitHub Token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"), "Critical"),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "High"),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "Medium"),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PRIVATE) KEY-----"), "Critical"),
    ("Generic API Key Assignment",
     re.compile(r"""(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*["\'][0-9A-Za-z\-_]{8,}["\']""", re.I),
     "Medium"),
    ("Internal IP Address", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                                        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"), "Low"),
    ("Email Address", re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"), "Info"),
]

SOURCE_MAP_PATTERN = re.compile(r"//#\s*sourceMappingURL=(\S+\.map)")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def _scan_text(source_url: str, text: str) -> list[Finding]:
    findings = []
    seen = set()

    for name, pattern, severity in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            key = (name, value)
            if key in seen:
                continue
            seen.add(key)
            redacted = value if name in ("Email Address", "Internal IP Address") else (
                value[:6] + "..." + value[-4:] if len(value) > 12 else "***"
            )
            findings.append(Finding(
                title=f"Possible {name} exposed", severity=severity, module="js_secrets",
                url=source_url,
                description=f"A pattern matching '{name}' was found in client-visible source.",
                evidence=f"Matched value (redacted): {redacted}",
                cwe="CWE-200", owasp="A02:2021 Cryptographic Failures",
                recommendation="Remove secrets from client-side code; load them "
                               "server-side from environment variables or a secrets manager.",
            ))

    for match in SOURCE_MAP_PATTERN.finditer(text):
        findings.append(Finding(
            title="Exposed JavaScript source map", severity="Low", module="js_secrets",
            url=source_url,
            description="A .map file is referenced, which can expose original source code.",
            evidence=f"sourceMappingURL={match.group(1)}",
            recommendation="Do not deploy .map files to production.",
        ))

    # High-entropy string detection (catches secrets with no known pattern)
    for token in re.findall(r"[A-Za-z0-9+/_=\-]{20,}", text):
        if _shannon_entropy(token) > 4.3 and not token.lower().startswith(("http", "data:")):
            findings.append(Finding(
                title="High-entropy string (possible unlabeled secret)", severity="Low",
                module="js_secrets", url=source_url,
                description="A long, high-entropy string was found; this can indicate "
                             "an API key or token with no recognizable prefix.",
                evidence=f"Token (truncated): {token[:10]}...",
                recommendation="Review manually to confirm whether this is sensitive.",
            ))
            break  # one flag per page is enough to prompt a manual look

    return findings


def scan_page_and_scripts(http, page_url: str, html: str) -> list[Finding]:
    findings = _scan_text(page_url, html)

    soup = BeautifulSoup(html, "html.parser")
    for script in soup.find_all("script", src=True):
        script_url = urljoin(page_url, script["src"])
        resp = http.get(script_url)
        if resp is not None and resp.status_code == 200:
            findings += _scan_text(script_url, resp.text)

    return findings
