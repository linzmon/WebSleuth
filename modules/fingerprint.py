"""
modules/fingerprint.py
Detects the server software, backend language and common JS
libraries from response headers, cookies and HTML content.
No pattern list is exhaustive; this covers the common cases.
"""

from __future__ import annotations

import re

JS_LIB_PATTERNS = {
    "jQuery": re.compile(r"jquery[.\-]?([\d.]+)?", re.I),
    "Bootstrap": re.compile(r"bootstrap[.\-]?([\d.]+)?", re.I),
    "React": re.compile(r"react(?:\.production)?[.\-]?([\d.]+)?", re.I),
    "Vue.js": re.compile(r"vue[.\-]?([\d.]+)?\.js", re.I),
    "Angular": re.compile(r"angular[.\-]?([\d.]+)?", re.I),
}

COOKIE_HINTS = {
    "PHPSESSID": "PHP",
    "JSESSIONID": "Java",
    "ASP.NET_SessionId": "ASP.NET",
    "laravel_session": "Laravel (PHP)",
    "django_sessionid": "Django (Python)",
    "connect.sid": "Express (Node.js)",
}


def fingerprint(http, url: str, html: str, headers: dict) -> dict:
    """Returns {technology_name: version_or_None}."""
    techs: dict[str, str | None] = {}

    server = headers.get("Server")
    if server:
        techs[server.split("/")[0]] = server.split("/")[1] if "/" in server else None

    powered_by = headers.get("X-Powered-By")
    if powered_by:
        techs[powered_by] = None

    for cookie_name, tech in COOKIE_HINTS.items():
        if cookie_name.lower() in (c.lower() for c in headers.get("Set-Cookie", "").split(";")):
            techs.setdefault(tech, None)

    for name, pattern in JS_LIB_PATTERNS.items():
        match = pattern.search(html)
        if match:
            techs[name] = match.group(1) if match.lastindex else None

    # CMS hints from HTML meta/generator tag
    generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I)
    if generator:
        techs[generator.group(1)] = None

    return techs
