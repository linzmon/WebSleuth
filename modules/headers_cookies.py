"""
modules/headers_cookies.py
Checks for missing security headers and unsafe cookie attributes.
"""

from __future__ import annotations

from core.finding import Finding

REQUIRED_HEADERS = {
    "Content-Security-Policy": ("Medium", "CWE-1021",
        "Mitigates XSS and data injection by restricting allowed content sources."),
    "Strict-Transport-Security": ("Medium", "CWE-319",
        "Forces browsers to use HTTPS, preventing downgrade/MITM attacks."),
    "X-Content-Type-Options": ("Low", "CWE-693",
        "Prevents MIME-sniffing attacks; should be set to 'nosniff'."),
    "X-Frame-Options": ("Low", "CWE-1021",
        "Prevents clickjacking by controlling whether the page can be framed."),
    "Referrer-Policy": ("Low", "CWE-200",
        "Controls how much referrer information is leaked to other sites."),
}


def check_headers(url: str, headers: dict) -> list[Finding]:
    findings = []
    lower_headers = {k.lower() for k in headers}
    for header, (severity, cwe, desc) in REQUIRED_HEADERS.items():
        if header.lower() not in lower_headers:
            findings.append(Finding(
                title=f"Missing {header} header", severity=severity, module="headers",
                url=url, description=desc, cwe=cwe,
                owasp="A05:2021 Security Misconfiguration",
                recommendation=f"Add the {header} response header with an appropriate value.",
            ))
    return findings


def check_cookies(url: str, set_cookie_headers: list) -> list[Finding]:
    findings = []
    for raw in set_cookie_headers:
        name = raw.split("=")[0].strip()
        lowered = raw.lower()
        missing = []
        if "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                title=f"Cookie '{name}' missing {', '.join(missing)}", severity="Low",
                module="cookies", url=url,
                description="Cookies without these attributes are more exposed to "
                             "theft via XSS or cross-site requests.",
                cwe="CWE-1004", owasp="A05:2021 Security Misconfiguration",
                recommendation="Set Secure, HttpOnly, and SameSite on all session cookies.",
            ))
    return findings
