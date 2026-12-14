"""
modules/injection.py
Tests discovered form fields and URL parameters with harmless,
non-destructive payloads to flag likely injection points.

Every payload here is inert: it never executes anything on the
target (no real <script> execution, no destructive SQL, no shell
commands actually run) - it only checks whether the target *would*
be vulnerable, by looking for reflection, error signatures, timing
differences, or template evaluation.
"""

from __future__ import annotations

import time
import uuid
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.finding import Finding

SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",       # MySQL
    "warning: mysql",
    "unclosed quotation mark after the character string",  # MSSQL
    "quoted string not properly terminated",
    "pg_query():",                                 # PostgreSQL
    "sqlite3.operationalerror",                    # SQLite
    "sqlstate",
    "odbc sql server driver",
]

SSTI_PAYLOAD = "{{7*7}}"
SSTI_EXPECTED = "49"


def _build_marker() -> str:
    return f"wsl{uuid.uuid4().hex[:6]}"


def _submit(http, form, field_name: str, payload: str, other_value="test"):
    data = {name: (payload if name == field_name else other_value) for name in form.inputs}
    if form.method == "POST":
        return http.post(form.action, data=data)
    else:
        parsed = urlparse(form.action)
        query = parse_qs(parsed.query)
        query.update({k: v for k, v in data.items()})
        new_query = urlencode(query, doseq=True)
        get_url = urlunparse(parsed._replace(query=new_query))
        return http.get(get_url)


def _set_url_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    query[param] = value
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def test_form(http, form) -> list[Finding]:
    findings = []
    for field in form.inputs:
        findings += _test_field(http, form.page_url, form.action, field,
                                 lambda payload: _submit(http, form, field, payload))
        if form.has_upload:
            findings.append(Finding(
                title="File upload field present",
                severity="Info",
                module="upload",
                url=form.action,
                description="This form accepts file uploads. WebSleuth does not upload "
                             "real files; verify manually that the server restricts file "
                             "type, size, and does not serve uploads as executable content.",
                recommendation="Validate file type by content (not extension), store "
                               "uploads outside the webroot, and disable script execution "
                               "in the upload directory.",
            ))
    return findings


def test_url_params(http, url: str, params: list[str]) -> list[Finding]:
    findings = []
    for param in params:
        findings += _test_field(
            http, url, url, param,
            lambda payload, p=param: http.get(_set_url_param(url, p, payload)),
        )
    return findings


def _test_field(http, page_url, target_url, field_name, send) -> list[Finding]:
    findings = []

    # --- Reflected XSS ---
    marker = _build_marker()
    xss_payload = f"{marker}<b>x</b>"
    resp = send(xss_payload)
    if resp is not None and xss_payload in resp.text:
        findings.append(Finding(
            title="Reflected input (possible XSS)", severity="High", module="xss",
            url=target_url, parameter=field_name,
            description="A harmless marker containing HTML was reflected back unescaped.",
            evidence=f"Marker '{xss_payload}' appeared unescaped in the response.",
            cwe="CWE-79", owasp="A03:2021 Injection",
            recommendation="Apply contextual output encoding and a Content-Security-Policy.",
        ))

    # --- SQL injection: error-based ---
    resp_err = send("'")
    if resp_err is not None:
        body_lower = resp_err.text.lower()
        for sig in SQL_ERROR_SIGNATURES:
            if sig in body_lower:
                findings.append(Finding(
                    title="SQL error triggered by injected quote", severity="Critical",
                    module="sqli", url=target_url, parameter=field_name,
                    description="A single quote produced a database error message.",
                    evidence=f"Response contains database error signature: '{sig}'",
                    cwe="CWE-89", owasp="A03:2021 Injection",
                    recommendation="Use parameterized queries/prepared statements and "
                                   "disable verbose error output in production.",
                ))
                break

    # --- SQL injection: boolean-based (best-effort, needs a baseline) ---
    baseline = send("1")
    true_resp = send("1 OR 1=1")
    false_resp = send("1 OR 1=2")
    if baseline is not None and true_resp is not None and false_resp is not None:
        if len(true_resp.text) != len(false_resp.text) and true_resp.text != false_resp.text:
            # Only flag if the "true" response differs meaningfully from the "false" one
            # and the baseline, to reduce false positives from unrelated page noise.
            if abs(len(true_resp.text) - len(baseline.text)) < abs(len(false_resp.text) - len(baseline.text)):
                findings.append(Finding(
                    title="Possible boolean-based SQL injection", severity="High",
                    module="sqli", url=target_url, parameter=field_name,
                    description="Responses to 'OR 1=1' and 'OR 1=2' differ in a way "
                                 "consistent with an unsanitized query.",
                    evidence="Response length differs between always-true and "
                             "always-false boolean payloads.",
                    cwe="CWE-89", owasp="A03:2021 Injection",
                    recommendation="Confirm manually, then use parameterized queries.",
                ))

    # --- SQL injection: time-based (opt-in style, single short probe) ---
    start = time.time()
    resp_sleep = send("1' AND SLEEP(2)-- -")
    elapsed = time.time() - start
    if resp_sleep is not None and elapsed >= 1.8:
        findings.append(Finding(
            title="Possible time-based SQL injection", severity="Critical",
            module="sqli", url=target_url, parameter=field_name,
            description="Injecting a SLEEP(2) payload delayed the response by "
                        f"{elapsed:.1f}s, consistent with the database executing it.",
            evidence=f"Response delayed {elapsed:.1f}s after a SLEEP(2) payload.",
            cwe="CWE-89", owasp="A03:2021 Injection",
            recommendation="Use parameterized queries; a legitimate query should "
                           "never execute attacker-supplied SQL functions.",
        ))

    # --- Server-side template injection ---
    resp_ssti = send(SSTI_PAYLOAD)
    if resp_ssti is not None and SSTI_EXPECTED in resp_ssti.text:
        findings.append(Finding(
            title="Possible server-side template injection (SSTI)", severity="Critical",
            module="ssti", url=target_url, parameter=field_name,
            description="The expression {{7*7}} was evaluated to 49 by the server.",
            evidence="Response contains '49' after submitting '{{7*7}}'.",
            cwe="CWE-1336", owasp="A03:2021 Injection",
            recommendation="Never render user input through a template engine; use "
                           "a logic-less templating mode or escape input.",
        ))

    # --- Open redirect ---
    if field_name.lower() in ("redirect", "url", "next", "return", "returnurl", "dest", "destination"):
        redirect_target = "https://websleuth-redirect-test.invalid/"
        resp_redirect = send(redirect_target)
        if resp_redirect is not None and redirect_target in resp_redirect.headers.get("Location", ""):
            findings.append(Finding(
                title="Open redirect", severity="Medium", module="redirect",
                url=target_url, parameter=field_name,
                description="The parameter controls a redirect target without validating it.",
                evidence=f"Location header pointed to attacker-supplied URL: {redirect_target}",
                cwe="CWE-601", owasp="A01:2021 Broken Access Control",
                recommendation="Validate redirect targets against an allow-list of paths.",
            ))

    return findings
