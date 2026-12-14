"""
core/finding.py
The single data structure every module uses to report a result.
Keeping this in one place means the CLI reporter, the HTML/PDF
generator and the JSON export all stay in sync automatically.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass
class Finding:
    title: str
    severity: str                  # Critical / High / Medium / Low / Info
    module: str                    # e.g. "xss", "js_secrets", "tls_check"
    url: str
    description: str = ""
    parameter: str | None = None   # vulnerable field, if any
    evidence: str | None = None    # short snippet of request/response
    cwe: str | None = None         # e.g. "CWE-79"
    owasp: str | None = None       # e.g. "A03:2021 Injection"
    recommendation: str | None = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def sort_key(self) -> int:
        return SEVERITY_ORDER.index(self.severity) if self.severity in SEVERITY_ORDER else 99
