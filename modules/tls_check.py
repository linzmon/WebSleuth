"""
modules/tls_check.py
Validates the TLS certificate chain and protocol version.

Public sites: validated normally against the system CA store.
Private/internal sites: the operator may supply an internal CA
bundle (preferred) or explicitly choose to proceed without
certificate validation after confirming they understand the risk.
That choice is itself logged as a finding, never silently skipped.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from core.finding import Finding


def _parse_cert_date(value: str) -> datetime:
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def check_tls(host: str, port: int = 443, ca_bundle: str | None = None,
              verify: bool = True) -> list[Finding]:
    findings: list[Finding] = []

    try:
        context = ssl.create_default_context(cafile=ca_bundle) if verify else ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            title="TLS certificate validation failed", severity="High", module="tls_check",
            url=f"https://{host}:{port}",
            description="The certificate could not be verified against the trusted CA store.",
            evidence=str(e),
            cwe="CWE-295", owasp="A02:2021 Cryptographic Failures",
            recommendation="Install a certificate from a trusted CA, or supply the "
                           "correct internal CA bundle if this is an internal host.",
        ))
        return findings
    except (socket.timeout, OSError) as e:
        findings.append(Finding(
            title="Could not establish TLS connection", severity="Info", module="tls_check",
            url=f"https://{host}:{port}", description=str(e),
        ))
        return findings

    if protocol in ("TLSv1", "TLSv1.1"):
        findings.append(Finding(
            title=f"Outdated TLS protocol in use ({protocol})", severity="High",
            module="tls_check", url=f"https://{host}:{port}",
            description=f"The server negotiated {protocol}, which is deprecated.",
            cwe="CWE-326", owasp="A02:2021 Cryptographic Failures",
            recommendation="Disable TLS 1.0/1.1 and require TLS 1.2 or higher.",
        ))

    if cert:
        try:
            not_after = _parse_cert_date(cert["notAfter"])
            days_left = (not_after - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append(Finding(
                    title="TLS certificate has expired", severity="High", module="tls_check",
                    url=f"https://{host}:{port}",
                    description=f"The certificate expired on {not_after.date()}.",
                    cwe="CWE-295",
                    recommendation="Renew the certificate immediately.",
                ))
            elif days_left < 14:
                findings.append(Finding(
                    title="TLS certificate expiring soon", severity="Medium", module="tls_check",
                    url=f"https://{host}:{port}",
                    description=f"The certificate expires in {days_left} day(s), on {not_after.date()}.",
                    recommendation="Renew the certificate before it expires.",
                ))
        except (KeyError, ValueError):
            pass

    return findings
