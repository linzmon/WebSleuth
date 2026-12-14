"""
core/scope.py
Keeps every request inside the authorized target. Nothing in
WebSleuth should ever follow a link off this domain.
"""

from __future__ import annotations

from urllib.parse import urlparse


class Scope:
    def __init__(self, base_url: str, include_subdomains: bool = True):
        parsed = urlparse(base_url if "://" in base_url else f"https://{base_url}")
        if not parsed.netloc:
            raise ValueError(f"Could not parse target URL: {base_url}")
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.host = parsed.hostname or ""
        self.include_subdomains = include_subdomains

    def in_scope(self, url: str) -> bool:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            return False
        if not host:
            return False
        if host == self.host:
            return True
        if self.include_subdomains and host.endswith("." + self.host):
            return True
        return False
