"""
core/http_client.py
A thin wrapper around requests.Session that every module shares, so
rate limiting, timeouts, the User-Agent and TLS verification are
configured in exactly one place.
"""

from __future__ import annotations

import time
import urllib3
import requests


class HttpClient:
    def __init__(
        self,
        verify_tls: bool = True,
        timeout: float = 8.0,
        delay: float = 0.0,
        user_agent: str = "WebSleuth/1.0 (+authorized-security-scan)",
        ca_bundle: str | None = None,
        debug: bool = False,
    ):
        self.timeout = timeout
        self.delay = delay
        self.verify = ca_bundle if ca_bundle else verify_tls
        self.debug = debug
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

        if not verify_tls:
            # The operator explicitly chose to scan without certificate
            # validation (e.g. an internal host with a private CA they
            # couldn't supply). Silence the noisy per-request warning
            # since this was a deliberate, logged choice.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _throttle(self) -> None:
        if self.delay > 0:
            time.sleep(self.delay)

    def get(self, url: str, **kwargs) -> requests.Response | None:
        self._throttle()
        try:
            return self.session.get(url, timeout=self.timeout, verify=self.verify, **kwargs)
        except requests.RequestException as e:
            self._report_error(url, e)
            return None

    def post(self, url: str, data=None, **kwargs) -> requests.Response | None:
        self._throttle()
        try:
            return self.session.post(url, data=data, timeout=self.timeout, verify=self.verify, **kwargs)
        except requests.RequestException as e:
            self._report_error(url, e)
            return None

    def _report_error(self, url: str, exc: Exception) -> None:
        if not self.debug:
            return
        reason = str(exc)
        hint = ""
        if "NameResolutionError" in reason or "nodename nor servname" in reason or "Name or service not known" in reason:
            hint = "DNS could not resolve this hostname. Check it's in /etc/hosts, your internal DNS, or your VPN is connected."
        elif "CERTIFICATE_VERIFY_FAILED" in reason or isinstance(exc, requests.exceptions.SSLError):
            hint = "TLS certificate validation failed. For a private/internal site, use --ca-bundle <path> or --no-verify-tls."
        elif "Connection refused" in reason:
            hint = "Connection refused - the host is reachable but nothing is listening on that port, or a firewall is blocking it."
        elif isinstance(exc, requests.exceptions.ConnectTimeout) or isinstance(exc, requests.exceptions.ReadTimeout):
            hint = "Request timed out. The host may be unreachable, slow, or blocking this traffic. Try raising --timeout."
        print(f"[debug] Request to {url} failed: {reason}")
        if hint:
            print(f"[debug] Likely cause: {hint}")
