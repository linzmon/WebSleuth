#!/usr/bin/env python3
"""
WebSleuth - a modular web pentesting framework.

FOR AUTHORIZED SECURITY TESTING ONLY.
Only run this against targets you own or have explicit written
permission to test. Scanning systems without authorization is
illegal in most jurisdictions.

Usage:
    python websleuth.py -u https://example.com --i-have-permission
    python websleuth.py -u https://internal.local --i-have-permission --ca-bundle internal-ca.pem
    python websleuth.py -u https://internal.local --i-have-permission --no-verify-tls
"""

from __future__ import annotations

import argparse
import os
import sys
from urllib.parse import urlparse

import requests

from core.http_client import HttpClient
from core.scope import Scope
from core.cli_output import Reporter
from core.finding import Finding

from modules import fingerprint, direnum, crawler, injection, js_secrets, tls_check, headers_cookies
from reports import generator


def parse_args():
    p = argparse.ArgumentParser(
        description="WebSleuth - modular web pentesting framework (authorized use only).",
    )
    p.add_argument("-u", "--url", required=True, help="Target base URL, e.g. https://example.com")
    p.add_argument("--i-have-permission", action="store_true",
                   help="Confirms you are authorized to scan this target. Required.")
    p.add_argument("--wordlist", default=os.path.join(os.path.dirname(__file__), "wordlists", "common_dirs.txt"),
                   help="Path to the directory/file wordlist.")
    p.add_argument("--threads", type=int, default=10, help="Threads for directory enumeration.")
    p.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between requests (politeness).")
    p.add_argument("--max-pages", type=int, default=30, help="Max pages to crawl.")
    p.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout in seconds.")
    p.add_argument("--ca-bundle", default=None, help="Path to a CA bundle for private/internal sites.")
    p.add_argument("--no-verify-tls", action="store_true",
                   help="Skip TLS verification from the start, no prompt. Use when you "
                        "already know this private/internal site has no resolvable CA.")
    p.add_argument("--auto-fallback-tls", action="store_true",
                   help="If certificate verification fails, proceed without it "
                        "automatically instead of prompting (for CI/scripted runs). "
                        "Still logged as a finding in the report.")
    p.add_argument("--no-subdomains", action="store_true", help="Restrict scope to the exact host only.")
    p.add_argument("--output", default=None, help="Output HTML report path (default: reports/<host>_report.html)")
    p.add_argument("--pdf", action="store_true", help="Also generate a PDF (requires weasyprint).")
    p.add_argument("--skip-dirs", action="store_true", help="Skip directory enumeration.")
    p.add_argument("--skip-crawl", action="store_true", help="Skip crawling/form testing.")
    p.add_argument("--skip-tls", action="store_true", help="Skip TLS certificate checks.")
    p.add_argument("--debug", action="store_true",
                   help="Print the real reason behind failed requests (DNS, TLS, timeout, etc.).")
    return p.parse_args()


def confirm_authorization(args, target_host: str) -> bool:
    if args.i_have_permission:
        return True
    print(f"\nWebSleuth is about to scan: {target_host}")
    print("This tool sends real requests, including injection test payloads, to the target.")
    print("Only proceed if you own this system or have explicit written authorization.\n")
    answer = input("Type 'yes' to confirm you are authorized to scan this target: ").strip().lower()
    return answer == "yes"


def resolve_tls(args, target: str, host: str):
    """
    Decides whether to verify TLS certificates for this scan.

    - http:// targets: not applicable, verification is skipped.
    - --no-verify-tls: skip verification immediately, no probe needed.
    - Otherwise: try a real connection (with --ca-bundle if given). If the
      certificate can't be verified, this is a private/internal site with
      no resolvable CA - exactly the case the framework needs to handle.
      Ask the operator to confirm proceeding without verification, unless
      --auto-fallback-tls was passed for unattended runs.

    Returns (verify_tls: bool, fallback_used: bool).
    """
    if urlparse(target).scheme != "https":
        return True, False
    if args.no_verify_tls:
        return False, True

    probe_verify = args.ca_bundle if args.ca_bundle else True
    try:
        requests.get(target, timeout=args.timeout, verify=probe_verify,
                     headers={"User-Agent": "WebSleuth/1.0 (+authorized-security-scan)"})
        return True, False
    except requests.exceptions.SSLError:
        print(f"\n[!] TLS certificate for {host} could not be verified"
              + (" against the supplied --ca-bundle." if args.ca_bundle else " against the system trust store."))
        print("    This is expected for a private/internal site with no public or available CA.")
        if args.ca_bundle:
            print("    Double-check the --ca-bundle path is actually the issuer for this host.")
        if args.auto_fallback_tls:
            print("    --auto-fallback-tls set: proceeding without certificate verification.\n")
            return False, True
        answer = input("    Proceed WITHOUT certificate verification? (yes/no): ").strip().lower()
        if answer == "yes":
            return False, True
        print("Aborting: certificate could not be verified and was not overridden.")
        sys.exit(1)
    except requests.exceptions.RequestException:
        # Not a certificate problem (DNS, connection refused, timeout). Let the
        # normal scan flow hit this again and report it via --debug.
        return (probe_verify is True), False


def main():
    args = parse_args()
    target = args.url if "://" in args.url else f"https://{args.url}"
    parsed = urlparse(target)
    host = parsed.hostname

    if not confirm_authorization(args, host):
        print("Authorization not confirmed. Exiting.")
        sys.exit(1)

    verify_tls, tls_fallback_used = resolve_tls(args, target, host)
    # Once we've fallen back, a supplied --ca-bundle didn't resolve the issue,
    # so don't hand it to HttpClient as the verify value - force plain False.
    effective_ca_bundle = None if tls_fallback_used else args.ca_bundle
    http = HttpClient(verify_tls=verify_tls, timeout=args.timeout, delay=args.delay,
                       ca_bundle=effective_ca_bundle, debug=args.debug)
    scope = Scope(target, include_subdomains=not args.no_subdomains)

    rep = Reporter(target)
    rep.banner()

    if tls_fallback_used:
        rep.warn("Proceeding without TLS certificate verification (operator-confirmed).")
        rep.add(Finding(
            title="TLS certificate validation disabled for this scan", severity="Medium",
            module="tls_check", url=target,
            description="The operator confirmed proceeding without certificate validation "
                        "after verification failed - typically a private/internal host with "
                        "no public or supplied CA that matches it.",
            recommendation="Supply the correct internal CA bundle with --ca-bundle instead "
                           "of disabling verification, so MITM conditions can still be detected.",
        ))

    # ---------------- Stage 1: Fingerprinting ----------------
    rep.stage("Stage 1: Technology Fingerprinting")
    resp = http.get(target)
    if resp is None:
        rep.error(f"Could not connect to {target}. Aborting.")
        if not args.debug:
            rep.info("Re-run with --debug to see the exact reason (DNS, TLS, timeout, etc.).")
        rep.info("Quick checks: 'curl -v " + target + "', correct hostname in /etc/hosts or DNS, "
                  "and for private hosts with internal certs use --ca-bundle or --no-verify-tls.")
        sys.exit(1)
    techs = fingerprint.fingerprint(http, target, resp.text, resp.headers)
    rep.technologies(techs)

    # Headers and cookies on the landing page
    for f in headers_cookies.check_headers(target, resp.headers):
        rep.add(f)
    cookie_headers = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw.headers, "get_all") else \
        ([resp.headers["Set-Cookie"]] if "Set-Cookie" in resp.headers else [])
    for f in headers_cookies.check_cookies(target, cookie_headers):
        rep.add(f)

    # ---------------- Stage 2: Directory enumeration ----------------
    directories = []
    if not args.skip_dirs:
        rep.stage("Stage 2: Directory Enumeration")
        wordlist = direnum.load_wordlist(args.wordlist)
        rep.info(f"Testing {len(wordlist)} paths with {args.threads} threads...")
        directories, sensitive = direnum.enumerate_directories(http, target, wordlist, threads=args.threads)
        rep.directories(directories)
        for url, severity, reason in sensitive:
            rep.add(Finding(
                title="Sensitive file/path exposed", severity=severity, module="direnum",
                url=url, description=reason, cwe="CWE-538",
                owasp="A05:2021 Security Misconfiguration",
                recommendation="Remove or restrict access to this path.",
            ))

    # ---------------- Stage 3: Crawl + form/input discovery ----------------
    forms = []
    if not args.skip_crawl:
        rep.stage("Stage 3: Crawling & Input Discovery")
        pages, forms = crawler.crawl(http, scope, target, max_pages=args.max_pages)
        rep.info(f"Crawled {len(pages)} page(s), found {len(forms)} form(s) with testable fields.")

        # ---------------- Stage 4: Injection testing ----------------
        rep.stage("Stage 4: Injection Testing (harmless payloads)")
        for form in forms:
            for f in injection.test_form(http, form):
                rep.add(f)
        for page_url in pages:
            params = crawler.extract_url_params(page_url)
            if params:
                for f in injection.test_url_params(http, page_url, params):
                    rep.add(f)

        # ---------------- Stage 5: Sensitive data / secrets scan ----------------
        rep.stage("Stage 5: Sensitive Data & Script Scan")
        for page_url, html in pages.items():
            for f in js_secrets.scan_page_and_scripts(http, page_url, html):
                rep.add(f)

    # ---------------- Stage 6: TLS/certificate check ----------------
    if not args.skip_tls and parsed.scheme == "https":
        rep.stage("Stage 6: TLS / Certificate Check")
        port = parsed.port or 443
        for f in tls_check.check_tls(host, port=port, ca_bundle=effective_ca_bundle, verify=verify_tls):
            rep.add(f)

    # ---------------- Report generation ----------------
    rep.stage("Generating Report")
    output_path = args.output or os.path.join("reports", f"{host}_report.html")
    html_path = generator.generate_html(target, rep.findings, techs, directories, output_path)
    rep.ok(f"HTML report written to {html_path}")

    if args.pdf:
        pdf_path = generator.generate_pdf(html_path, html_path.replace(".html", ".pdf"))
        if pdf_path:
            rep.ok(f"PDF report written to {pdf_path}")
        else:
            rep.warn("PDF generation requires 'weasyprint' (pip install weasyprint). Skipped.")

    rep.finish(report_path=html_path)


if __name__ == "__main__":
    main()
