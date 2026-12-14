"""
modules/direnum.py
Enumerates directories/files by brute-forcing a wordlist against the
target, using a thread pool for speed while still respecting the
HttpClient's configured delay (politeness) per request.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

SENSITIVE_PATHS = {
    ".git/config": ("High", "Exposed .git directory can leak full source history."),
    ".env": ("Critical", "Exposed .env file often contains credentials and API keys."),
    "backup.zip": ("Medium", "Exposed backup archive may contain source or data."),
    "wp-config.php.bak": ("Critical", "Backup of WordPress config may leak DB credentials."),
    "config.php.bak": ("Critical", "Backup config file may leak credentials."),
    ".DS_Store": ("Low", "Exposed .DS_Store can reveal directory structure."),
    "phpinfo.php": ("Medium", "phpinfo() exposes detailed server configuration."),
}


def load_wordlist(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def enumerate_directories(http, base_url: str, wordlist: list[str], threads: int = 10):
    """
    Returns (results, sensitive_findings)
      results: list of (path, status_code, size)       -- for the CLI table
      sensitive_findings: list of (path, severity, reason)
    """
    base_url = base_url.rstrip("/")
    results = []
    sensitive = []

    def check(word: str):
        url = f"{base_url}/{word.lstrip('/')}"
        resp = http.get(url, allow_redirects=False)
        if resp is None:
            return None
        if resp.status_code in (200, 301, 302, 403):
            return word, url, resp.status_code, len(resp.content)
        return None

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(check, w): w for w in wordlist}
        for future in as_completed(futures):
            outcome = future.result()
            if outcome is None:
                continue
            word, url, status, size = outcome
            results.append((f"/{word}", status, size))
            if word in SENSITIVE_PATHS and status == 200:
                severity, reason = SENSITIVE_PATHS[word]
                sensitive.append((url, severity, reason))

    results.sort(key=lambda r: r[0])
    return results, sensitive
