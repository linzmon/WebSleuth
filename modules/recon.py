import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse


def reconnaissance(target):
    result = {}

    try:
        parsed = urlparse(target)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return {"error": "Invalid HTTP/HTTPS target"}

        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "WebSleuth/0.1"},
            verify=True
        )

        soup = BeautifulSoup(response.text, "html.parser")

        result["target"] = target
        result["final_url"] = response.url
        result["status_code"] = response.status_code
        result["server"] = response.headers.get(
            "Server", "Not disclosed"
        )
        result["content_type"] = response.headers.get(
            "Content-Type", "Unknown"
        )
        result["https"] = response.url.startswith("https://")
        result["title"] = (
            soup.title.get_text(strip=True)
            if soup.title else "No title found"
        )

        result["headers"] = dict(response.headers)
        result["cookies"] = response.raw.headers.getlist("Set-Cookie")

    except requests.RequestException as error:
        result["error"] = str(error)

    return result
