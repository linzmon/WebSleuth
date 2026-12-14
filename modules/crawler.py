"""
modules/crawler.py
Crawls pages within scope and extracts forms (and their input
fields), plus any file-upload fields, so the injection module knows
exactly what to test.
"""

from __future__ import annotations

from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup


class PageForm:
    def __init__(self, page_url: str, action: str, method: str, inputs: list, has_upload: bool):
        self.page_url = page_url
        self.action = action
        self.method = method.upper()
        self.inputs = inputs          # list of field names (excluding submit/file buttons)
        self.has_upload = has_upload

    def __repr__(self):
        return f"<PageForm {self.method} {self.action} fields={self.inputs}>"


def extract_forms(page_url: str, html: str) -> list[PageForm]:
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = urljoin(page_url, form.get("action", "") or page_url)
        method = form.get("method", "GET")
        inputs, has_upload = [], False
        for field in form.find_all(["input", "textarea", "select"]):
            ftype = (field.get("type") or "text").lower()
            name = field.get("name")
            if not name:
                continue
            if ftype == "file":
                has_upload = True
                continue
            if ftype in ("submit", "button", "hidden", "image", "reset"):
                continue
            inputs.append(name)
        if inputs or has_upload:
            forms.append(PageForm(page_url, action, method, inputs, has_upload))
    return forms


def extract_url_params(url: str) -> list[str]:
    from urllib.parse import parse_qs
    query = urlparse(url).query
    return list(parse_qs(query).keys())


def extract_links(page_url: str, html: str) -> set[str]:
    soup = BeautifulSoup(html, "html.parser")
    links = set()
    for tag in soup.find_all("a", href=True):
        links.add(urljoin(page_url, tag["href"]))
    return links


def crawl(http, scope, start_url: str, max_pages: int = 50):
    """
    Breadth-first crawl within scope.
    Returns (visited_pages: dict[url] -> html, forms: list[PageForm])
    """
    to_visit = [start_url]
    visited: dict[str, str] = {}
    all_forms: list[PageForm] = []

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop(0)
        if url in visited or not scope.in_scope(url):
            continue
        resp = http.get(url)
        if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
            continue
        visited[url] = resp.text
        all_forms.extend(extract_forms(url, resp.text))
        for link in extract_links(url, resp.text):
            clean = link.split("#")[0]
            if clean not in visited and scope.in_scope(clean):
                to_visit.append(clean)

    return visited, all_forms
