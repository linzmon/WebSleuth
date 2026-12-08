import requests
import re
import time

from bs4 import BeautifulSoup
from urllib.parse import (
    urljoin,
    urlparse,
    urldefrag,
    parse_qs
)
from urllib.robotparser import RobotFileParser


MAX_JS_FILES = 10
MAX_JS_SIZE = 1_000_000  # 1 MB
MAX_REDIRECTS = 5


def get_origin(url):
    """Return scheme, hostname and effective port."""

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        return None

    if not parsed.hostname:
        return None

    if parsed.username or parsed.password:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname.lower().rstrip(".")

    if port is None:
        port = 443 if scheme == "https" else 80

    return scheme, hostname, port


def is_in_scope(url, allowed_origin):
    """Check whether a URL belongs to the exact target origin."""

    return get_origin(url) == allowed_origin


def safe_get(
    session,
    url,
    allowed_origin,
    timeout=10,
    stream=False,
    request_delay=0
):
    """Follow redirects manually and reject out-of-scope destinations."""

    current_url = url

    for redirect_count in range(MAX_REDIRECTS + 1):

        if not is_in_scope(current_url, allowed_origin):
            return None, "URL is outside the authorized origin"

        # Apply the configured minimum interval before each HTTP request.
        if request_delay > 0:
            time.sleep(request_delay)

        response = session.get(
            current_url,
            timeout=timeout,
            allow_redirects=False,
            verify=True,
            stream=stream
        )

        if response.status_code not in (301, 302, 303, 307, 308):
            return response, None

        location = response.headers.get("Location")

        if not location:
            response.close()
            return None, "Redirect response has no Location header"

        next_url = urljoin(current_url, location)
        next_url, _ = urldefrag(next_url)

        response.close()

        if not is_in_scope(next_url, allowed_origin):
            return None, (
                "Redirect blocked: destination is outside authorized origin"
            )

        if redirect_count == MAX_REDIRECTS:
            return None, "Maximum redirect limit exceeded"

        current_url = next_url

    return None, "Redirect handling failed"


def check_robots_txt(session, start_url, allowed_origin):
    """Fetch and parse robots.txt for WebSleuth."""

    robots_url = urljoin(start_url, "/robots.txt")

    result = {
        "url": robots_url,
        "status": "not_checked",
        "rules": [],
        "crawl_delay": None,
        "error": None
    }

    parser = RobotFileParser()

    try:
        response, error = safe_get(
            session,
            robots_url,
            allowed_origin
        )

        if error:
            result["status"] = "unavailable"
            result["error"] = error
            return parser, result

        with response:

            result["http_status"] = response.status_code

            if response.status_code == 404:
                result["status"] = "not_found"
                parser.parse([])
                return parser, result

            if response.status_code != 200:
                result["status"] = "unavailable"
                result["error"] = (
                    f"HTTP status {response.status_code}"
                )
                return parser, result

            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if (
                "text/plain" not in content_type
                and "text/" not in content_type
            ):
                result["status"] = "invalid_content_type"
                result["error"] = (
                    "robots.txt is not served as text"
                )
                return parser, result

            lines = response.text.splitlines()

            parser.parse(lines)

            result["status"] = "loaded"

            # RobotFileParser selects the group matching WebSleuth.
            # Invalid or missing Crawl-delay directives return None.
            try:
                result["crawl_delay"] = parser.crawl_delay("WebSleuth")
            except (AttributeError, TypeError, ValueError):
                result["crawl_delay"] = None

            for line in lines:

                clean_line = line.split("#", 1)[0].strip()

                if not clean_line or ":" not in clean_line:
                    continue

                directive, value = clean_line.split(":", 1)

                directive = directive.strip().lower()
                value = value.strip()

                if directive in (
                    "user-agent",
                    "allow",
                    "disallow",
                    "crawl-delay"
                ):
                    result["rules"].append({
                        "directive": directive,
                        "value": value
                    })

    except requests.RequestException as error:

        result["status"] = "unavailable"
        result["error"] = str(error)

    return parser, result


def extract_js_endpoints(
    script_text,
    base_url,
    allowed_origin
):
    """Extract common API endpoint patterns from JavaScript."""

    patterns = [
        r"""\bfetch\s*\(\s*(['"`])([^'"`]+)\1""",

        r"""\baxios\.(?:get|post|put|patch|delete)\s*\(\s*(['"`])([^'"`]+)\1""",

        r"""\.open\s*\(\s*(['"`])(?:GET|POST|PUT|PATCH|DELETE)\1\s*,\s*(['"`])([^'"`]+)\3""",

        r"""(['"`])(/api/[^'"`\s]+)\1"""
    ]

    endpoints = set()

    for pattern in patterns:

        matches = re.findall(
            pattern,
            script_text,
            re.IGNORECASE
        )

        for match in matches:

            endpoint = match[-1]

            absolute_url = urljoin(base_url, endpoint)
            absolute_url, _ = urldefrag(absolute_url)

            if is_in_scope(absolute_url, allowed_origin):
                endpoints.add(absolute_url)

    return sorted(endpoints)


def add_parameters(url, inventory):
    """Add query parameters to the central inventory."""

    query = parse_qs(
        urlparse(url).query,
        keep_blank_values=True
    )

    for key, values in query.items():

        if key not in inventory:
            inventory[key] = []

        for value in values:

            if value not in inventory[key]:
                inventory[key].append(value)


def crawl_website(start_url, max_pages=10, delay=1):

    start_url, _ = urldefrag(start_url)

    allowed_origin = get_origin(start_url)

    if allowed_origin is None:
        return {"error": "Invalid target URL"}

    if max_pages < 1:
        return {"error": "max_pages must be at least 1"}

    if delay < 0:
        return {"error": "delay cannot be negative"}

    visited = set()
    discovered = set()
    queue = [start_url]

    parameter_inventory = {}
    results = []
    blocked_urls = []

    session = requests.Session()

    session.headers.update({
        "User-Agent": "WebSleuth/0.1"
    })

    try:

        # --------------------------------
        # 1. Read robots.txt
        # --------------------------------

        robots_parser, robots_info = check_robots_txt(
            session,
            start_url,
            allowed_origin
        )

        # Use whichever delay is longer: the user setting or robots.txt.
        robots_delay = robots_info.get("crawl_delay") or 0
        try:
            robots_delay = max(0, float(robots_delay))
        except (TypeError, ValueError):
            robots_delay = 0

        effective_delay = max(float(delay), robots_delay)

        # --------------------------------
        # 2. Start crawling
        # --------------------------------

        while queue and len(visited) < max_pages:

            current_url = queue.pop(0)
            current_url, _ = urldefrag(current_url)

            if current_url in visited:
                continue

            if not is_in_scope(current_url, allowed_origin):
                continue

            # Respect robots.txt before requesting a page.
            # This project uses a conservative fail-closed policy.

            if robots_info["status"] not in ("loaded", "not_found"):

                blocked_urls.append({
                    "url": current_url,
                    "reason": "robots.txt unavailable or invalid"
                })

                continue

            if not robots_parser.can_fetch(
                "WebSleuth",
                current_url
            ):

                blocked_urls.append({
                    "url": current_url,
                    "reason": "Disallowed by robots.txt"
                })

                continue

            visited.add(current_url)

            try:

                response, redirect_error = safe_get(
                    session,
                    current_url,
                    allowed_origin,
                    request_delay=effective_delay
                )

                if redirect_error:

                    results.append({
                        "url": current_url,
                        "error": redirect_error
                    })

                    continue

                with response:

                    content_type = response.headers.get(
                        "Content-Type", ""
                    )

                    page_url = response.url

                    page_data = {
                        "url": current_url,
                        "final_url": page_url,
                        "status_code": response.status_code,
                        "content_type": content_type,
                        "links": [],
                        "forms": [],
                        "query_parameters": {},
                        "javascript_files": [],
                        "javascript_endpoints": [],
                        "javascript_errors": []
                    }

                    current_query = parse_qs(
                        urlparse(current_url).query,
                        keep_blank_values=True
                    )

                    page_data["query_parameters"] = {
                        key: len(values)
                        for key, values in current_query.items()
                    }

                    add_parameters(
                        current_url,
                        parameter_inventory
                    )

                    if "text/html" not in content_type.lower():

                        results.append(page_data)
                        continue

                    soup = BeautifulSoup(
                        response.text,
                        "html.parser"
                    )

                    # --------------------------------
                    # 3. Analyze inline JavaScript
                    # --------------------------------

                    js_files_seen = set()

                    for script in soup.find_all("script"):

                        script_src = script.get("src")

                        if script_src:

                            js_url = urljoin(
                                page_url,
                                script_src
                            )

                            js_url, _ = urldefrag(js_url)

                            if (
                                is_in_scope(js_url, allowed_origin)
                                and js_url not in js_files_seen
                            ):

                                js_files_seen.add(js_url)

                                page_data["javascript_files"].append(
                                    js_url
                                )

                        script_text = (
                            script.string or script.get_text()
                        )

                        if script_text:

                            endpoints = extract_js_endpoints(
                                script_text,
                                page_url,
                                allowed_origin
                            )

                            for endpoint in endpoints:

                                if endpoint not in page_data["javascript_endpoints"]:

                                    page_data["javascript_endpoints"].append(
                                        endpoint
                                    )

                                    add_parameters(
                                        endpoint,
                                        parameter_inventory
                                    )

                    # --------------------------------
                    # 4. Download external JS files
                    # --------------------------------

                    for js_url in page_data["javascript_files"][:MAX_JS_FILES]:

                        try:

                            js_response, js_redirect_error = safe_get(
                                session,
                                js_url,
                                allowed_origin,
                                stream=True,
                                request_delay=effective_delay
                            )

                            if js_redirect_error:

                                page_data["javascript_errors"].append({
                                    "url": js_url,
                                    "error": js_redirect_error
                                })

                                continue

                            with js_response:

                                js_response.raise_for_status()

                                js_final_url = js_response.url

                                declared_size = js_response.headers.get(
                                    "Content-Length"
                                )

                                if declared_size:

                                    try:

                                        if int(declared_size) > MAX_JS_SIZE:

                                            page_data["javascript_errors"].append({
                                                "url": js_url,
                                                "error": "JavaScript file exceeds size limit"
                                            })

                                            continue

                                    except ValueError:
                                        pass

                                chunks = []
                                total_size = 0
                                too_large = False

                                for chunk in js_response.iter_content(
                                    chunk_size=8192
                                ):

                                    if not chunk:
                                        continue

                                    total_size += len(chunk)

                                    if total_size > MAX_JS_SIZE:
                                        too_large = True
                                        break

                                    chunks.append(chunk)

                                if too_large:

                                    page_data["javascript_errors"].append({
                                        "url": js_url,
                                        "error": "JavaScript file exceeds size limit"
                                    })

                                    continue

                                js_content = b"".join(chunks).decode(
                                    "utf-8",
                                    errors="replace"
                                )

                            endpoints = extract_js_endpoints(
                                js_content,
                                js_final_url,
                                allowed_origin
                            )

                            for endpoint in endpoints:

                                if endpoint not in page_data["javascript_endpoints"]:

                                    page_data["javascript_endpoints"].append(
                                        endpoint
                                    )

                                    add_parameters(
                                        endpoint,
                                        parameter_inventory
                                    )

                        except requests.RequestException as error:

                            page_data["javascript_errors"].append({
                                "url": js_url,
                                "error": str(error)
                            })

                    # --------------------------------
                    # 5. Internal link discovery
                    # --------------------------------

                    for link in soup.find_all("a", href=True):

                        absolute_url = urljoin(
                            page_url,
                            link["href"]
                        )

                        absolute_url, _ = urldefrag(absolute_url)

                        if is_in_scope(
                            absolute_url,
                            allowed_origin
                        ):

                            if absolute_url not in page_data["links"]:
                                page_data["links"].append(absolute_url)

                            add_parameters(
                                absolute_url,
                                parameter_inventory
                            )

                            if (
                                absolute_url not in visited
                                and absolute_url not in discovered
                                and len(visited) + len(queue) < max_pages
                            ):

                                discovered.add(absolute_url)
                                queue.append(absolute_url)

                    # --------------------------------
                    # 6. HTML form discovery
                    # --------------------------------

                    for form in soup.find_all("form"):

                        form_action = form.get("action", "")

                        form_method = form.get(
                            "method", "GET"
                        ).upper()

                        action_url = urljoin(
                            page_url,
                            form_action
                        )

                        action_url, _ = urldefrag(action_url)

                        if not is_in_scope(
                            action_url,
                            allowed_origin
                        ):
                            continue

                        form_data = {
                            "action": action_url,
                            "method": form_method,
                            "fields": []
                        }

                        for field in form.find_all(
                            ["input", "textarea", "select", "button"]
                        ):

                            field_data = {
                                "tag": field.name,
                                "name": field.get("name"),
                                "type": field.get(
                                    "type",
                                    "text" if field.name == "input"
                                    else field.name
                                ),
                                "required": field.has_attr("required")
                            }

                            form_data["fields"].append(field_data)

                        page_data["forms"].append(form_data)

                        if form_method == "GET":

                            add_parameters(
                                action_url,
                                parameter_inventory
                            )

                    page_data["javascript_endpoints"] = sorted(
                        set(page_data["javascript_endpoints"])
                    )

                    results.append(page_data)

            except requests.RequestException as error:

                results.append({
                    "url": current_url,
                    "error": str(error)
                })

    finally:
        session.close()

    return {
        "target": start_url,
        "robots_txt": robots_info,
        "blocked_urls": blocked_urls,
        "pages_crawled": len(visited),
        "results": results,
        "discovered_urls": sorted(discovered),
        "parameter_inventory": parameter_inventory
    }
