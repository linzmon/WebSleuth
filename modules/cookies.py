
from http.cookies import SimpleCookie


def analyze_cookies(set_cookie_headers):

    results = []

    for raw_cookie in set_cookie_headers:

        cookie = SimpleCookie()

        try:
            cookie.load(raw_cookie)
        except Exception:
            continue

        for name, morsel in cookie.items():

            attributes = {
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"].lower(),
                "domain": morsel["domain"] or "Not specified",
                "path": morsel["path"] or "Not specified",
                "expires": morsel["expires"] or "Not specified",
                "max_age": morsel["max-age"] or "Not specified"
            }

            findings = []

            if not attributes["secure"]:
                findings.append({
                    "issue": "Secure flag missing",
                    "severity": "Medium",
                    "recommendation": "Set the Secure attribute for cookies used over HTTPS."
                })

            if not attributes["httponly"]:
                findings.append({
                    "issue": "HttpOnly flag missing",
                    "severity": "Medium",
                    "recommendation": "Set HttpOnly for session cookies that do not need JavaScript access."
                })

            if attributes["samesite"] not in ("strict", "lax", "none"):
                findings.append({
                    "issue": "SameSite attribute missing or invalid",
                    "severity": "Low",
                    "recommendation": "Configure an appropriate SameSite policy."
                })

            elif attributes["samesite"] == "none" and not attributes["secure"]:
                findings.append({
                    "issue": "SameSite=None without Secure",
                    "severity": "Medium",
                    "recommendation": "Use Secure when configuring SameSite=None."
                })

            results.append({
                "cookie_name": name,
                "attributes": attributes,
                "findings": findings
            })

    return results
