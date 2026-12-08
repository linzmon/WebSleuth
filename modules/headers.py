def analyze_security_headers(headers, scheme="https"):
    """
    Analyse common HTTP security headers.

    HSTS is evaluated only for HTTPS targets because browsers
    process the Strict-Transport-Security header over HTTPS.
    """

    # HTTP header names are case-insensitive.
    headers = {
        str(key).lower(): str(value).strip()
        for key, value in headers.items()
    }

    results = {}

    # 1. Strict-Transport-Security
    hsts = headers.get("strict-transport-security")

    if scheme.lower() != "https":
        results["strict-transport-security"] = {
            "status": "Not Applicable",
            "severity": "Informational",
            "recommendation": (
                "HSTS is evaluated on HTTPS responses. "
                "Assess this header after HTTPS is configured."
            )
        }

    elif not hsts:
        results["strict-transport-security"] = {
            "status": "Missing",
            "severity": "Medium",
            "recommendation": (
                "Configure HSTS with an appropriate max-age."
            )
        }

    elif "max-age=" in hsts.lower():
        results["strict-transport-security"] = {
            "status": "Present",
            "value": hsts
        }

    else:
        results["strict-transport-security"] = {
            "status": "Misconfigured",
            "value": hsts,
            "severity": "Medium",
            "recommendation": "Add a valid max-age directive."
        }

    # 2. Content-Security-Policy
    csp = headers.get("content-security-policy")

    if not csp:
        results["content-security-policy"] = {
            "status": "Missing",
            "severity": "High",
            "recommendation": (
                "Implement a restrictive Content Security Policy."
            )
        }

    elif (
        "default-src" in csp.lower()
        or "script-src" in csp.lower()
    ):
        results["content-security-policy"] = {
            "status": "Present",
            "value": csp
        }

    else:
        results["content-security-policy"] = {
            "status": "Misconfigured",
            "value": csp,
            "severity": "Medium",
            "recommendation": (
                "Review CSP directives and define appropriate "
                "resource restrictions."
            )
        }

    # 3. X-Frame-Options
    x_frame = headers.get("x-frame-options")

    if not x_frame:
        results["x-frame-options"] = {
            "status": "Missing",
            "severity": "Medium",
            "recommendation": (
                "Set DENY or SAMEORIGIN, or configure "
                "CSP frame-ancestors."
            )
        }

    elif x_frame.upper() in ("DENY", "SAMEORIGIN"):
        results["x-frame-options"] = {
            "status": "Present",
            "value": x_frame
        }

    else:
        results["x-frame-options"] = {
            "status": "Misconfigured",
            "value": x_frame,
            "severity": "Medium",
            "recommendation": "Use DENY or SAMEORIGIN."
        }

    # 4. X-Content-Type-Options
    x_content = headers.get("x-content-type-options")

    if not x_content:
        results["x-content-type-options"] = {
            "status": "Missing",
            "severity": "Low",
            "recommendation": (
                "Set X-Content-Type-Options to nosniff."
            )
        }

    elif x_content.lower() == "nosniff":
        results["x-content-type-options"] = {
            "status": "Present",
            "value": x_content
        }

    else:
        results["x-content-type-options"] = {
            "status": "Misconfigured",
            "value": x_content,
            "severity": "Low",
            "recommendation": "Use the value nosniff."
        }

    # 5. Referrer-Policy
    referrer = headers.get("referrer-policy")

    valid_referrer_values = [
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url"
    ]

    if not referrer:
        results["referrer-policy"] = {
            "status": "Missing",
            "severity": "Low",
            "recommendation": (
                "Configure a privacy-conscious Referrer-Policy."
            )
        }

    elif referrer.lower() in valid_referrer_values:
        results["referrer-policy"] = {
            "status": "Present",
            "value": referrer
        }

    else:
        results["referrer-policy"] = {
            "status": "Misconfigured",
            "value": referrer,
            "severity": "Low",
            "recommendation": (
                "Use a valid Referrer-Policy value."
            )
        }

    # 6. Permissions-Policy
    permissions = headers.get("permissions-policy")

    if not permissions:
        results["permissions-policy"] = {
            "status": "Missing",
            "severity": "Low",
            "recommendation": (
                "Restrict browser features that the application "
                "does not require."
            )
        }

    else:
        results["permissions-policy"] = {
            "status": "Present",
            "value": permissions
        }

    return results
