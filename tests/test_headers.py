from modules.headers import analyze_security_headers


def test_hsts_not_applicable_for_http():
    result = analyze_security_headers({}, scheme="http")

    assert result["strict-transport-security"]["status"] == "Not Applicable"


def test_missing_security_headers():
    result = analyze_security_headers({}, scheme="https")

    assert result["strict-transport-security"]["status"] == "Missing"
    assert result["content-security-policy"]["status"] == "Missing"
    assert result["x-frame-options"]["status"] == "Missing"
    assert result["x-content-type-options"]["status"] == "Missing"


def test_valid_hsts_header():
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
    }

    result = analyze_security_headers(headers, scheme="https")

    assert result["strict-transport-security"]["status"] == "Present"


def test_header_names_are_case_insensitive():
    headers = {
        "CONTENT-SECURITY-POLICY": "default-src 'self'",
        "X-FRAME-OPTIONS": "DENY",
        "X-CONTENT-TYPE-OPTIONS": "nosniff"
    }

    result = analyze_security_headers(headers, scheme="https")

    assert result["content-security-policy"]["status"] == "Present"
    assert result["x-frame-options"]["status"] == "Present"
    assert result["x-content-type-options"]["status"] == "Present"
