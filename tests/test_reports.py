import json

from reports.report import generate_reports


def sample_assessment():
    return {
        "target": "http://example.com",
        "total_findings": 1,
        "severity_counts": {
            "High": 1,
            "Medium": 0,
            "Low": 0,
            "Informational": 0
        },
        "risk_score": 7,
        "risk_level": "High",
        "scoring_method": "Custom weighted severity score (not CVSS)",
        "findings": [
            {
                "title": "Missing Content-Security-Policy",
                "category": "Security Headers",
                "severity": "High",
                "description": "The target does not provide a Content-Security-Policy header.",
                "evidence": "content-security-policy: Missing",
                "recommendation": "Configure a restrictive Content Security Policy."
            }
        ]
    }


def test_json_report_generation(tmp_path):
    assessment = sample_assessment()

    paths = generate_reports(assessment, output_dir=str(tmp_path))

    json_file = tmp_path / "websleuth_report.json"

    assert json_file.exists()
    assert paths["json"] == str(json_file)

    with open(json_file, encoding="utf-8") as file:
        report = json.load(file)

    assert report["tool"] == "WebSleuth"
    assert report["assessment"]["target"] == "http://example.com"
    assert report["assessment"]["risk_level"] == "High"


def test_html_report_generation(tmp_path):
    assessment = sample_assessment()

    paths = generate_reports(assessment, output_dir=str(tmp_path))

    html_file = tmp_path / "websleuth_report.html"

    assert html_file.exists()
    assert paths["html"] == str(html_file)

    html_content = html_file.read_text(encoding="utf-8")

    assert "WebSleuth" in html_content
    assert "http://example.com" in html_content
    assert "High" in html_content
    assert "Missing Content-Security-Policy" in html_content
    assert "Configure a restrictive Content Security Policy." in html_content


def test_html_report_escapes_untrusted_content(tmp_path):
    assessment = sample_assessment()

    assessment["findings"][0]["title"] = "<script>alert(1)</script>"

    generate_reports(assessment, output_dir=str(tmp_path))

    html_file = tmp_path / "websleuth_report.html"
    html_content = html_file.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_content
