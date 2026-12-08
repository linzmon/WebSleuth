from modules.risk import calculate_risk


def test_risk_score_calculation():
    vulnerability_result = {
        "target": "http://example.com",
        "findings": [
            {"severity": "High"},
            {"severity": "Medium"},
            {"severity": "Low"}
        ]
    }

    result = calculate_risk(vulnerability_result)

    assert result["risk_score"] == 12
    assert result["risk_level"] == "High"
    assert result["total_findings"] == 3


def test_severity_counts():
    vulnerability_result = {
        "target": "http://example.com",
        "findings": [
            {"severity": "High"},
            {"severity": "High"},
            {"severity": "Medium"},
            {"severity": "Informational"}
        ]
    }

    result = calculate_risk(vulnerability_result)

    assert result["severity_counts"]["High"] == 2
    assert result["severity_counts"]["Medium"] == 1
    assert result["severity_counts"]["Informational"] == 1


def test_empty_findings():
    vulnerability_result = {
        "target": "http://example.com",
        "findings": []
    }

    result = calculate_risk(vulnerability_result)

    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Informational"


def test_unknown_severity_defaults_to_informational():
    vulnerability_result = {
        "target": "http://example.com",
        "findings": [
            {"severity": "Unknown"}
        ]
    }

    result = calculate_risk(vulnerability_result)

    assert result["risk_score"] == 0
    assert result["severity_counts"]["Informational"] == 1
