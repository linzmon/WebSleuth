SEVERITY_WEIGHTS = {
    "Critical": 10,
    "High": 7,
    "Medium": 4,
    "Low": 1,
    "Informational": 0
}


def calculate_risk(vulnerability_result):
    """
    Calculate a project-specific weighted risk score.

    This scoring system is intended for prioritization.
    It is not CVSS and should not be represented as a
    standard vulnerability severity calculation.
    """

    findings = vulnerability_result.get("findings", [])

    severity_counts = {
        severity: 0 for severity in SEVERITY_WEIGHTS
    }

    total_score = 0

    for finding in findings:

        severity = str(
            finding.get("severity", "Informational")
        ).title()

        if severity not in SEVERITY_WEIGHTS:
            severity = "Informational"

        severity_counts[severity] += 1

        total_score += SEVERITY_WEIGHTS[severity]

    total_findings = len(findings)

    # WebSleuth custom risk thresholds.
    if total_score >= 20:
        risk_level = "Critical"

    elif total_score >= 12:
        risk_level = "High"

    elif total_score >= 5:
        risk_level = "Medium"

    elif total_score > 0:
        risk_level = "Low"

    else:
        risk_level = "Informational"

    return {
        "target": vulnerability_result.get(
            "target", "Unknown"
        ),
        "total_findings": total_findings,
        "severity_counts": severity_counts,
        "risk_score": total_score,
        "risk_level": risk_level,
        "scoring_method": (
            "Custom weighted severity score (not CVSS)"
        ),
        "findings": findings
    }
