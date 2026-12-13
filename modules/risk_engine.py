
SEVERITY_RULES = {
    "Critical": [],
    "High": [
        "HTTPS connection failed",
        "HTTPS protocol downgrade",
    ],
    "Medium": [
        "Missing Strict-Transport-Security",
        "Missing Content-Security-Policy",
        "Weak security header configuration",
        "Insecure cookie configuration",
        "HTTP-to-HTTPS redirect issue",
        "Server accepts non-PFS RSA key exchange (kRSA)",
    ],
    "Low": [
        "Missing X-Frame-Options",
        "Missing X-Content-Type-Options",
        "Missing Referrer-Policy",
        "Missing Permissions-Policy",
        "Information exposed through",
    ],
    "Informational": [
        "No OCSP URL",
        "Server accepts TLS 1.2 CBC suites",
    ],
}


def classify_severity(finding):
    """Assign a severity level to one security finding."""

    title = finding.get("title", "")

    for severity, rules in SEVERITY_RULES.items():
        for rule in rules:
            if title.startswith(rule):
                return severity

    return "Informational"


def classify_findings(findings):
    """Add severity to all findings and return the updated list."""

    classified = []

    for finding in findings:
        updated_finding = finding.copy()
        updated_finding["severity"] = classify_severity(finding)
        classified.append(updated_finding)

    return classified


def calculate_risk_summary(findings):
    """Count findings by severity."""

    summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    for finding in findings:
        severity = finding.get("severity", "Informational")
        summary[severity] += 1

    return summary
