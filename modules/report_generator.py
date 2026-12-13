import json

from datetime import datetime, timezone
from html import escape
from pathlib import Path


def get_recommendation(finding):
    """Return a remediation recommendation for a finding."""

    title = finding.get("title", "")

    recommendations = {
        "HTTPS connection failed":
            "Configure a valid HTTPS service and verify TLS connectivity.",

        "HTTPS protocol downgrade":
            "Ensure all website traffic remains on HTTPS.",

        "HTTP-to-HTTPS redirect issue":
            "Configure HTTP requests to redirect permanently to HTTPS.",

        "Missing Strict-Transport-Security":
            "Implement the Strict-Transport-Security header with an appropriate max-age.",

        "Missing Content-Security-Policy":
            "Implement a restrictive Content-Security-Policy based on application requirements.",

        "Missing X-Frame-Options":
            "Configure X-Frame-Options or an appropriate frame-ancestors CSP directive.",

        "Missing X-Content-Type-Options":
            "Configure X-Content-Type-Options: nosniff.",

        "Missing Referrer-Policy":
            "Configure an appropriate Referrer-Policy.",

        "Missing Permissions-Policy":
            "Restrict browser features that the application does not require.",

        "Weak security header configuration":
            "Review the affected security header and remove unsafe or unnecessary directives.",

        "Information exposed through":
            "Review exposed server information and minimize unnecessary technology disclosure.",

        "Insecure cookie configuration":
            "Configure Secure, HttpOnly, and appropriate SameSite attributes on cookies.",

        "Server accepts non-PFS RSA key exchange (kRSA)":
            "Disable static RSA key exchange and prefer forward-secret cipher suites.",

        "No OCSP URL in certificate":
            "Review the certificate authority's revocation-checking mechanisms.",

        "Server accepts TLS 1.2 CBC suites":
            "Prefer modern authenticated encryption cipher suites such as AES-GCM."
    }

    for key, recommendation in recommendations.items():
        if title.startswith(key):
            return recommendation

    return "Review this finding and apply the appropriate security remediation."


def generate_html_report(results, output_dir="reports"):
    """Generate a standalone HTML security assessment report."""

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    target = results.get("target", "Unknown")
    findings = results.get("findings", [])
    risk_summary = results.get("risk_summary", {})

    generated_at = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    total_findings = len(findings)

    severity_colors = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#2563eb",
        "Informational": "#64748b"
    }

    summary_cards = ""

    for severity, color in severity_colors.items():
        count = risk_summary.get(severity, 0)

        summary_cards += f"""
        <div class="card">
            <h3 style="color:{color}">{escape(severity)}</h3>
            <p>{count}</p>
        </div>
        """

    findings_html = ""

    if findings:
        for index, finding in enumerate(findings, start=1):

            severity = finding.get("severity", "Informational")
            color = severity_colors.get(severity, "#64748b")

            title = escape(str(finding.get("title", "Unknown finding")))
            category = escape(str(finding.get("category", "Uncategorized")))
            status = escape(str(finding.get("status", "Unknown")))
            evidence = escape(str(finding.get("evidence", "No evidence available")))
            recommendation = escape(get_recommendation(finding))

            findings_html += f"""
            <div class="finding">
                <h3>{index}. {title}</h3>

                <p>
                    <strong>Severity:</strong>
                    <span style="color:{color}">{escape(severity)}</span>
                </p>

                <p><strong>Category:</strong> {category}</p>
                <p><strong>Status:</strong> {status}</p>

                <p><strong>Evidence:</strong></p>
                <pre>{evidence}</pre>

                <p><strong>Recommendation:</strong></p>
                <p>{recommendation}</p>
            </div>
            """
    else:
        findings_html = "<p>No security findings were recorded.</p>"

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">

        <title>Website Security Assessment Report</title>

        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #f1f5f9;
                color: #1e293b;
                margin: 0;
                padding: 30px;
            }}

            .container {{
                max-width: 1000px;
                margin: auto;
            }}

            header {{
                background: #0f172a;
                color: white;
                padding: 30px;
                border-radius: 10px;
            }}

            h1 {{
                margin-top: 0;
            }}

            .section {{
                background: white;
                padding: 25px;
                margin-top: 20px;
                border-radius: 10px;
            }}

            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
                gap: 15px;
            }}

            .card {{
                background: #f8fafc;
                padding: 15px;
                text-align: center;
                border-radius: 8px;
            }}

            .card p {{
                font-size: 28px;
                font-weight: bold;
            }}

            .finding {{
                border: 1px solid #cbd5e1;
                padding: 20px;
                margin-top: 15px;
                border-radius: 8px;
                overflow-wrap: anywhere;
            }}

            pre {{
                background: #f1f5f9;
                padding: 12px;
                white-space: pre-wrap;
                overflow-wrap: anywhere;
            }}

            footer {{
                text-align: center;
                margin-top: 30px;
                color: #64748b;
            }}

            @media print {{
                body {{ background: white; padding: 0; }}
                .section, header, .finding {{ break-inside: avoid; }}
            }}
        </style>
    </head>

    <body>
        <div class="container">

            <header>
                <h1>Website Security Assessment</h1>
                <p><strong>Target:</strong> {escape(str(target))}</p>
                <p><strong>Generated:</strong> {generated_at}</p>
                <p><strong>Assessment Status:</strong>
                    {escape(str(results.get("status", "Unknown"))).upper()}
                </p>
                <p><strong>Total Findings:</strong> {total_findings}</p>
            </header>

            <div class="section">
                <h2>Risk Summary</h2>
                <div class="cards">
                    {summary_cards}
                </div>
            </div>

            <div class="section">
                <h2>Security Findings</h2>
                {findings_html}
            </div>

            <footer>
                Generated by Website Security Toolkit
            </footer>

        </div>
    </body>
    </html>
    """

    safe_target = "".join(
        character if character.isalnum() or character in "-_"
        else "_"
        for character in str(target)
    )

    filename = f"security_report_{safe_target}.html"
    report_path = Path(output_dir) / filename

    report_path.write_text(html_content, encoding="utf-8")

    print(f"\n[+] HTML report generated: {report_path}")

    return str(report_path)


def generate_json_report(results, output_dir="reports"):
    """Generate a machine-readable JSON security assessment report."""

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    target = results.get("target", "Unknown")

    safe_target = "".join(
        character if character.isalnum() or character in "-_"
        else "_"
        for character in str(target)
    )

    filename = f"security_report_{safe_target}.json"
    report_path = Path(output_dir) / filename

    report_data = {
        "tool": "Website Security Toolkit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "assessment_status": results.get("status", "Unknown"),
        "summary": results.get("summary", {}),
        "risk_summary": results.get("risk_summary", {}),
        "findings": results.get("findings", []),
        "http_assessment": results.get("http_assessment", {}),
        "tls_assessment": results.get("tls_assessment", {})
    }

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    print(f"[+] JSON report generated: {report_path}")

    return str(report_path)
