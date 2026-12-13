
# Website Security Toolkit
![Website Security Toolkit](toolkit-menu.png)
## Security Assessment Report

![HTML Security Report](security-report.png)
A Python-based website security assessment tool designed to evaluate HTTP security configurations, TLS protocols, SSL/TLS certificates, and common security weaknesses.

## Features

### HTTP Security Assessment
- HTTP-to-HTTPS redirect checking
- HTTP status and protocol detection
- Security header analysis
- HSTS and CSP checks
- Weak security header value detection
- Information disclosure header detection
- Cookie security flag analysis

### TLS Security Assessment
- TLS version detection
- Cipher suite analysis
- Forward secrecy checks
- Legacy cipher detection
- Certificate verification
- Certificate subject and issuer analysis
- Subject Alternative Name (SAN) inspection
- Certificate validity and expiration checks
- SHA-256 certificate fingerprint
- Certificate chain inspection
- OCSP and CRL extension analysis

### Risk Assessment
- Finding classification
- Critical, High, Medium, Low, and Informational categories
- Risk summary

### Report Generation
- HTML security assessment reports
- JSON security assessment reports
- Structured findings and remediation information

## Project Structure

```text
website-security-toolkit/
│
├── main.py
├── requirement.txt
├── README.md
│
├── modules/
│   ├── header_checker.py
│   ├── ssl_checker.py
│   ├── risk_engine.py
│   └── report_generator.py
│
├── reports/
│   ├── security_report_*.html
│   └── security_report_*.json
│
└── venv/
```

## Requirements

- Python 3
- pip
- Kali Linux or another Linux distribution
- Internet connection for remote assessments

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd website-security-toolkit
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirement.txt
```

## Usage

Start the toolkit:

```bash
python3 main.py
```

Select an assessment:

1. Full Security Assessment
2. HTTP Security Assessment
3. TLS Security Assessment
4. Exit

Enter the authorized website URL when prompted.

## Reports

Full assessments generate reports inside the `reports/` directory:

- HTML: Human-readable security assessment report.
- JSON: Structured assessment results.

## Limitations

- Security checks are preliminary and do not replace a professional penetration test.
- Risk classifications use heuristic rules and are not formal CVSS scores.
- Some security configurations may produce context-dependent findings.
- Certificate revocation checking is limited to the information and mechanisms implemented by the toolkit.
- The toolkit does not establish that a website is free from vulnerabilities.

## Responsible Use

This tool is intended for educational purposes and authorized security assessments.

Only assess websites and systems that you own or have explicit permission to test.

The developer is not responsible for unauthorized or unlawful use.

## Author

Developed as a cybersecurity portfolio project.
