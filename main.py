
"""
Website Security Toolkit
Central controller for HTTP and TLS security assessments.

Only scan websites you own or have explicit permission to test.
"""

import ipaddress
import re
from urllib.parse import urlparse

from modules.header_checker import check_headers
from modules.ssl_checker import check_ssl_certificate
from modules.risk_engine import classify_findings, calculate_risk_summary
from modules.report_generator import generate_html_report, generate_json_report

# --------------------------------------------------
# Configuration
# --------------------------------------------------

DEFAULT_PORT = 443
TIMEOUT_MESSAGE = "The connection timed out."

HOST_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


# --------------------------------------------------
# Display
# --------------------------------------------------

def display_banner():
    print("\n" + "=" * 55)
    print("          WEBSITE SECURITY TOOLKIT")
    print("=" * 55)
    print(" HTTP Security | TLS Security | Certificate Analysis")
    print("=" * 55)


def display_menu():
    print("\n[1] Full Security Assessment")
    print("[2] HTTP Security Assessment")
    print("[3] TLS Security Assessment")
    print("[4] Exit")
    print("-" * 55)


# --------------------------------------------------
# Target validation
# --------------------------------------------------

def validate_host(host):
    """Validate an IP address, localhost, or DNS hostname."""

    if not host:
        return False

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    if host.lower() == "localhost":
        return True

    return bool(HOST_PATTERN.fullmatch(host))



def parse_target(raw):
    """
    Normalize and validate user input.

    Accepted examples:
        example.com
        example.com:8443
        https://example.com
        https://example.com:8443/path
        192.168.1.10

    Returns a normalized HTTPS URL or None.
    """

    if not isinstance(raw, str):
        return None

    raw = raw.strip()

    if not raw:
        return None

    # Reject whitespace inside the URL.
    if any(char.isspace() for char in raw):
        return None

    # Add a scheme for inputs without one.
    if "://" not in raw:
        raw = "//" + raw

    try:
        parsed = urlparse(raw)

        # Only HTTP and HTTPS inputs are accepted.
        if parsed.scheme not in ("", "http", "https"):
            return None

        # Reject embedded credentials.
        if parsed.username is not None or parsed.password is not None:
            return None

        host = parsed.hostname
        port = parsed.port

    except ValueError:
        return None

    # Validate the hostname or IP address.
    if not validate_host(host):
        return None

    # Validate the port.
    if port is not None and not (1 <= port <= 65535):
        return None

    # Construct a safe network authority.
    try:
        ip = ipaddress.ip_address(host)
        authority_host = f"[{host}]" if ip.version == 6 else host
    except ValueError:
        authority_host = host.lower()

    authority = authority_host

    if port is not None:
        authority += f":{port}"

    return f"https://{authority}"


def ask_target():
    """Ask the user for a valid assessment target."""

    while True:
        raw = input(
            "\nEnter authorized website URL "
            "(e.g. example.com): "
        )

        if not raw.strip():
            print("[!] Target cannot be empty.")
            continue

        target = parse_target(raw)

        if target:
            print(f"\n[+] Validated target: {target}")
            return target

        print("[!] Invalid target. Please enter a valid domain or IP address.")



def run_http_assessment(target):
    """Run HTTP assessment and capture structured results."""

    print("\n" + "=" * 55)
    print("          HTTP SECURITY ASSESSMENT")
    print("=" * 55)

    result = check_headers(target)

    if not isinstance(result, dict):
        print("\n[!] HTTP scanner did not return valid results.")
        return {
            "status": "error",
            "target": target,
            "findings": [],
            "error": "Invalid scanner response"
        }

    print("\n[+] HTTP assessment results collected.")
    print(f"[+] Findings collected: {result['summary']['total_findings']}")

    return result


def run_tls_assessment(target):
    """Run TLS assessment and capture structured results."""

    print("\n" + "=" * 55)
    print("           TLS SECURITY ASSESSMENT")
    print("=" * 55)

    result = check_ssl_certificate(target)

    if not isinstance(result, dict):
        print("\n[!] TLS scanner did not return structured results.")
        return {
            "status": "error",
            "target": target,
            "findings": [],
            "error": "Invalid scanner response"
        }

    print("\n[+] TLS assessment results collected.")
    print(f"[+] Findings collected: {result['summary']['total_findings']}")

    return result



def run_full_assessment(target):

    print("\n#######################################################")
    print("             FULL SECURITY ASSESSMENT")
    print("#######################################################")

    # Run HTTP assessment
    http_result = run_http_assessment(target)

    # Run TLS assessment
    tls_result = run_tls_assessment(target)

    # Combine findings from both scanners
    all_findings = (
        http_result.get("findings", []) +
        tls_result.get("findings", [])
    )

    # Classify findings by severity
    classified_findings = classify_findings(all_findings)

    # Calculate risk summary
    risk_summary = calculate_risk_summary(classified_findings)

    # Build combined assessment result
    combined_result = {
        "status": (
            "completed"
            if http_result.get("status") == "completed"
            and tls_result.get("status") == "completed"
            else "partial"
        ),
        "target": target,
        "http_assessment": http_result,
        "tls_assessment": tls_result,
        "findings": classified_findings,
        "risk_summary": risk_summary,
        "summary": {
            "http_findings": len(http_result.get("findings", [])),
            "tls_findings": len(tls_result.get("findings", [])),
            "total_findings": len(classified_findings)
        }
    }

    # Display final assessment summary
    print("\n#######################################################")
    print("          FULL ASSESSMENT SUMMARY")
    print("#######################################################")

    print(f"[*] HTTP findings: {combined_result['summary']['http_findings']}")
    print(f"[*] TLS findings: {combined_result['summary']['tls_findings']}")
    print(f"[*] Total findings: {combined_result['summary']['total_findings']}")

    print("\n[*] Risk Classification:")

    for severity, count in risk_summary.items():
        print(f"    {severity}: {count}")

    print(f"\n[*] Assessment status: {combined_result['status'].upper()}")


   # Generate HTML security assessment report
    generate_html_report(combined_result)

# Generate JSON security assessment report
    generate_json_report(combined_result)

    return combined_result



# --------------------------------------------------
# Main application
# --------------------------------------------------

ASSESSMENTS = {
    "1": run_full_assessment,
    "2": run_http_assessment,
    "3": run_tls_assessment,
}


def main():

    display_banner()

    while True:

        display_menu()

        choice = input("\nSelect an option (1-4): ").strip()

        if choice == "4":
            print("\n[*] Exiting Website Security Toolkit.")
            break

        action = ASSESSMENTS.get(choice)

        if action is None:
            print("\n[!] Invalid option. Select 1, 2, 3, or 4.")
            continue

        target = ask_target()

        print("\n[*] Initializing assessment...")

        try:
            action(target)

        except KeyboardInterrupt:
            print("\n\n[!] Assessment interrupted by user.")

        except (ConnectionError, TimeoutError, OSError) as error:
            print(f"\n[!] Network error: {error}")

        except Exception as error:
            print(f"\n[!] Unexpected error: {error}")

        print("\n[*] Returning to main menu...")


# --------------------------------------------------
# Application entry point
# --------------------------------------------------

if __name__ == "__main__":

    try:
        main()

    except (KeyboardInterrupt, EOFError):
        print("\n\n[*] Toolkit terminated.")
