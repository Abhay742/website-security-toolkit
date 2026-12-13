
import ipaddress
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

# Optional certificate inspection library
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import AuthorityInformationAccessOID

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


TIMEOUT = 10
EXPIRY_WARN_DAYS = 30


# ------------------------------------------------------------
# Certificate attribute names
# ------------------------------------------------------------

CERTIFICATE_NAMES = {
    "2.5.4.3": "Common Name",
    "2.5.4.10": "Organization",
    "2.5.4.11": "Organizational Unit",
    "2.5.4.6": "Country",
    "2.5.4.8": "State or Province",
    "2.5.4.7": "Locality",
}

DISPLAY_NAMES = {
    "commonName": "Common Name",
    "organizationName": "Organization",
    "organizationalUnitName": "Organizational Unit",
    "countryName": "Country",
    "stateOrProvinceName": "State or Province",
    "localityName": "Locality",
}


# ------------------------------------------------------------
# Input
# ------------------------------------------------------------

def parse_target(raw):
    """Extract hostname and port from the supplied URL."""

    raw = raw.strip()

    if not raw:
        return None, None

    try:
        ipaddress.IPv6Address(raw)
        return raw, 443
    except ValueError:
        pass

    if "://" not in raw:
        raw = "https://" + raw

    try:
        parsed = urlparse(raw)

        if parsed.scheme not in ("https", "http"):
            return None, None

        if not parsed.hostname:
            return None, None

        return parsed.hostname, parsed.port or 443

    except ValueError:
        return None, None


# ------------------------------------------------------------
# Connection
# ------------------------------------------------------------

def open_tls(
    hostname,
    port,
    verify=True,
    version=None,
    ciphers=None,
    alpn=None
):
    """Open TLS connection and collect connection information."""

    context = ssl.create_default_context()

    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    if version is not None:
        context.minimum_version = version
        context.maximum_version = version

    if ciphers is not None:
        context.set_ciphers(ciphers)

    if alpn:
        context.set_alpn_protocols(alpn)

    with socket.create_connection(
        (hostname, port),
        timeout=TIMEOUT
    ) as sock:

        peer_ip = sock.getpeername()[0]

        with context.wrap_socket(
            sock,
            server_hostname=hostname
        ) as tls:

            chain = None

            if verify and hasattr(tls, "get_verified_chain"):
                chain = tls.get_verified_chain()

            elif not verify and hasattr(tls, "get_unverified_chain"):
                chain = tls.get_unverified_chain()

            return {
                "ip": peer_ip,
                "cert_dict": tls.getpeercert(),
                "der": tls.getpeercert(binary_form=True),
                "chain": chain,
                "tls_version": tls.version(),
                "cipher": tls.cipher(),
                "alpn": tls.selected_alpn_protocol(),
            }


def explain_error(error, port):

    if isinstance(error, socket.gaierror):
        return "Could not resolve hostname."

    if isinstance(error, (socket.timeout, TimeoutError)):
        return f"Connection timed out after {TIMEOUT} seconds."

    if isinstance(error, ConnectionRefusedError):
        return f"Connection refused on port {port}."

    if isinstance(error, ssl.SSLError):
        return f"TLS handshake failed: {error}"

    return f"Connection error: {error}"


def create_error_result(url, hostname, port, error):
    """Create a consistent structured result for TLS failures."""

    return {
        "status": "error",
        "target": url,
        "hostname": hostname,
        "port": port,
        "findings": [],
        "notes": [],
        "error": explain_error(error, port)
    }

# ------------------------------------------------------------
# Protocol testing
# ------------------------------------------------------------

def probe_protocols(hostname, port):
    """Test TLS 1.2 and TLS 1.3 support."""

    results = {}

    versions = [
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ]

    for name, version in versions:

        try:
            open_tls(
                hostname,
                port,
                verify=False,
                version=version
            )

            results[name] = "supported"

        except ssl.SSLError:
            results[name] = "not supported"

        except OSError:
            results[name] = "inconclusive"

    return results


# ------------------------------------------------------------
# Cipher testing
# ------------------------------------------------------------

def probe_ciphers(hostname, port):
    """Probe legacy and weaker TLS 1.2 cipher configurations."""

    probes = [
        ("Non-PFS (kRSA)", "kRSA:!aNULL:!eNULL"),
        (
            "TLS 1.2 CBC",
            "DEFAULT:!GCM:!CCM:!CHACHA20:!aNULL:!eNULL"
        ),
        (
            "Legacy (3DES/RC4)",
            "3DES:RC4:NULL:EXPORT:@SECLEVEL=0"
        ),
    ]

    results = {}

    for label, cipher_str in probes:

        test_ctx = ssl.create_default_context()

        try:
            test_ctx.set_ciphers(cipher_str)

        except ssl.SSLError:
            results[label] = "not testable locally"
            continue

        try:
            open_tls(
                hostname,
                port,
                verify=False,
                version=ssl.TLSVersion.TLSv1_2,
                ciphers=cipher_str
            )

            results[label] = "supported"

        except ssl.SSLError:
            results[label] = "not supported"

        except OSError:
            results[label] = "inconclusive"

    return results


# ------------------------------------------------------------
# Certificate parsing
# ------------------------------------------------------------

def _flatten(rdns):
    """Convert SSL certificate attributes into name-value pairs."""

    return [
        (key, value)
        for rdn in rdns
        for key, value in rdn
    ]


def info_from_dict(cert):
    """Extract certificate information using Python SSL."""

    def to_dt(value):
        return datetime.fromtimestamp(
            ssl.cert_time_to_seconds(value),
            tz=timezone.utc
        )

    return {
        "subject": _flatten(cert.get("subject", ())),
        "issuer": _flatten(cert.get("issuer", ())),

        "not_before": (
            to_dt(cert["notBefore"])
            if "notBefore" in cert else None
        ),

        "not_after": (
            to_dt(cert["notAfter"])
            if "notAfter" in cert else None
        ),

        "sans": [
            (kind, name)
            for kind, name in cert.get("subjectAltName", ())
        ],

        "serial": cert.get("serialNumber"),
        "sha256": None,
        "key": None,
        "key_type": None,
        "key_size": None,
        "signature": None,
        "is_ca": None,
        "eku": None,
        "sct_count": None,
        "ocsp_urls": None,
        "crl_urls": None,
    }


def info_from_der(der):
    """Extract detailed certificate information using cryptography."""

    cert = x509.load_der_x509_certificate(der)

    def pairs(name):

        result = []

        for attribute in name:

            oid = attribute.oid.dotted_string

            canonical_names = {
                "2.5.4.3": "commonName",
                "2.5.4.10": "organizationName",
                "2.5.4.11": "organizationalUnitName",
                "2.5.4.6": "countryName",
                "2.5.4.8": "stateOrProvinceName",
                "2.5.4.7": "localityName",
            }

            key = canonical_names.get(
                oid,
                attribute.oid._name
                if attribute.oid._name != "Unknown OID"
                else attribute.rfc4514_attribute_name
            )

            result.append((key, attribute.value))

        return result

    def utc(attr_utc, attr_naive):

        value = getattr(cert, attr_utc, None)

        if value is not None:
            return value

        return getattr(cert, attr_naive).replace(
            tzinfo=timezone.utc
        )

    # Subject Alternative Names

    sans = []

    try:
        ext = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value

        sans += [
            ("DNS", name)
            for name in ext.get_values_for_type(x509.DNSName)
        ]

        sans += [
            ("IP Address", str(address))
            for address in ext.get_values_for_type(x509.IPAddress)
        ]

    except x509.ExtensionNotFound:
        pass

    # Public key information

    public_key = cert.public_key()

    key_type = None
    key_size = None

    if isinstance(public_key, rsa.RSAPublicKey):

        key_type = "RSA"
        key_size = public_key.key_size
        key = f"RSA {key_size}-bit"

    elif isinstance(public_key, ec.EllipticCurvePublicKey):

        key_type = "EC"
        key_size = public_key.key_size

        key = (
            f"EC {public_key.curve.name} "
            f"({key_size}-bit)"
        )

    else:
        key = type(public_key).__name__

    # Basic Constraints

    is_ca = None

    try:
        bc = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value

        is_ca = bc.ca

    except x509.ExtensionNotFound:
        pass

    # Extended Key Usage

    eku = None

    try:
        eku_ext = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value

        eku = [
            oid._name
            for oid in eku_ext
        ]

    except x509.ExtensionNotFound:
        pass

    # Certificate Transparency SCTs

    sct_count = 0

    try:
        sct_ext = cert.extensions.get_extension_for_class(
            x509.PrecertificateSignedCertificateTimestamps
        ).value

        sct_count = len(sct_ext)

    except x509.ExtensionNotFound:
        pass

    # OCSP URLs

    ocsp_urls = []

    try:
        aia = cert.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess
        ).value

        ocsp_urls = [
            desc.access_location.value
            for desc in aia
            if desc.access_method == AuthorityInformationAccessOID.OCSP
        ]

    except x509.ExtensionNotFound:
        pass

    # CRL URLs

    crl_urls = []

    try:
        crl_ext = cert.extensions.get_extension_for_class(
            x509.CRLDistributionPoints
        ).value

        for distribution_point in crl_ext:

            if distribution_point.full_name:

                crl_urls.extend(
                    name.value
                    for name in distribution_point.full_name
                )

    except x509.ExtensionNotFound:
        pass

    # SHA-256 fingerprint

    fp = cert.fingerprint(hashes.SHA256()).hex().upper()

    sha256_formatted = ":".join(
        fp[i:i + 2]
        for i in range(0, len(fp), 2)
    )

    sig_hash = cert.signature_hash_algorithm

    return {
        "subject": pairs(cert.subject),
        "issuer": pairs(cert.issuer),

        "not_before": utc(
            "not_valid_before_utc",
            "not_valid_before"
        ),

        "not_after": utc(
            "not_valid_after_utc",
            "not_valid_after"
        ),

        "sans": sans,
        "serial": format(cert.serial_number, "X"),
        "sha256": sha256_formatted,
        "key": key,
        "key_type": key_type,
        "key_size": key_size,

        "signature": (
            sig_hash.name
            if sig_hash else None
        ),

        "is_ca": is_ca,
        "eku": eku,
        "sct_count": sct_count,
        "ocsp_urls": ocsp_urls,
        "crl_urls": crl_urls,
    }


# ------------------------------------------------------------
# Certificate chain
# ------------------------------------------------------------

def summarise_chain_cert(chain_certificate):
    """Return a short certificate-chain description."""

    if hasattr(chain_certificate, "public_bytes"):

        from cryptography.hazmat.primitives.serialization import Encoding

        pem_or_der = chain_certificate.public_bytes()

        if isinstance(pem_or_der, str):
            pem_or_der = pem_or_der.encode()

        try:
            cert = x509.load_pem_x509_certificate(pem_or_der)

        except ValueError:
            cert = x509.load_der_x509_certificate(pem_or_der)

        der = cert.public_bytes(Encoding.DER)

    else:
        der = chain_certificate

    info = info_from_der(der)

    subject = dict(info["subject"])

    parts = [
        f"{key}={subject[key]}"
        for key in ("commonName", "organizationName")
        if key in subject
    ]

    label = ", ".join(parts) if parts else "(unnamed)"

    expiry = (
        f"expires {info['not_after']:%Y-%m-%d}"
        if info["not_after"]
        else "unknown expiry"
    )

    return f"{label} ({expiry})"


# ------------------------------------------------------------
# Hostname matching
# ------------------------------------------------------------

def hostname_in_sans(hostname, sans):
    """Check exact and wildcard SAN matches."""

    host = hostname.rstrip(".").lower()

    for kind, name in sans:

        name = name.rstrip(".").lower()

        if kind == "IP Address" and name == host:
            return True

        if kind == "DNS":

            if name == host:
                return True

            if (
                name.startswith("*.")
                and "." in host
                and host.split(".", 1)[1] == name[2:]
            ):
                return True

    return False


# ------------------------------------------------------------
# Security analysis
# ------------------------------------------------------------

def analyse(info, hostname, tls_version, cipher):
    """Analyze certificate and negotiated TLS configuration."""

    problems = []
    notes = []

    now = datetime.now(timezone.utc)

    # Certificate validity

    if info["not_before"] and now < info["not_before"]:

        problems.append(
            f"Certificate is not valid until "
            f"{info['not_before']:%Y-%m-%d}"
        )

    if info["not_after"]:

        remaining = info["not_after"] - now

        if remaining.total_seconds() < 0:

            problems.append(
                f"Certificate EXPIRED "
                f"{abs(remaining).days} day(s) ago"
            )

        elif remaining.days < EXPIRY_WARN_DAYS:

            problems.append(
                f"Certificate expires soon "
                f"({remaining.days} day(s) left)"
            )

    # Hostname verification

    if (
        info["sans"]
        and not hostname_in_sans(hostname, info["sans"])
    ):

        problems.append(
            f"Hostname '{hostname}' is not listed "
            f"in the certificate's SANs"
        )

    # Self-signed observation

    if (
        info["subject"]
        and info["subject"] == info["issuer"]
    ):

        notes.append(
            "Subject equals issuer: this looks self-signed"
        )

    # Key strength

    if (
        info["key_type"] == "RSA"
        and info["key_size"] < 2048
    ):

        problems.append(
            f"Weak RSA key size ({info['key']})"
        )

    elif (
        info["key_type"] == "EC"
        and info["key_size"] < 256
    ):

        problems.append(
            f"Weak EC key size ({info['key']})"
        )

    # Signature algorithm

    if (
        info["signature"]
        and info["signature"].lower() in ("md5", "sha1")
    ):

        problems.append(
            f"Weak signature algorithm ({info['signature']})"
        )

    # Basic Constraints

    if info["is_ca"] is True:

        problems.append(
            "Leaf certificate has BasicConstraints CA=True"
        )

    # Extended Key Usage

    if info["eku"] is not None:

        if "serverAuth" not in info["eku"]:

            problems.append(
                "Extended Key Usage is present but missing 'serverAuth'"
            )

    elif CRYPTO_AVAILABLE:

        notes.append(
            "No Extended Key Usage extension present "
            "(legal, though uncommon for public certificates)"
        )

    # SCT and revocation observations

    if info["sct_count"] == 0:

        notes.append(
            "No embedded SCTs in certificate "
            "(may still be delivered via TLS handshake)"
        )

    if (
        info["ocsp_urls"] is not None
        and not info["ocsp_urls"]
    ):

        notes.append(
            "No OCSP URL in certificate "
            "(CA may use CRLs instead)"
        )

    # Negotiated cipher evaluation

    if cipher and tls_version == "TLSv1.2":

        cipher_name = cipher[0].upper()

        if not any(
            item in cipher_name
            for item in ("ECDHE", "DHE")
        ):

            problems.append(
                f"Negotiated cipher lacks Forward Secrecy "
                f"({cipher[0]})"
            )

        if not any(
            item in cipher_name
            for item in ("GCM", "CCM", "CHACHA20")
        ):

            notes.append(
                f"Negotiated TLS 1.2 cipher uses CBC mode "
                f"({cipher[0]})"
            )

    return problems, notes


# ------------------------------------------------------------
# Certificate reporting
# ------------------------------------------------------------

def print_info(info):

    print("\n[*] Certificate Subject:")

    for key, value in info["subject"]:

        display_name = DISPLAY_NAMES.get(key, key)

        print(f"    {display_name}: {value}")

    print("\n[*] Certificate Issuer:")

    for key, value in info["issuer"]:

        display_name = DISPLAY_NAMES.get(key, key)

        print(f"    {display_name}: {value}")

    # Validity

    print("\n[*] Validity:")

    if info["not_before"]:

        print(
            f"    Valid from: "
            f"{info['not_before']:%Y-%m-%d %H:%M UTC}"
        )

    if info["not_after"]:

        remaining = (
            info["not_after"]
            - datetime.now(timezone.utc)
        )

        print(
            f"    Expires: "
            f"{info['not_after']:%Y-%m-%d %H:%M UTC}"
        )

        if remaining.total_seconds() >= 0:

            print(
                f"    Days remaining: {remaining.days}"
            )

    # Certificate details

    print("\n[*] Certificate Details:")

    if info["key"]:
        print(f"    Public key: {info['key']}")

    if info["signature"]:
        print(f"    Signature hash: {info['signature']}")

    if info["serial"]:
        print(f"    Serial: {info['serial']}")

    if info["sha256"]:
        print(f"    SHA-256: {info['sha256']}")

    if info["eku"] is not None:

        print(
            f"    Extended Key Usage: "
            f"{', '.join(info['eku'])}"
        )

    if info["sct_count"] is not None:

        print(
            f"    SCTs: {info['sct_count']} embedded"
        )

    if (
        info["ocsp_urls"] is not None
        or info["crl_urls"] is not None
    ):

        rev_parts = []

        rev_parts.append(
            "OCSP present"
            if info["ocsp_urls"]
            else "no OCSP URL"
        )

        rev_parts.append(
            "CRL present"
            if info["crl_urls"]
            else "no CRL URL"
        )

        print(
            f"    Revocation: {', '.join(rev_parts)}"
        )

    # SANs

    print("\n[*] Subject Alternative Names:")

    if info["sans"]:

        for kind, name in info["sans"]:

            print(f"    {kind}: {name}")

    else:
        print("    (none)")


# ------------------------------------------------------------
# Main assessment
# ------------------------------------------------------------

def check_ssl_certificate(url):

    print("\n[*] Starting TLS & Certificate Assessment")
    print("-" * 55)

    hostname, port = parse_target(url)

    if not hostname:

        print("[!] Invalid website URL or port.")

        return {
            "status": "error",
            "target": url,
            "hostname": None,
            "port": None,
            "findings": [],
            "notes": [],
            "error": "Invalid website URL or port."
        }
        print(f"[*] Target: {hostname}")
        print(f"[*] Port: {port}")

    verify_error = None

    # Verified connection

    try:

        conn = open_tls(
            hostname,
            port,
            verify=True,
            alpn=["h2", "http/1.1"]
        )

    except ssl.SSLCertVerificationError as error:

        verify_error = error

        try:

            conn = open_tls(
                hostname,
                port,
                verify=False,
                alpn=["h2", "http/1.1"]
            )

        except OSError as error2:

            print(
                f"\n[!] Certificate verification failed: {error}"
            )

            print(
                f"[!] {explain_error(error2, port)}"
            )

            return create_error_result(
                url, hostname, port, error2
            )
    except OSError as error:

        print(
            f"\n[!] {explain_error(error, port)}"
        )

        return create_error_result(
            url, hostname, port, error
        )
    # Connection summary

    print(f"\n[+] Resolved IP: {conn['ip']}")

    alpn_str = (
        f" (ALPN: {conn['alpn']})"
        if conn["alpn"]
        else ""
    )

    print(
        f"[+] TLS Version: "
        f"{conn['tls_version']}{alpn_str}"
    )

    if conn["cipher"]:

        print(
            f"[+] Cipher: {conn['cipher'][0]} "
            f"({conn['cipher'][2]}-bit)"
        )

    # Certificate contents

    if CRYPTO_AVAILABLE and conn["der"]:

        info = info_from_der(conn["der"])

    elif conn["cert_dict"]:

        info = info_from_dict(conn["cert_dict"])

    else:

        info = None

        print(
            "\n[i] Certificate details unavailable "
            "for an untrusted certificate."
        )

        print(
            "    Install the optional package: "
            "pip install cryptography"
        )

    problems = []
    notes = []

    if info:

        print_info(info)

        problems, notes = analyse(
            info,
            hostname,
            conn["tls_version"],
            conn["cipher"]
        )

    if not CRYPTO_AVAILABLE:

        notes.append(
            "cryptography not installed: key strength, signature, "
            "EKU, SCTs, and chain checks skipped"
        )

    # Certificate chain

    if conn["chain"] and CRYPTO_AVAILABLE:

        print(
            f"\n[*] Certificate Chain "
            f"({len(conn['chain'])} cert(s)):"
        )

        for idx, cert in enumerate(conn["chain"]):

            print(
                f"    {idx}. {summarise_chain_cert(cert)}"
            )

    # Protocol probes

    print("\n[*] Protocol & Cipher Probes:")

    protocols = probe_protocols(hostname, port)

    for name, status in protocols.items():

        print(f"    {name}: {status}")

    # Cipher probes

    ciphers = probe_ciphers(hostname, port)

    for name, status in ciphers.items():

        print(f"    {name}: {status}")

    # Protocol findings

    if protocols.get("TLSv1.3") == "not supported":

        notes.append(
            "TLS 1.3 is not supported "
            "(TLS 1.2 is still acceptable)"
        )

    if (
        protocols.get("TLSv1.2") == "not supported"
        and protocols.get("TLSv1.3") == "not supported"
    ):

        problems.append(
            "Server accepts neither TLS 1.2 nor TLS 1.3"
        )

    # Cipher findings

    if ciphers.get("Non-PFS (kRSA)") == "supported":

        problems.append(
            "Server accepts non-PFS RSA key exchange (kRSA)"
        )

    if ciphers.get("Legacy (3DES/RC4)") == "supported":

        problems.append(
            "Server accepts legacy/broken ciphers "
            "(3DES/RC4/NULL/EXPORT)"
        )

    if ciphers.get("TLS 1.2 CBC") == "supported":

        notes.append(
            "Server accepts TLS 1.2 CBC suites (legacy)"
        )

    # Findings

    print("\n[*] Findings:")

    if not problems and not notes and not verify_error:

        print("[+] No issues found")

    for problem in problems:

        print(f"[!] {problem}")

    for note in notes:

        print(f"[i] {note}")

    # Certificate verification at the end

    if verify_error:

        print(
            "\n[!] Certificate verification: FAILED"
        )

        print(
            f"    Reason: "
            f"{getattr(verify_error, 'verify_message', verify_error)}"
        )

    else:

        print(
            "\n[+] Certificate verification: PASSED "
            "(trusted chain, valid dates, hostname matches)"
        )

    # Final summary

    print("\n" + "-" * 55)

    print(
        f"[*] Summary: verification "
        f"{'FAILED' if verify_error else 'passed'}, "
        f"{len(problems)} problem(s), "
        f"{len(notes)} note(s)"
    )


    # Convert detected problems into structured findings

    findings = []

    for problem in problems:
        findings.append({
            "category": "TLS Security",
            "title": problem,
            "status": "detected",
            "evidence": problem
        })

    # Certificate verification finding

    if verify_error:
        findings.append({
            "category": "Certificate Security",
            "title": "Certificate verification failed",
            "status": "failed",
            "evidence": str(
                getattr(verify_error, "verify_message", verify_error)
            )
        })

    # Convert informational notes

    structured_notes = []

    for note in notes:
        structured_notes.append({
            "category": "TLS Information",
            "description": note
        })

    # Return complete assessment data

    return {
        "status": "completed",
        "target": url,
        "hostname": hostname,
        "port": port,
        "tls_version": conn["tls_version"],
        "cipher": (
            conn["cipher"][0]
            if conn["cipher"]
            else None
        ),
        "certificate_verification": (
            "failed" if verify_error else "passed"
        ),
        "protocols": protocols,
        "ciphers": ciphers,
        "findings": findings,
        "notes": structured_notes,
        "summary": {
            "total_problems": len(problems),
            "total_notes": len(notes),
            "certificate_verification_failed": bool(verify_error),
            "total_findings": len(findings)
        }
    }


# ------------------------------------------------------------
# Program entry point
# ------------------------------------------------------------

if __name__ == "__main__":

    target = (
        sys.argv[1]
        if len(sys.argv) > 1
        else input("Enter website URL: ").strip()
    )

    sys.exit(check_ssl_certificate(target))
