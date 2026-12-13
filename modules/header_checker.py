import sys
import httpx

try:
    import h2  # noqa: F401
    HTTP2_AVAILABLE = True
except ImportError:
    HTTP2_AVAILABLE = False

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS - forces HTTPS",
    "Content-Security-Policy": "CSP - limits script/resource sources (XSS defense)",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Referrer information control",
    "Permissions-Policy": "Browser feature control (camera, mic, geolocation)",
}

INFO_LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"]

REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
}


def normalize_target(url):
    """Strip the scheme (any case) and trailing slashes so we get a clean host/path."""
    url = url.strip()
    lower = url.lower()
    if lower.startswith("http://"):
        url = url[7:]
    elif lower.startswith("https://"):
        url = url[8:]
    return url.rstrip("/")


def check_http_redirect(domain, client):
    """Verify whether plain HTTP automatically redirects to HTTPS."""
    try:
        res = client.get(f"http://{domain}", follow_redirects=False)
        location = res.headers.get("location", "")
        if res.status_code in (301, 302, 307, 308) and location.lower().startswith("https://"):
            return True, f"Redirects to HTTPS ({res.status_code})"
        return False, f"Does not redirect HTTP to HTTPS (Status: {res.status_code})"
    except httpx.ConnectError:
        return True, "Port 80 closed or refused (HTTPS-only)"
    except httpx.TimeoutException:
        return False, "HTTP check timed out (inconclusive)"
    except (httpx.RequestError, httpx.InvalidURL) as error:
        return False, f"HTTP check failed ({error})"


def parse_hsts_max_age(hsts):
    """Return max-age as int, or None if it can't be read. Handles quoted values."""
    for directive in hsts.split(";"):
        directive = directive.strip()
        if directive.lower().startswith("max-age"):
            _, _, value = directive.partition("=")
            try:
                return int(value.strip().strip('"'))
            except ValueError:
                return None
    return None


def check_values(headers, is_https):
    """Return (warnings, notes) for present headers."""
    warnings = []
    notes = []

    # 1. HSTS
    hsts = headers.get("Strict-Transport-Security", "")
    if hsts:
        if not is_https:
            warnings.append("HSTS sent over plain HTTP - browsers ignore it")
        if "max-age" not in hsts.lower():
            warnings.append("HSTS has no max-age")
        else:
            age = parse_hsts_max_age(hsts)
            if age is None:
                warnings.append("HSTS max-age could not be read")
            elif age == 0:
                warnings.append("HSTS max-age is 0 (HSTS disabled)")
            elif age < 15552000:  # 180 days
                warnings.append(f"HSTS max-age is short ({age} seconds, under 180 days)")

    # 2. CSP
    csp = headers.get("Content-Security-Policy", "")
    if csp:
        # httpx joins multiple CSP headers with ", " - treat commas as separators too
        tokens = csp.replace(";", " ").replace(",", " ").split()
        if "'unsafe-inline'" in tokens:
            warnings.append("CSP allows 'unsafe-inline' (weakens XSS protection)")
        if "'unsafe-eval'" in tokens:
            warnings.append("CSP allows 'unsafe-eval'")
        if "*" in tokens:
            warnings.append("CSP uses a bare * wildcard source")

    # 3. X-Frame-Options (also note if CSP frame-ancestors covers it)
    xfo = headers.get("X-Frame-Options", "")
    if xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        warnings.append(f"X-Frame-Options value '{xfo}' is not DENY or SAMEORIGIN")
    elif not xfo and "frame-ancestors" in csp.lower():
        notes.append("X-Frame-Options missing, but CSP frame-ancestors covers clickjacking")

    # 4. X-Content-Type-Options
    xcto = headers.get("X-Content-Type-Options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        warnings.append(f"X-Content-Type-Options should be 'nosniff', got '{xcto}'")

    # 5. Referrer-Policy (browsers apply the last recognized policy in a comma-separated list)
    rp_raw = headers.get("Referrer-Policy", "")
    if rp_raw:
        rp = rp_raw.split(",")[-1].strip().lower()
        if rp in {"unsafe-url", "no-referrer-when-downgrade"}:
            warnings.append(f"Referrer-Policy '{rp}' can leak full URLs")

    # 6. Permissions-Policy
    pp = headers.get("Permissions-Policy", "").lower()
    if pp and ("camera=*" in pp or "microphone=*" in pp or "geolocation=*" in pp):
        warnings.append("Permissions-Policy grants wildcard (*) access to sensitive hardware")

    return warnings, notes


def check_cookies(response):
    """Check cookie flags on every response in the redirect chain.

    Returns a list of (name, missing_flags). If the same cookie is set more
    than once, the last one wins, as it would in a browser.
    """
    cookies = {}

    for res in list(response.history) + [response]:
        for cookie in res.headers.get_list("set-cookie"):
            parts = [p.strip() for p in cookie.split(";")]
            name = parts[0].split("=", 1)[0].strip()
            flags = {p.lower().split("=")[0].strip() for p in parts[1:]}

            missing = []
            if "secure" not in flags:
                missing.append("Secure")
            if "httponly" not in flags:
                missing.append("HttpOnly")
            if "samesite" not in flags:
                missing.append("SameSite")
            cookies[name] = missing

    return list(cookies.items())



def check_headers(target):
    """Assess HTTP security and return structured findings."""

    print("\n[*] Starting Website Header Assessment")
    print("-" * 50)

    findings = []
    notes = []

    domain = normalize_target(target)

    if not domain:
        print("[!] Invalid input: URL cannot be empty")
        return {
            "status": "error",
            "target": target,
            "findings": findings,
            "notes": notes,
            "error": "Invalid or empty target"
        }

    https_error = None

    try:
        with httpx.Client(
            http2=HTTP2_AVAILABLE,
            headers=REQUEST_HEADERS,
            timeout=10,
            follow_redirects=True
        ) as client:

            http_ok, http_msg = check_http_redirect(domain, client)

            try:
                response = client.get(f"https://{domain}")

            except httpx.ConnectError as error:
                https_error = error
                response = client.get(f"http://{domain}")

    except (httpx.RequestError, httpx.InvalidURL) as error:

        if https_error:
            print(f"[!] HTTPS failed: {https_error}")

        print(f"[!] Connection error: {error}")

        return {
            "status": "error",
            "target": domain,
            "findings": findings,
            "notes": notes,
            "error": str(error)
        }
    except Exception as error:
        print(f"[!] Unexpected HTTP scanner error: {error}")

        return {
            "status": "error",
            "target": domain,
            "findings": findings,
            "notes": notes,
            "error": f"Unexpected scanner error: {error}"
        }

    headers = response.headers
    is_https = response.url.scheme == "https"

    print(f"[+] Website: {response.url}")
    print(f"[+] Status Code: {response.status_code}")
    print(f"[+] HTTP Version: {response.http_version}")

    if not HTTP2_AVAILABLE:
        print("[i] Note: 'h2' package not installed; scanned using HTTP/1.1")

    if response.history:
        print(f"[i] Redirects followed: {len(response.history)}")

    # 1. HTTPS and redirect assessment

    if https_error:

        print(f"[!] HTTPS failed: {https_error}")
        print("    Fell back to HTTP for the rest of the scan")

        findings.append({
            "category": "Transport Security",
            "title": "HTTPS connection failed",
            "status": "failed",
            "evidence": str(https_error)
        })

    elif not is_https:

        print("[!] HTTPS request was redirected to HTTP (protocol downgrade)")

        findings.append({
            "category": "Transport Security",
            "title": "HTTPS protocol downgrade",
            "status": "detected",
            "evidence": "The final response used HTTP instead of HTTPS"
        })

    else:

        print(f"[{'+' if http_ok else '!'}] HTTP Redirect: {http_msg}")

        if not http_ok:
            findings.append({
                "category": "Transport Security",
                "title": "HTTP-to-HTTPS redirect issue",
                "status": "detected",
                "evidence": str(http_msg)
            })

    # 2. Security header presence

    print("\n[*] Security Header Presence")

    present_count = 0

    for header, description in SECURITY_HEADERS.items():

        if header in headers:

            present_count += 1

            print(f"[+] PRESENT: {header}")
            print(f"    Value: {headers[header]}")

        else:

            print(f"[-] MISSING: {header}")
            print(f"    Purpose: {description}")

            findings.append({
                "category": "HTTP Security Headers",
                "title": f"Missing {header}",
                "status": "missing",
                "evidence": description
            })

    # 3. Header value analysis

    print("\n[*] Header Value Analysis")

    warnings, value_notes = check_values(headers, is_https)

    for note in value_notes:
        print(f"[i] INFO: {note}")
        notes.append(note)

    for warning in warnings:

        print(f"[!] WEAK: {warning}")

        findings.append({
            "category": "HTTP Header Configuration",
            "title": "Weak security header configuration",
            "status": "weak",
            "evidence": warning
        })

    if not warnings:
        print("[+] No weak values found in the headers that are present")

    # 4. Information disclosure

    print("\n[*] Information Disclosure")

    leaks = [h for h in INFO_LEAK_HEADERS if h in headers]

    if leaks:

        for header in leaks:

            print(f"[!] {header}: {headers[header]}")

            findings.append({
                "category": "Information Disclosure",
                "title": f"Information exposed through {header}",
                "status": "detected",
                "evidence": str(headers[header])
            })

    else:

        print("[+] No server/technology headers exposed")

    # 5. Cookie security flags

    print("\n[*] Cookie Flags")

    cookies = check_cookies(response)

    if not cookies:
        print("[i] No cookies set in the response chain")

    for name, missing in cookies:

        if missing:

            print(f"[!] {name}: missing {', '.join(missing)}")

            findings.append({
                "category": "Cookie Security",
                "title": f"Insecure cookie configuration: {name}",
                "status": "weak",
                "evidence": f"Missing cookie flags: {', '.join(missing)}"
            })

        else:

            print(f"[+] {name}: Secure, HttpOnly, SameSite all set")

    # 6. Summary

    total = len(SECURITY_HEADERS)

    print("\n" + "-" * 50)

    print(
        f"[*] Score: {present_count}/{total} security headers present, "
        f"{len(warnings)} weak value(s), {len(leaks)} info leak(s)"
    )

    # 7. Return structured assessment results

    return {
        "status": "completed",
        "target": domain,
        "website": str(response.url),
        "http_status_code": response.status_code,
        "http_version": response.http_version,
        "https": is_https,
        "security_headers": {
            "present": present_count,
            "total": total
        },
        "findings": findings,
        "notes": notes,
        "summary": {
            "missing_headers": total - present_count,
            "weak_values": len(warnings),
            "information_leaks": len(leaks),
            "cookies_checked": len(cookies),
            "total_findings": len(findings)
        }
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else input("Enter authorized website URL: ").strip()
    check_headers(target)
