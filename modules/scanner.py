"""
Security Scanner Module — ports, subdomains, SSL/TLS, headers, fuzzing.
"""

import socket
import ssl
import time
import concurrent.futures
from typing import List, Tuple, Optional
from urllib.parse import urlparse
from modules.reporter import Finding, Severity, load_common_wordlist

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 8080, 8443, 9000, 27017]

COMMON_SUBDOMAINS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "api", "dev", "staging",
    "test", "cdn", "admin", "portal", "dashboard", "docs", "status",
]


def port_scan(host: str, ports: List[int] = None, timeout: float = 1.0) -> List[Tuple[int, str]]:
    """Scan TCP ports on a host. Returns list of (port, service_name)."""
    if ports is None:
        ports = COMMON_PORTS

    open_ports = []
    service_map = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
                   80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
                   465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
                   3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                   8080: "HTTP-ALT", 8443: "HTTPS-ALT", 9000: "App Server",
                   27017: "MongoDB"}

    def check_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return (port, service_map.get(port, "unknown"))
        except Exception:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(check_port, p) for p in ports]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    return sorted(open_ports)


def subdomain_scan(domain: str, subdomains: List[str] = None, timeout: float = 2.0) -> List[str]:
    """Discover subdomains via DNS resolution."""
    if subdomains is None:
        subdomains = COMMON_SUBDOMAINS

    found = []
    def check_sub(sub):
        try:
            hostname = f"{sub}.{domain}"
            socket.gethostbyname(hostname)
            return hostname
        except Exception:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = [executor.submit(check_sub, s) for s in subdomains]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    return sorted(found)


def check_ssl(host: str, port: int = 443, timeout: float = 5.0) -> List[Finding]:
    """Check SSL/TLS configuration."""
    findings = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()

            # Check certificate expiry
            import datetime
            not_after = ssl.cert_time_to_seconds(cert.get("notAfter", ""))
            days_left = (datetime.datetime.fromtimestamp(not_after) - datetime.datetime.now()).days
            if days_left < 30:
                findings.append(Finding(
                    title=f"SSL certificate expires in {days_left} days",
                    description=f"The TLS certificate for {host}:{port} expires soon.",
                    severity=Severity.HIGH if days_left < 7 else Severity.MEDIUM,
                    module="SSL/TLS",
                    remediation="Renew the certificate before it expires to avoid service disruption.",
                    evidence=f"Expires: {cert.get('notAfter')} ({days_left} days remaining)",
                ))

            # Check TLS version
            version = ssock.version()
            if version and "1.0" in version or "1.1" in version:
                findings.append(Finding(
                    title=f"Weak TLS version: {version}",
                    description=f"Server supports outdated TLS {version} which has known vulnerabilities.",
                    severity=Severity.HIGH,
                    module="SSL/TLS",
                    remediation="Configure the server to require TLS 1.2 minimum, preferably TLS 1.3.",
                    evidence=f"Negotiated version: {version}, Cipher: {cipher[0]}",
                ))

            ssock.close()
    except ssl.SSLError as e:
        findings.append(Finding(
            title=f"SSL/TLS error: {str(e)[:100]}",
            description=f"Could not establish a secure connection to {host}:{port}.",
            severity=Severity.HIGH,
            module="SSL/TLS",
            remediation="Verify SSL certificate is valid and properly configured.",
        ))
    except Exception as e:
        pass  # Port likely not open or not SSL

    return findings


def check_headers(url: str, headers: dict, timeout: float = 5.0) -> List[Finding]:
    """Check HTTP security headers."""
    findings = []
    parsed = urlparse(url)
    host = parsed.hostname or url

    header_checks = {
        "Strict-Transport-Security": {
            "severity": Severity.HIGH,
            "desc": "HSTS header is missing. Without HSTS, connections can be downgraded to HTTP.",
            "fix": "Add header: `Strict-Transport-Security: max-age=31536000; includeSubDomains`",
        },
        "Content-Security-Policy": {
            "severity": Severity.MEDIUM,
            "desc": "CSP header is missing. This allows XSS and data injection attacks.",
            "fix": "Add a Content-Security-Policy header to restrict resource loading.",
        },
        "X-Content-Type-Options": {
            "severity": Severity.LOW,
            "desc": "X-Content-Type-Options header missing. Browsers may MIME-sniff responses.",
            "fix": "Add header: `X-Content-Type-Options: nosniff`",
        },
        "X-Frame-Options": {
            "severity": Severity.LOW,
            "desc": "X-Frame-Options header missing. Site may be vulnerable to clickjacking.",
            "fix": "Add header: `X-Frame-Options: DENY` or `SAMEORIGIN`",
        },
        "Referrer-Policy": {
            "severity": Severity.LOW,
            "desc": "Referrer-Policy header missing. Referrer info may leak to other sites.",
            "fix": "Add header: `Referrer-Policy: strict-origin-when-cross-origin`",
        },
        "Permissions-Policy": {
            "severity": Severity.INFO,
            "desc": "Permissions-Policy header missing. Browser features are unrestricted.",
            "fix": "Add a Permissions-Policy header to restrict camera, mic, geolocation etc.",
        },
    }

    for header, config in header_checks.items():
        if header not in headers:
            findings.append(Finding(
                title=f"Missing security header: {header}",
                description=config["desc"],
                severity=config["severity"],
                module="HTTP Headers",
                remediation=config["fix"],
                evidence=f"No {header} header found in response from {host}",
            ))

    # Check for information disclosure headers
    info_disclosure = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
    for h in info_disclosure:
        if h in headers:
            findings.append(Finding(
                title=f"Information disclosure: {h} header",
                description=f"The `{h}` header reveals technology stack information: `{headers[h]}`",
                severity=Severity.LOW,
                module="HTTP Headers",
                remediation=f"Remove or suppress the `{h}` header in your server configuration.",
                evidence=f"{h}: {headers[h]}",
            ))

    return findings


def web_fuzz(base_url: str, wordlist: List[str] = None, timeout: float = 3.0) -> List[Finding]:
    """Fuzz for hidden directories and files."""
    import urllib.request
    import urllib.error

    if wordlist is None:
        wordlist = load_common_wordlist()

    base = base_url.rstrip("/")
    findings = []

    def check_path(path):
        try:
            url = f"{base}/{path}"
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "RedTeamToolkit/1.0")
            resp = urllib.request.urlopen(req, timeout=timeout)
            code = resp.getcode()
            if code in (200, 301, 302, 403):
                return (path, code)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return (path, e.code)
        except Exception:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(check_path, p) for p in wordlist[:50]]  # Limit to 50 paths
        found = []
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    for path, code in sorted(found):
        severity = Severity.MEDIUM if code == 200 else Severity.LOW
        findings.append(Finding(
            title=f"Discovered path: /{path} (HTTP {code})",
            description=f"Found accessible path at `{base}/{path}` returning HTTP {code}.",
            severity=severity,
            module="Web Fuzzer",
            remediation="Review exposed paths. Restrict access to sensitive directories with authentication or IP allowlisting.",
            evidence=f"GET {base}/{path} → HTTP {code}",
        ))

    return findings


def scan_target(host_or_url: str, skip_fuzz: bool = False) -> Tuple[List[Finding], dict]:
    """Run full security scan against a target."""
    findings = []
    stats = {}

    # Parse target
    parsed = urlparse(host_or_url) if "://" in host_or_url else urlparse(f"https://{host_or_url}")
    host = parsed.hostname or host_or_url
    base_url = f"{parsed.scheme}://{host}" if parsed.scheme else f"https://{host}"

    print(f"  [*] Scanning {host}...")

    # Port scan
    print(f"  [*] Port scanning ({len(COMMON_PORTS)} ports)...")
    t0 = time.time()
    open_ports = port_scan(host)
    stats["ports_scanned"] = len(COMMON_PORTS)
    stats["open_ports"] = len(open_ports)
    stats["port_scan_time"] = f"{time.time() - t0:.1f}s"

    for port, service in open_ports:
        findings.append(Finding(
            title=f"Open port: {port}/tcp ({service})",
            description=f"Port {port} is open and running {service}.",
            severity=Severity.INFO if port in (80, 443) else Severity.LOW,
            module="Port Scanner",
            remediation=f"Review if port {port} needs to be exposed. Close unnecessary services.",
            evidence=f"{host}:{port} — {service}",
        ))

    # Subdomain scan
    print(f"  [*] Subdomain enumeration ({len(COMMON_SUBDOMAINS)} names)...")
    t0 = time.time()
    subs = subdomain_scan(host)
    stats["subdomains_found"] = len(subs)
    stats["subdomain_time"] = f"{time.time() - t0:.1f}s"

    for sub in subs:
        findings.append(Finding(
            title=f"Discovered subdomain: {sub}",
            description=f"Subdomain `{sub}` resolves to an IP address.",
            severity=Severity.INFO,
            module="Subdomain Finder",
            remediation="Ensure all subdomains are intentional and have proper security controls.",
            evidence=sub,
        ))

    # SSL check (if HTTPS)
    if parsed.scheme == "https" or 443 in [p for p, _ in open_ports]:
        print("  [*] Checking SSL/TLS...")
        t0 = time.time()
        ssl_findings = check_ssl(host)
        findings.extend(ssl_findings)
        stats["ssl_time"] = f"{time.time() - t0:.1f}s"

    # Header check
    print("  [*] Checking HTTP headers...")
    try:
        import urllib.request
        req = urllib.request.Request(base_url, method="HEAD")
        req.add_header("User-Agent", "RedTeamToolkit/1.0")
        resp = urllib.request.urlopen(req, timeout=5)
        headers = dict(resp.headers)
        header_findings = check_headers(base_url, headers)
        findings.extend(header_findings)
        stats["headers_checked"] = len(header_checks := {
            "Strict-Transport-Security", "Content-Security-Policy",
            "X-Content-Type-Options", "X-Frame-Options",
            "Referrer-Policy", "Permissions-Policy"
        })
    except Exception as e:
        findings.append(Finding(
            title=f"Could not connect to {base_url}",
            description=f"HTTP request failed: {str(e)[:100]}",
            severity=Severity.CRITICAL,
            module="HTTP Headers",
            remediation="Ensure the web server is running and accessible.",
        ))

    # Web fuzzing
    if not skip_fuzz:
        print("  [*] Fuzzing for hidden paths...")
        t0 = time.time()
        fuzz_findings = web_fuzz(base_url)
        findings.extend(fuzz_findings)
        stats["fuzz_paths_tested"] = 50
        stats["fuzz_paths_found"] = len(fuzz_findings)
        stats["fuzz_time"] = f"{time.time() - t0:.1f}s"

    return findings, stats
