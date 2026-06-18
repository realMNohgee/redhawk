"""
Web Vulnerability Scanner — SQL injection, XSS, CSRF detection.
"""

import urllib.request
import urllib.error
import urllib.parse
from typing import List, Tuple, Optional
from modules.reporter import Finding, Severity

# SQL injection test payloads
SQLI_PAYLOADS = [
    ("'", "SQL syntax error"),
    ('"', "SQL syntax error"),
    ("' OR '1'='1", "Always-true bypass"),
    ("' OR 1=1--", "Comment-based bypass"),
    ("1' AND '1'='2", "Boolean blind test"),
    ("1; DROP TABLE users--", "Destructive injection"),
    ("' UNION SELECT NULL--", "Union-based injection"),
    ("admin'--", "Auth bypass attempt"),
    ("1' ORDER BY 1--", "Column enumeration"),
]

# XSS test payloads
XSS_PAYLOADS = [
    ("<script>alert(1)</script>", "Basic script injection"),
    ('"><script>alert(1)</script>', "Tag breakout"),
    ("<img src=x onerror=alert(1)>", "Image event handler"),
    ("<svg onload=alert(1)>", "SVG event handler"),
    ("javascript:alert(1)", "JavaScript URI"),
    ("'><script>alert(document.cookie)</script>", "Cookie theft attempt"),
    ("<body onload=alert(1)>", "Body event handler"),
]


def _test_url_param(url: str, param: str, payload: str) -> Tuple[bool, str]:
    """Test a single parameter with a payload. Returns (vulnerable, evidence)."""
    try:
        parsed = list(urllib.parse.urlparse(url))
        query = dict(urllib.parse.parse_qsl(parsed[4]))
        query[param] = payload
        parsed[4] = urllib.parse.urlencode(query)
        test_url = urllib.parse.urlunparse(parsed)

        req = urllib.request.Request(test_url)
        req.add_header("User-Agent", "RedTeamToolkit/1.0")
        resp = urllib.request.urlopen(req, timeout=5)
        body = resp.read().decode("utf-8", errors="ignore").lower()

        # Check for SQL error signatures
        sql_errors = [
            "sql syntax", "mysql_fetch", "ora-", "postgresql",
            "sqlite3", "unclosed quotation", "unknown column",
            "where clause", "sql command not properly ended",
            "you have an error in your sql syntax",
        ]
        for err in sql_errors:
            if err in body:
                return True, f"SQL error in response: '{err}'"

        # Generic check: if payload appears in response unescaped
        if payload in body and payload not in ("'", '"'):
            return True, f"Payload reflected unescaped in response"

    except Exception:
        pass
    return False, ""


def scan_sqli(url: str) -> List[Finding]:
    """Scan a URL for SQL injection vulnerabilities."""
    findings = []
    parsed = urllib.parse.urlparse(url)
    query_params = urllib.parse.parse_qs(parsed.query)

    if not query_params:
        return findings

    print(f"  [*] Testing {len(query_params)} parameters for SQLi...")

    for param in query_params:
        for payload, desc in SQLI_PAYLOADS[:6]:  # Limit to 6 payloads per param
            vuln, evidence = _test_url_param(url, param, payload)
            if vuln:
                findings.append(Finding(
                    title=f"Potential SQL injection in parameter: `{param}`",
                    description=f"The `{param}` parameter appears vulnerable to SQL injection using payload: `{payload}` ({desc}).",
                    severity=Severity.CRITICAL,
                    module="SQL Injection",
                    remediation=(
                        "1. Use parameterized queries / prepared statements 100% of the time.\n"
                        "2. Never concatenate user input into SQL strings.\n"
                        "3. Use an ORM (Drizzle, Prisma, SQLAlchemy) with built-in protection.\n"
                        "4. Apply input validation and allowlisting."
                    ),
                    evidence=evidence,
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                ))
                break  # One finding per parameter

    return findings


def scan_xss(url: str) -> List[Finding]:
    """Scan a URL for Cross-Site Scripting vulnerabilities."""
    findings = []
    parsed = urllib.parse.urlparse(url)
    query_params = urllib.parse.parse_qs(parsed.query)

    if not query_params:
        return findings

    print(f"  [*] Testing {len(query_params)} parameters for XSS...")

    for param in query_params:
        for payload, desc in XSS_PAYLOADS[:5]:  # Limit to 5 payloads per param
            try:
                test_parsed = list(urllib.parse.urlparse(url))
                test_query = dict(urllib.parse.parse_qsl(test_parsed[4]))
                test_query[param] = payload
                test_parsed[4] = urllib.parse.urlencode(test_query)
                test_url = urllib.parse.urlunparse(test_parsed)

                req = urllib.request.Request(test_url)
                req.add_header("User-Agent", "RedTeamToolkit/1.0")
                resp = urllib.request.urlopen(req, timeout=5)
                body = resp.read().decode("utf-8", errors="ignore")

                # Check if payload is reflected unescaped
                if payload in body:
                    findings.append(Finding(
                        title=f"Reflected XSS in parameter: `{param}`",
                        description=f"The `{param}` parameter reflects unescaped input. Payload `{payload}` ({desc}) appears in response.",
                        severity=Severity.HIGH,
                        module="XSS Scanner",
                        remediation=(
                            "1. HTML-encode all user input before rendering.\n"
                            "2. Use Content-Security-Policy header with `script-src 'self'`.\n"
                            "3. Validate and sanitize input with a library like DOMPurify.\n"
                            "4. Set cookies with `HttpOnly` and `Secure` flags."
                        ),
                        evidence=f"Reflected payload: {payload[:50]}",
                        references=["https://owasp.org/www-community/attacks/xss/"],
                    ))
                    break
            except Exception:
                pass

    return findings


def scan_forms(url: str, html_body: str) -> List[Finding]:
    """Check forms for CSRF protection (basic check)."""
    findings = []
    import re

    # Look for forms
    forms = re.findall(r'<form[^>]*>', html_body, re.IGNORECASE)
    if forms:
        for form in forms:
            # Check for CSRF token
            has_csrf = re.search(r'csrf|_token|nonce|authenticity_token', form, re.IGNORECASE)
            if not has_csrf:
                findings.append(Finding(
                    title="Form without CSRF protection detected",
                    description="A form was found without an apparent CSRF token. This may allow cross-site request forgery attacks.",
                    severity=Severity.MEDIUM,
                    module="CSRF Check",
                    remediation=(
                        "1. Add unique CSRF tokens to all state-changing forms.\n"
                        "2. Validate the token server-side on every POST/PUT/DELETE.\n"
                        "3. Use the `SameSite=Strict` or `SameSite=Lax` cookie attribute."
                    ),
                    evidence=form[:200],
                    references=["https://owasp.org/www-community/attacks/csrf"],
                ))
                break  # One finding is enough

    return findings
