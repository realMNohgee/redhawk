# 🦅 RedHawk — All-in-One Security & Code Audit Toolkit

Point it at a website, codebase, or GitHub repo. Get a full security audit report with severity ratings and remediation steps.
[RedHawk on Hermtica Marketplace](https://hermtica.com/marketplace)

## Quick Start

```bash
# GUI (browser-based)
python3 gui.py
# → opens http://localhost:4242

# CLI (terminal)
python3 rtt.py scan https://example.com              # web scan
python3 rtt.py scan --code ~/project                  # code audit
python3 rtt.py scan --all https://site.com -c ~/code  # everything
python3 rtt.py scan https://site.com -o report.md     # save to file
```

## Features

### 🌐 Web Security Scan
- Port scanner (20 common ports, multi-threaded)
- Subdomain enumeration (24 common names)
- SSL/TLS certificate analysis
- HTTP security headers audit (HSTS, CSP, X-Frame-Options, etc.)
- Web fuzzer (50+ common paths)
- SQL injection detection (9 payload variants)
- XSS detection (7 payload variants)
- CSRF protection check

### 📝 Code Audit
- Hardcoded secrets detection (passwords, API keys, tokens)
- Dangerous function usage (eval, exec, os.system, shell injection)
- XSS-prone patterns (innerHTML, dangerouslySetInnerHTML)
- SQL injection patterns (string concatenation, raw queries)
- Code quality issues (TODOs, bare excepts, debug prints)
- Function complexity analysis
- Large file detection

### 📊 Reports
- Detailed markdown reports
- Severity ratings: 🔴 Critical → 🟠 High → 🟡 Medium → 🟢 Low → 🔵 Info
- Evidence snippets with line numbers
- Remediation steps for every finding
- Reference links to OWASP and other resources

## Zero Dependencies

Uses only Python standard library. Runs anywhere Python 3 is installed.

## License

MIT
