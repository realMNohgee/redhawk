#!/usr/bin/env python3
"""
🛡️ Red Team Toolkit — All-in-One Security & Code Audit Tool

Point it at a website, codebase, or file and get a comprehensive report
covering security vulnerabilities, code quality, and remediation steps.

Usage:
    python rtt.py scan https://example.com           # Full web scan
    python rtt.py scan --code ~/project              # Code audit
    python rtt.py scan --all https://example.com -c ~/project  # Both
    python rtt.py scan example.com --quick           # Fast scan (no fuzzing)
    python rtt.py scan https://example.com -o report.md  # Output file

Author: Hermie (Hermes Agent)
License: MIT
"""

import sys
import os
import time
import argparse
from pathlib import Path

# Add parent to path for module imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.reporter import ScanReport, Finding, Severity
from modules.scanner import scan_target
from modules.web_vulns import scan_sqli, scan_xss, scan_forms
from modules.code_audit import audit_directory


BANNER = """
 ╔══════════════════════════════════════════╗
 ║       🛡️  RED TEAM TOOLKIT v1.0       ║
 ║   Security Audit · Code Review · Report ║
 ╚══════════════════════════════════════════╝
"""


def main():
    parser = argparse.ArgumentParser(
        description="Red Team Toolkit — All-in-one security and code audit tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  rtt scan https://example.com                  Full security scan
  rtt scan --code ~/my-project                  Code audit only
  rtt scan --all https://example.com -c ~/proj  Full scan + code audit
  rtt scan example.com --quick                  Fast scan (skip fuzzing)
  rtt scan https://example.com -o report.md     Save report to file
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # ── SCAN command ──
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("target", nargs="?", help="URL or hostname to scan (e.g., https://example.com)")
    scan_parser.add_argument("--code", "-c", help="Path to codebase for code audit")
    scan_parser.add_argument("--all", "-a", action="store_true", help="Full scan: web + code audit")
    scan_parser.add_argument("--quick", "-q", action="store_true", help="Quick scan (skip fuzzing — faster)")
    scan_parser.add_argument("--output", "-o", help="Output file path (default: print to stdout)")
    scan_parser.add_argument("--format", "-f", choices=["md", "json"], default="md", help="Report format (default: md)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    print(BANNER)

    report = ScanReport(target=args.target or args.code or "unknown")
    t_start = time.time()

    # ── Web security scan ──
    if args.target:
        print(f"\n🔍 Phase 1/3: Security Scan — {args.target}")
        findings, stats = scan_target(args.target, skip_fuzz=args.quick)
        for f in findings:
            report.add_finding(f)
        report.stats.update(stats)

        # Web vulnerability scans
        if args.target.startswith("http"):
            print(f"\n🕷️  Phase 2/3: Vulnerability Scan")
            try:
                sqli_findings = scan_sqli(args.target)
                for f in sqli_findings:
                    report.add_finding(f)

                xss_findings = scan_xss(args.target)
                for f in xss_findings:
                    report.add_finding(f)

                # Fetch page for form analysis
                import urllib.request
                req = urllib.request.Request(args.target)
                req.add_header("User-Agent", "RedTeamToolkit/1.0")
                resp = urllib.request.urlopen(req, timeout=5)
                html = resp.read().decode("utf-8", errors="ignore")
                form_findings = scan_forms(args.target, html)
                for f in form_findings:
                    report.add_finding(f)
            except Exception as e:
                print(f"  [!] Vulnerability scan error: {e}")

    # ── Code audit ──
    code_path = args.code
    if args.all and args.target:
        # Auto-detect code path: check common locations
        for guess in [".", "src", os.path.expanduser("~/hermtica")]:
            if os.path.isdir(guess):
                code_path = guess
                break

    if code_path or args.code:
        path = code_path or args.code
        path = os.path.expanduser(path)
        print(f"\n📝 Phase 3/3: Code Audit — {path}")
        code_findings = audit_directory(path)
        for f in code_findings:
            report.add_finding(f)

    report.scan_duration = time.time() - t_start

    # ── Report ──
    print(f"\n{'='*60}")
    s = report.summary()
    print(f"✅ Scan complete in {report.scan_duration:.1f}s")
    print(f"   🔴 Critical: {s['critical']}  🟠 High: {s['high']}  🟡 Medium: {s['medium']}")
    print(f"   🟢 Low: {s['low']}  🔵 Info: {s['info']}  Total: {s['total']}")
    print(f"{'='*60}")

    output = report.to_markdown()

    if args.output:
        outpath = os.path.expanduser(args.output)
        with open(outpath, "w") as f:
            f.write(output)
        print(f"\n📄 Report saved to: {outpath}")
    else:
        print(f"\n{output}")


if __name__ == "__main__":
    main()
