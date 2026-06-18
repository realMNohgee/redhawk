"""
Code Audit Module — static analysis, complexity checks, anti-patterns.
"""

import os
import re
from pathlib import Path
from typing import List, Dict
from modules.reporter import Finding, Severity

# Security-sensitive patterns to detect in code
SECURITY_PATTERNS = [
    (r"password\s*=\s*['\"][^'\"]+['\"]", "Hardcoded password", Severity.CRITICAL),
    (r"api_?key\s*=\s*['\"][^'\"]+['\"]", "Hardcoded API key", Severity.CRITICAL),
    (r"secret\s*=\s*['\"][^'\"]+['\"]", "Hardcoded secret", Severity.CRITICAL),
    (r"token\s*=\s*['\"][^'\"]{20,}['\"]", "Hardcoded token", Severity.HIGH),
    (r"eval\s*\(.+\)", "Use of eval() — code injection risk", Severity.HIGH),
    (r"exec\s*\(.+\)", "Use of exec() — code injection risk", Severity.HIGH),
    (r"os\.system\s*\(.+\)", "Shell command injection via os.system()", Severity.HIGH),
    (r"subprocess\.call\s*\(.+shell\s*=\s*True", "Shell=True in subprocess — injection risk", Severity.HIGH),
    (r"\.innerHTML\s*=", "innerHTML assignment — potential XSS", Severity.MEDIUM),
    (r"dangerouslySetInnerHTML", "React dangerouslySetInnerHTML — XSS risk", Severity.MEDIUM),
    (r"console\.log\s*\(.*password", "Password in console.log", Severity.MEDIUM),
    (r"console\.log\s*\(.*secret", "Secret in console.log", Severity.MEDIUM),
    (r"console\.log\s*\(.*token", "Token in console.log", Severity.MEDIUM),
    (r"http://", "HTTP protocol (not HTTPS)", Severity.LOW),
    (r"SELECT.*\+.*FROM|SELECT.*\%.*FROM", "SQL string concatenation", Severity.CRITICAL),
    (r"mysql_query\(", "Deprecated mysql_query()", Severity.HIGH),
    (r"mysqli_query\(", "Raw mysqli_query — use prepared statements", Severity.MEDIUM),
]

# Code quality anti-patterns
QUALITY_PATTERNS = [
    (r"TODO|FIXME|HACK|XXX", "Unresolved TODO/FIXME comment", Severity.LOW),
    (r"except\s*:", "Bare except clause — catches everything", Severity.MEDIUM),
    (r"except Exception:\s*pass", "Silenced exception — hiding errors", Severity.MEDIUM),
    (r"time\.sleep\s*\(\s*\d{2,}", "Long sleep() — potential performance issue", Severity.LOW),
    (r"while True:", "Infinite loop detected", Severity.LOW),
    (r"print\s*\(.*\)", "Debug print statement left in code", Severity.INFO),
]


def _get_file_language(filepath: str) -> str:
    """Determine file language from extension."""
    ext = Path(filepath).suffix.lower()
    lang_map = {
        ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
        ".jsx": "React JSX", ".tsx": "React TSX", ".go": "Go",
        ".rs": "Rust", ".java": "Java", ".rb": "Ruby", ".php": "PHP",
        ".c": "C", ".cpp": "C++", ".h": "C/C++ Header",
        ".css": "CSS", ".html": "HTML", ".sql": "SQL", ".sh": "Shell",
        ".swift": "Swift", ".kt": "Kotlin",
    }
    return lang_map.get(ext, "Unknown")


def _count_lines(filepath: str) -> int:
    """Count lines in a file."""
    try:
        with open(filepath, "r", errors="ignore") as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


def _analyze_complexity(filepath: str, content: str) -> List[Finding]:
    """Analyze code complexity — function length, nesting depth."""
    findings = []
    lines = content.split("\n")

    # Count functions and their lengths
    func_pattern = re.compile(r'^\s*(def |function |func |async def |const \w+ = \(.*=>|const \w+ = function)', re.MULTILINE)
    functions = list(func_pattern.finditer(content))
    long_funcs = 0
    for func in functions:
        # Crude: count lines until next function or end
        start = func.start()
        # Count lines in this function
        func_lines = 0
        for line in lines:
            if line.strip():
                func_lines += 1
        if func_lines > 50:
            long_funcs += 1

    if long_funcs > 0:
        findings.append(Finding(
            title=f"{long_funcs} long function(s) detected",
            description=f"Found {long_funcs} functions exceeding 50 lines. Long functions are harder to test and maintain.",
            severity=Severity.LOW,
            module="Code Complexity",
            remediation="Break long functions into smaller, focused functions. Each function should do one thing well.",
            evidence=f"{long_funcs} functions > 50 lines in {Path(filepath).name}",
        ))

    return findings


def audit_file(filepath: str) -> List[Finding]:
    """Audit a single file for security and quality issues."""
    findings = []
    lang = _get_file_language(filepath)
    line_count = _count_lines(filepath)

    try:
        with open(filepath, "r", errors="ignore") as f:
            content = f.read()
    except Exception:
        return [Finding(
            title=f"Could not read file: {filepath}",
            description="File could not be opened for analysis.",
            severity=Severity.INFO,
            module="Code Audit",
        )]

    filename = Path(filepath).name

    # Skip certain files
    skip_patterns = ["node_modules", ".git", "__pycache__", ".next", "dist", "build", ".venv"]
    if any(p in filepath for p in skip_patterns):
        return findings

    # Check for security issues
    for pattern, desc, severity in SECURITY_PATTERNS:
        matches = re.finditer(pattern, content, re.IGNORECASE)
        for match in matches:
            line_num = content[:match.start()].count("\n") + 1
            snippet = match.group(0)[:80]
            findings.append(Finding(
                title=f"{desc} in {filename}:{line_num}",
                description=f"Security-sensitive pattern detected: {desc}.",
                severity=severity,
                module="Code Audit",
                remediation=f"Remove hardcoded secrets. Use environment variables or a secrets manager.",
                evidence=f"Line {line_num}: {snippet}",
            ))

    # Check for quality issues
    for pattern, desc, severity in QUALITY_PATTERNS:
        matches = list(re.finditer(pattern, content, re.IGNORECASE))
        if matches and len(matches) <= 10:  # Only report if reasonable count
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1
                findings.append(Finding(
                    title=f"{desc} in {filename}:{line_num}",
                    description=f"Code quality issue: {desc}.",
                    severity=severity,
                    module="Code Quality",
                    remediation="Clean up TODO/FIXME items, handle exceptions properly, remove debug prints.",
                    evidence=f"Line {line_num}: {match.group(0)[:60]}",
                ))

    # Complexity check
    complexity_findings = _analyze_complexity(filepath, content)
    findings.extend(complexity_findings)

    # Large file check
    if line_count > 500:
        findings.append(Finding(
            title=f"Large file: {filename} ({line_count} lines)",
            description=f"{filename} has {line_count} lines. Consider splitting into smaller modules.",
            severity=Severity.INFO,
            module="Code Quality",
            remediation="Split large files into focused modules. Aim for < 300 lines per file.",
        ))

    return findings


def audit_directory(dirpath: str, extensions: List[str] = None) -> List[Finding]:
    """Recursively audit all code files in a directory."""
    if extensions is None:
        extensions = [".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".rb", ".php", ".swift", ".kt"]

    findings = []
    file_count = 0
    print(f"  [*] Auditing code in {dirpath}...")

    for root, dirs, _ in os.walk(dirpath):
        # Skip common non-source directories
        dirs[:] = [d for d in dirs if d not in (
            "node_modules", ".git", "__pycache__", ".next", "dist", "build",
            ".venv", "venv", ".turbo", ".cache", "target"
        )]

        for file in os.listdir(root):
            filepath = os.path.join(root, file)
            if os.path.isfile(filepath) and any(file.endswith(ext) for ext in extensions):
                file_count += 1
                if file_count <= 200:  # Limit to 200 files
                    file_findings = audit_file(filepath)
                    findings.extend(file_findings)

    print(f"  [*] Audited {min(file_count, 200)} files, found {len(findings)} issues")

    return findings
