from __future__ import annotations

import re
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity
from security_audit.scanners._fs import iter_files, is_probably_text, read_text

# Language-aware insecure coding patterns (detection for remediation, not exploitation).
RULES: list[tuple[str, str, Severity, str, re.Pattern[str]]] = [
    (
        "python",
        "Use of eval()",
        Severity.HIGH,
        "CWE-95",
        re.compile(r"\beval\s*\("),
    ),
    (
        "python",
        "Use of exec()",
        Severity.HIGH,
        "CWE-95",
        re.compile(r"\bexec\s*\("),
    ),
    (
        "python",
        "pickle.load / loads",
        Severity.HIGH,
        "CWE-502",
        re.compile(r"\bpickle\.(?:load|loads)\s*\("),
    ),
    (
        "python",
        "yaml.load without SafeLoader",
        Severity.HIGH,
        "CWE-502",
        re.compile(r"\byaml\.load\s*\((?!.*Loader\s*=)"),
    ),
    (
        "python",
        "subprocess with shell=True",
        Severity.HIGH,
        "CWE-78",
        re.compile(r"subprocess\.(?:call|run|Popen|check_output|check_call)\([^)]*shell\s*=\s*True"),
    ),
    (
        "python",
        "md5 / sha1 used for security",
        Severity.MEDIUM,
        "CWE-328",
        re.compile(r"hashlib\.(?:md5|sha1)\s*\("),
    ),
    (
        "python",
        "assert used for security checks",
        Severity.MEDIUM,
        "CWE-617",
        re.compile(r"\bassert\s+.*(auth|permission|role|admin|token)", re.I),
    ),
    (
        "python",
        "Possible SQL string formatting",
        Severity.HIGH,
        "CWE-89",
        re.compile(
            r"(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format\()"
        ),
    ),
    (
        "js",
        "Use of eval()",
        Severity.HIGH,
        "CWE-95",
        re.compile(r"\beval\s*\("),
    ),
    (
        "js",
        "document.write()",
        Severity.MEDIUM,
        "CWE-79",
        re.compile(r"\bdocument\.write\s*\("),
    ),
    (
        "js",
        "innerHTML assignment",
        Severity.MEDIUM,
        "CWE-79",
        re.compile(r"\.innerHTML\s*="),
    ),
    (
        "js",
        "dangerouslySetInnerHTML",
        Severity.MEDIUM,
        "CWE-79",
        re.compile(r"dangerouslySetInnerHTML"),
    ),
    (
        "js",
        "child_process.exec",
        Severity.HIGH,
        "CWE-78",
        re.compile(r"\b(?:exec|execSync)\s*\("),
    ),
    (
        "js",
        "React/Vue XSS sink",
        Severity.MEDIUM,
        "CWE-79",
        re.compile(r"(?:dangerouslySetInnerHTML|v-html\s*=)"),
    ),
    (
        "php",
        "Possible XSS: echo of request input",
        Severity.HIGH,
        "CWE-79",
        re.compile(r"(?i)echo\s+\$_(?:GET|POST|REQUEST|COOKIE)\b"),
    ),
    (
        "php",
        "Possible SQL injection: query with request input",
        Severity.HIGH,
        "CWE-89",
        re.compile(r"(?i)(?:mysqli_query|mysql_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST)"),
    ),
    (
        "php",
        "Remote file include risk",
        Severity.HIGH,
        "CWE-98",
        re.compile(r"(?i)(?:include|require)(?:_once)?\s*\(\s*\$_(?:GET|POST|REQUEST)"),
    ),
    (
        "html",
        "Inline event handler (XSS surface)",
        Severity.LOW,
        "CWE-79",
        re.compile(r"(?i)\son(?:click|load|error|mouseover)\s*="),
    ),
    (
        "shell",
        "curl | sh pattern",
        Severity.HIGH,
        "CWE-494",
        re.compile(r"curl\s+[^|\n]*\|\s*(?:ba)?sh"),
    ),
    (
        "shell",
        "wget | sh pattern",
        Severity.HIGH,
        "CWE-494",
        re.compile(r"wget\s+[^|\n]*\|\s*(?:ba)?sh"),
    ),
]

EXT_LANG = {
    ".py": "python",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".php": "php",
    ".html": "html",
    ".htm": "html",
    ".vue": "js",
    ".svelte": "js",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
}


def scan_dangerous_patterns(root: Path) -> ScannerResult:
    findings: list[Finding] = []

    for path in iter_files(root):
        if not is_probably_text(path):
            continue
        lang = EXT_LANG.get(path.suffix.lower())
        if path.name.lower() in {"dockerfile"}:
            lang = "shell"
        if not lang:
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = str(path.relative_to(root))
        for rule_lang, title, severity, cwe, pattern in RULES:
            if rule_lang != lang:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    findings.append(
                        Finding(
                            scanner="dangerous_patterns",
                            title=title,
                            severity=severity,
                            file=rel,
                            line=line_no,
                            detail=line.strip()[:200],
                            recommendation=(
                                "Replace with a safer API or validate/sanitize all inputs; "
                                "prefer allow-lists and library helpers over dynamic code/SQL."
                            ),
                            cwe=cwe,
                        )
                    )

    return ScannerResult(name="dangerous_patterns", findings=findings)
