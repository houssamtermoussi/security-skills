from __future__ import annotations

import re
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity
from security_audit.scanners._fs import iter_files, is_probably_text, read_text

# High-signal secret patterns (defensive detection only).
PATTERNS: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    (
        "AWS Access Key ID",
        Severity.CRITICAL,
        "CWE-798",
        re.compile(r"AKIA[0-9A-Z]{16}"),
    ),
    (
        "GitHub personal access token",
        Severity.CRITICAL,
        "CWE-798",
        re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    ),
    (
        "Slack token",
        Severity.HIGH,
        "CWE-798",
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ),
    (
        "Google API key",
        Severity.HIGH,
        "CWE-798",
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    ),
    (
        "Private key block",
        Severity.CRITICAL,
        "CWE-321",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "Generic API / secret assignment",
        Severity.MEDIUM,
        "CWE-798",
        re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
    (
        "Password assignment",
        Severity.HIGH,
        "CWE-259",
        re.compile(
            r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]"
        ),
    ),
    (
        "JWT-like token",
        Severity.MEDIUM,
        "CWE-798",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
]

PLACEHOLDER_HINTS = (
    "changeme",
    "placeholder",
    "example",
    "your_",
    "xxx",
    "todo",
    "replace",
    "dummy",
    "sample",
    "test_password",
    "password123",
)


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    return any(h in lower for h in PLACEHOLDER_HINTS)


def scan_secrets(root: Path) -> ScannerResult:
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for path in iter_files(root):
        if not is_probably_text(path):
            continue
        # Skip this toolkit's own fixtures / docs if nested oddly
        text = read_text(path)
        if text is None:
            continue
        rel = str(path.relative_to(root))
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for title, severity, cwe, pattern in PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                if _is_placeholder(match.group(0)):
                    continue
                key = (rel, line_no, title)
                if key in seen:
                    continue
                seen.add(key)
                evidence = match.group(0)
                if len(evidence) > 80:
                    evidence = evidence[:40] + "…[redacted]…" + evidence[-10:]
                else:
                    # Redact middle of secrets in report
                    if len(evidence) > 12:
                        evidence = evidence[:6] + "…" + evidence[-4:]
                findings.append(
                    Finding(
                        scanner="secrets",
                        title=title,
                        severity=severity,
                        file=rel,
                        line=line_no,
                        detail="Potential secret detected in source/config.",
                        recommendation=(
                            "Move secrets to environment variables or a secret manager; "
                            "rotate any exposed credentials immediately."
                        ),
                        cwe=cwe,
                        evidence=evidence,
                    )
                )

    return ScannerResult(name="secrets", findings=findings)
