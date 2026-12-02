from __future__ import annotations

import re
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity
from security_audit.scanners._fs import iter_files

SENSITIVE_NAMES = {
    ".env": (Severity.HIGH, "Environment file with secrets may be committed."),
    ".env.local": (Severity.HIGH, "Local environment secrets file."),
    ".env.production": (Severity.CRITICAL, "Production environment file."),
    "credentials.json": (Severity.CRITICAL, "Credentials file."),
    "service-account.json": (Severity.CRITICAL, "Cloud service account key."),
    "id_rsa": (Severity.CRITICAL, "Private SSH key."),
    "id_ed25519": (Severity.CRITICAL, "Private SSH key."),
    "secrets.yaml": (Severity.HIGH, "Secrets YAML file."),
    "secrets.yml": (Severity.HIGH, "Secrets YAML file."),
    "wp-config.php": (Severity.HIGH, "WordPress config often contains DB credentials."),
}

SENSITIVE_GLOBS = [
    (re.compile(r".*\.pem$", re.I), Severity.HIGH, "PEM certificate/key material."),
    (re.compile(r".*\.p12$", re.I), Severity.HIGH, "PKCS#12 keystore."),
    (re.compile(r".*\.pfx$", re.I), Severity.HIGH, "PFX keystore."),
    (re.compile(r".*\.key$", re.I), Severity.HIGH, "Private key file."),
    (re.compile(r".*keystore$", re.I), Severity.HIGH, "Java keystore."),
    (re.compile(r"^docker-compose\.override\.ya?ml$", re.I), Severity.MEDIUM, "Compose override may contain secrets."),
]


def scan_sensitive_files(root: Path) -> ScannerResult:
    findings: list[Finding] = []
    gitignore_text = ""
    gitignore = root / ".gitignore"
    if gitignore.exists():
        try:
            gitignore_text = gitignore.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            gitignore_text = ""

    for path in iter_files(root, max_bytes=50_000_000):
        rel = str(path.relative_to(root))
        name = path.name
        lower_name = name.lower()

        hit = SENSITIVE_NAMES.get(lower_name) or SENSITIVE_NAMES.get(name)
        detail = None
        severity = None
        if hit:
            severity, detail = hit
        else:
            for pattern, sev, msg in SENSITIVE_GLOBS:
                if pattern.match(name) or pattern.match(rel.replace("\\", "/").split("/")[-1]):
                    severity, detail = sev, msg
                    break

        if severity is None:
            continue

        ignored = name in gitignore_text or rel in gitignore_text or f"**/{name}" in gitignore_text
        findings.append(
            Finding(
                scanner="sensitive_files",
                title=f"Sensitive file present: {name}",
                severity=severity if not ignored else Severity.MEDIUM,
                file=rel,
                detail=detail or "",
                recommendation=(
                    "Ensure the file is gitignored, never committed, and stored in a secret manager. "
                    + ("Already mentioned in .gitignore — verify it is not tracked." if ignored else "Add it to .gitignore and scrub git history if already committed.")
                ),
                cwe="CWE-200",
            )
        )

    # Check if .env is tracked-like without gitignore
    if (root / ".env").exists() and ".env" not in gitignore_text:
        # already reported above with HIGH; boost note via recommendation only
        pass

    return ScannerResult(name="sensitive_files", findings=findings)
