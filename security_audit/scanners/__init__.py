from __future__ import annotations

from pathlib import Path

from security_audit.models import ScannerResult
from security_audit.scanners.dangerous_patterns import scan_dangerous_patterns
from security_audit.scanners.dependencies import scan_dependencies
from security_audit.scanners.secrets import scan_secrets
from security_audit.scanners.sensitive_files import scan_sensitive_files
from security_audit.scanners.insecure_config import scan_insecure_config
from security_audit.scanners.web_security import scan_web_security

SCANNERS = [
    ("secrets", scan_secrets),
    ("dangerous_patterns", scan_dangerous_patterns),
    ("sensitive_files", scan_sensitive_files),
    ("dependencies", scan_dependencies),
    ("insecure_config", scan_insecure_config),
    ("web_security", scan_web_security),
]


def run_all_scanners(root: Path, selected: set[str] | None = None) -> list[ScannerResult]:
    results: list[ScannerResult] = []
    for name, fn in SCANNERS:
        if selected and name not in selected:
            continue
        try:
            results.append(fn(root))
        except Exception as exc:  # noqa: BLE001 - isolate scanner failures
            results.append(
                ScannerResult(
                    name=name,
                    errors=[f"Scanner crashed: {exc}"],
                )
            )
    return results
