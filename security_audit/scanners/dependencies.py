from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity

MANIFEST_HINTS = (
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
)


def _severity_from_pip_audit(value: str) -> Severity:
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "moderate": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }
    return mapping.get((value or "").lower(), Severity.MEDIUM)


def scan_dependencies(root: Path) -> ScannerResult:
    manifests = [name for name in MANIFEST_HINTS if (root / name).exists()]
    if not manifests:
        return ScannerResult(
            name="dependencies",
            skipped=True,
            skip_reason="No dependency manifests found.",
        )

    findings: list[Finding] = []
    errors: list[str] = []

    # Informational: manifests present
    for name in manifests:
        findings.append(
            Finding(
                scanner="dependencies",
                title=f"Dependency manifest detected: {name}",
                severity=Severity.INFO,
                file=name,
                detail="Track and regularly audit third-party dependencies.",
                recommendation="Pin versions and run vulnerability scanners in CI.",
            )
        )

    pip_audit = shutil.which("pip-audit")
    if pip_audit and any(
        (root / n).exists()
        for n in ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile")
    ):
        req = root / "requirements.txt"
        cmd = [pip_audit, "-f", "json"]
        if req.exists():
            cmd.extend(["-r", str(req)])
        else:
            cmd.extend(["--path", str(root)])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=180,
                cwd=str(root),
                check=False,
            )
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                # pip-audit JSON shapes vary; handle list of deps
                items = data if isinstance(data, list) else data.get("dependencies", [])
                for dep in items:
                    name = dep.get("name") or dep.get("package") or "unknown"
                    version = dep.get("version") or dep.get("installed_version") or "?"
                    vulns = dep.get("vulns") or dep.get("vulnerabilities") or []
                    for vuln in vulns:
                        vid = vuln.get("id") or vuln.get("advisory") or "advisory"
                        desc = (vuln.get("description") or vuln.get("fix") or "")[:240]
                        fix = vuln.get("fix_versions") or vuln.get("fix") or []
                        sev = _severity_from_pip_audit(str(vuln.get("severity") or "medium"))
                        findings.append(
                            Finding(
                                scanner="dependencies",
                                title=f"Vulnerable package: {name}=={version} ({vid})",
                                severity=sev,
                                file="requirements.txt" if req.exists() else "pyproject.toml",
                                detail=desc or f"Known vulnerability in {name}.",
                                recommendation=(
                                    f"Upgrade {name}. Suggested fixes: {', '.join(map(str, fix))}"
                                    if fix
                                    else f"Upgrade {name} to a non-vulnerable version."
                                ),
                                cwe="CWE-1104",
                            )
                        )
            elif proc.returncode not in (0, 1):
                errors.append(proc.stderr.strip() or f"pip-audit exited {proc.returncode}")
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            errors.append(f"pip-audit failed: {exc}")
    elif any(
        (root / n).exists()
        for n in ("requirements.txt", "pyproject.toml", "Pipfile")
    ):
        findings.append(
            Finding(
                scanner="dependencies",
                title="pip-audit not installed",
                severity=Severity.INFO,
                detail="Install pip-audit for automated Python CVE checks.",
                recommendation="pip install pip-audit && re-run the audit.",
            )
        )

    # npm audit if package-lock present
    if (root / "package-lock.json").exists() and shutil.which("npm"):
        try:
            proc = subprocess.run(
                ["npm", "audit", "--json"],
                capture_output=True,
                text=True,
                timeout=180,
                cwd=str(root),
                check=False,
            )
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                vulns = data.get("vulnerabilities") or {}
                for pkg, meta in vulns.items():
                    sev = _severity_from_pip_audit(str(meta.get("severity", "medium")))
                    via = meta.get("via")
                    detail = ""
                    if isinstance(via, list) and via:
                        first = via[0]
                        detail = first.get("title", "") if isinstance(first, dict) else str(first)
                    findings.append(
                        Finding(
                            scanner="dependencies",
                            title=f"npm vulnerable package: {pkg}",
                            severity=sev,
                            file="package-lock.json",
                            detail=detail[:240],
                            recommendation="Run npm audit fix (review breaking changes) or upgrade manually.",
                            cwe="CWE-1104",
                        )
                    )
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            errors.append(f"npm audit failed: {exc}")

    return ScannerResult(name="dependencies", findings=findings, errors=errors)
