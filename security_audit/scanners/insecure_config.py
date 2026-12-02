from __future__ import annotations

import re
from pathlib import Path

from security_audit.models import Finding, ScannerResult, Severity
from security_audit.scanners._fs import iter_files, is_probably_text, read_text

CONFIG_RULES: list[tuple[str, Severity, str, re.Pattern[str], str]] = [
    (
        "Debug mode enabled",
        Severity.HIGH,
        "CWE-489",
        re.compile(r"(?i)(?:DEBUG|debug)\s*[:=]\s*(?:True|true|1|yes|on)\b"),
        "Disable debug in production; gate behind environment checks.",
    ),
    (
        "Django SECRET_KEY hardcoded",
        Severity.CRITICAL,
        "CWE-798",
        re.compile(r"SECRET_KEY\s*=\s*['\"][^'\"]+['\"]"),
        "Load SECRET_KEY from environment or a secret manager.",
    ),
    (
        "Flask / Django ALLOWED_HOSTS wildcard",
        Severity.MEDIUM,
        "CWE-346",
        re.compile(r"ALLOWED_HOSTS\s*=\s*\[[^\]]*['\"]\\?\*['\"]"),
        "Restrict ALLOWED_HOSTS to known domains.",
    ),
    (
        "CORS allow all origins",
        Severity.HIGH,
        "CWE-942",
        re.compile(
            r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|"
            r"cors\(.*origin\s*[:=]\s*['\"]?\*|"
            r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|"
            r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])"
        ),
        "Restrict CORS to explicit trusted origins.",
    ),
    (
        "TLS / SSL verification disabled",
        Severity.HIGH,
        "CWE-295",
        re.compile(
            r"(?i)(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
            r"CURLOPT_SSL_VERIFYPEER.*false|InsecureSkipVerify\s*:\s*true)"
        ),
        "Always verify TLS certificates in production code.",
    ),
    (
        "HTTP URL used for sensitive endpoint",
        Severity.MEDIUM,
        "CWE-319",
        re.compile(r"(?i)(?:api|auth|login|token|password).{0,40}http://"),
        "Use HTTPS for authentication and API traffic.",
    ),
    (
        "Docker running as privileged",
        Severity.HIGH,
        "CWE-250",
        re.compile(r"(?i)privileged\s*:\s*true"),
        "Avoid privileged containers; drop capabilities and use least privilege.",
    ),
    (
        "Docker host network mode",
        Severity.MEDIUM,
        "CWE-668",
        re.compile(r"(?i)network_mode\s*:\s*['\"]?host['\"]?"),
        "Prefer bridge/user-defined networks over host networking.",
    ),
    (
        "SESSION_COOKIE_SECURE disabled",
        Severity.HIGH,
        "CWE-614",
        re.compile(r"SESSION_COOKIE_SECURE\s*=\s*False"),
        "Set SESSION_COOKIE_SECURE = True behind HTTPS.",
    ),
    (
        "SESSION_COOKIE_HTTPONLY disabled",
        Severity.HIGH,
        "CWE-1004",
        re.compile(r"SESSION_COOKIE_HTTPONLY\s*=\s*False"),
        "Keep session cookies HttpOnly to reduce XSS impact.",
    ),
    (
        "HSTS / SECURE_SSL_REDIRECT disabled",
        Severity.MEDIUM,
        "CWE-319",
        re.compile(r"(?i)(?:SECURE_SSL_REDIRECT|SECURE_HSTS_SECONDS)\s*=\s*(?:False|0)\b"),
        "Enable HTTPS redirect and HSTS in production.",
    ),
    (
        "Express trust proxy / cookie parser misconfig smell",
        Severity.LOW,
        "CWE-16",
        re.compile(r"(?i)app\.set\(\s*['\"]trust proxy['\"]\s*,\s*true\s*\)"),
        "Only trust proxy if behind a known reverse proxy; document hop count.",
    ),
    (
        "Flask app.secret_key hardcoded",
        Severity.CRITICAL,
        "CWE-798",
        re.compile(r"(?i)app\.secret_key\s*=\s*['\"][^'\"]+['\"]"),
        "Load web framework secrets from environment / secret manager.",
    ),
]


def scan_insecure_config(root: Path) -> ScannerResult:
    findings: list[Finding] = []
    interesting_suffixes = {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".env",
        ".ini",
        ".cfg",
        ".conf",
        ".tf",
        ".hcl",
    }

    for path in iter_files(root):
        name = path.name.lower()
        if path.suffix.lower() not in interesting_suffixes and name not in {
            "dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
        }:
            if not (name.startswith(".env") or name.startswith("docker-compose")):
                continue
        if not is_probably_text(path):
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = str(path.relative_to(root))
        for title, severity, cwe, pattern, recommendation in CONFIG_RULES:
            for line_no, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    findings.append(
                        Finding(
                            scanner="insecure_config",
                            title=title,
                            severity=severity,
                            file=rel,
                            line=line_no,
                            detail=line.strip()[:200],
                            recommendation=recommendation,
                            cwe=cwe,
                        )
                    )

    return ScannerResult(name="insecure_config", findings=findings)
