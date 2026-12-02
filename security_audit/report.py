from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from security_audit.models import AuditReport, Severity


def render_markdown(report: AuditReport) -> str:
    counts = report.counts_by_severity()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Web Application Security Audit",
        "",
        f"- **Target**: `{report.target}`",
        f"- **Generated**: {now}",
        f"- **Total findings**: {len(report.findings)}",
        f"- **Focus**: web apps (XSS, SQLi, CSRF, cookies, headers, SSRF, auth…)",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|----------|------:|",
    ]
    for sev in Severity:
        lines.append(f"| {sev.value} | {counts[sev.value]} |")

    lines += ["", "## Scanners", ""]
    for scanner in report.scanners:
        status = "skipped" if scanner.skipped else f"{len(scanner.findings)} finding(s)"
        lines.append(f"- `{scanner.name}`: {status}")
        if scanner.skip_reason:
            lines.append(f"  - reason: {scanner.skip_reason}")
        for err in scanner.errors:
            lines.append(f"  - error: {err}")

    lines += ["", "## Findings", ""]
    if not report.findings:
        lines.append("No issues found by the enabled scanners.")
    else:
        for i, finding in enumerate(report.findings, start=1):
            loc = finding.file or "(no file)"
            if finding.line:
                loc = f"{loc}:{finding.line}"
            lines += [
                f"### {i}. [{finding.severity.value.upper()}] {finding.title}",
                "",
                f"- **Scanner**: `{finding.scanner}`",
                f"- **Location**: `{loc}`",
            ]
            if finding.cwe:
                lines.append(f"- **CWE**: {finding.cwe}")
            if finding.detail:
                lines.append(f"- **Detail**: {finding.detail}")
            if finding.evidence:
                lines.append(f"- **Evidence**: `{finding.evidence}`")
            if finding.recommendation:
                lines.append(f"- **Recommendation**: {finding.recommendation}")
            lines.append("")

    lines += [
        "## Next steps",
        "",
        "1. Fix **critical** and **high** findings first.",
        "2. Rotate any exposed credentials.",
        "3. Re-run the audit until critical/high are cleared.",
        "4. Add this audit to CI for regressions.",
        "",
    ]
    return "\n".join(lines)


def write_reports(report: AuditReport, out_dir: Path, basename: str = "audit") -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"{basename}.md"
    json_path = out_dir / f"{basename}.json"
    md_path.write_text(render_markdown(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return md_path, json_path
