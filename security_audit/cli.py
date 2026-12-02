from __future__ import annotations

import argparse
import sys
from pathlib import Path

from security_audit import __version__
from security_audit.models import AuditReport, SEVERITY_ORDER, Severity
from security_audit.report import render_markdown, write_reports
from security_audit.scanners import SCANNERS, run_all_scanners


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="thtest",
        description="Defensive security audit for web applications (OWASP-oriented scanners + report).",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Project directory to audit (default: current directory)",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="reports",
        help="Directory for Markdown/JSON reports (default: reports)",
    )
    parser.add_argument(
        "--basename",
        default="audit",
        help="Base filename for reports (default: audit)",
    )
    parser.add_argument(
        "--scanner",
        action="append",
        dest="scanners",
        choices=[name for name, _ in SCANNERS],
        help="Run only selected scanner(s); can be repeated",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="Exit non-zero if findings at this severity or worse exist (default: high)",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Also print the Markdown report to stdout",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _should_fail(report: AuditReport, fail_on: str) -> bool:
    threshold = SEVERITY_ORDER[Severity(fail_on)]
    return any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.target).resolve()
    if not target.is_dir():
        print(f"error: target is not a directory: {target}", file=sys.stderr)
        return 2

    selected = set(args.scanners) if args.scanners else None
    scanners = run_all_scanners(target, selected=selected)
    report = AuditReport(target=str(target), scanners=scanners)

    out_dir = Path(args.output_dir)
    if not out_dir.is_absolute():
        out_dir = Path.cwd() / out_dir
    md_path, json_path = write_reports(report, out_dir, basename=args.basename)

    counts = report.counts_by_severity()
    print(f"Audited: {target}")
    print(
        "Findings — "
        + ", ".join(f"{k}={v}" for k, v in counts.items() if v)
        + ("" if any(counts.values()) else "none")
    )
    print(f"Wrote: {md_path}")
    print(f"Wrote: {json_path}")

    if args.stdout:
        print()
        print(render_markdown(report))

    return 1 if _should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
