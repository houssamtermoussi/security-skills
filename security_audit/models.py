from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass
class Finding:
    scanner: str
    title: str
    severity: Severity
    file: str | None = None
    line: int | None = None
    detail: str = ""
    recommendation: str = ""
    cwe: str | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScannerResult:
    name: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped: bool = False
    skip_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AuditReport:
    target: str
    scanners: list[ScannerResult] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        items: list[Finding] = []
        for scanner in self.scanners:
            items.extend(scanner.findings)
        return sorted(
            items,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.file or "", f.line or 0),
        )

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "summary": self.counts_by_severity(),
            "total_findings": len(self.findings),
            "scanners": [s.to_dict() for s in self.scanners],
            "findings": [f.to_dict() for f in self.findings],
        }
