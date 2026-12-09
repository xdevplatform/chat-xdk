"""Shared verdict, finding, and report data structures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"

    @property
    def severity(self) -> int:
        if self is Verdict.PASS:
            return 0
        if self is Verdict.WARN:
            return 1
        return 2

    @property
    def exit_code(self) -> int:
        if self is Verdict.PASS:
            return 0
        if self is Verdict.WARN:
            return 2
        return 1

    def combine(self, other: Verdict) -> Verdict:
        return self if self.severity >= other.severity else other


@dataclass
class Finding:
    severity: Verdict
    category: str
    binding: str
    code: str
    message: str
    symbol: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["severity"] = self.severity.value
        return out


@dataclass
class CheckResult:
    name: str
    verdict: Verdict
    duration_ms: int
    summary: str
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "verdict": self.verdict.value,
            "duration_ms": self.duration_ms,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "metrics": self.metrics,
        }


@dataclass
class RegressionReport:
    from_ref: str
    to_ref: str
    from_sha: str
    to_sha: str
    verdict: Verdict
    checks: list[CheckResult]
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_ref": self.from_ref,
            "to_ref": self.to_ref,
            "from_sha": self.from_sha,
            "to_sha": self.to_sha,
            "verdict": self.verdict.value,
            "duration_ms": self.duration_ms,
            "checks": [c.to_dict() for c in self.checks],
        }


def verdict_from_findings(findings: list[Finding]) -> Verdict:
    verdict = Verdict.PASS
    for finding in findings:
        verdict = verdict.combine(finding.severity)
    return verdict
