from dataclasses import dataclass, field

from .patcher import make_patch
from .rules import Finding, scan_source
from .validator import Validation, validate


@dataclass
class FileReport:
    path: str
    findings: list[Finding]
    applied: list[Finding] = field(default_factory=list)
    skipped: list[tuple[Finding, str]] = field(default_factory=list)
    patch: str = ""
    validation: Validation | None = None

    @property
    def patch_ready(self) -> bool:
        return bool(self.patch) and self.validation is not None and self.validation.ok


def process_file(path: str, source: str, touched: set[int] | None = None) -> FileReport:
    """Scan one file; fix only what the change touches; validate before offering the patch."""
    if source and not source.endswith("\n"):
        source += "\n"
    everything = scan_source(path, source)
    mine = [f for f in everything if touched is None or f.lines & touched]
    report = FileReport(path, mine)
    if not mine:
        return report

    result = make_patch(path, source, mine)
    report.applied, report.skipped, report.patch = result.applied, result.skipped, result.patch
    if result.applied:
        expected = len(everything) - len(result.applied)
        report.validation = validate(path, source, result.fixed_source, result.patch, expected)
        if not report.validation.ok:
            report.patch = ""  # never show a patch that failed validation
    return report
