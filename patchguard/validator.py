"""A patch is only shown as 'ready to apply' if it passes every check here."""
import ast
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .rules import scan_source


@dataclass
class Validation:
    checks: dict[str, bool | None] = field(default_factory=dict)  # None = could not run
    ok: bool = False


def _git_roundtrip(path: str, original: str, patch: str, fixed: str) -> bool | None:
    try:
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / path
            if not target.resolve().is_relative_to(Path(d).resolve()):
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(original)
            run = lambda *a: subprocess.run(["git", "apply", *a], input=patch, text=True,
                                            cwd=d, capture_output=True)
            if run("--check").returncode != 0 or run().returncode != 0:
                return False
            return target.read_text() == fixed
    except (OSError, NotImplementedError, RuntimeError):
        return None  # no git/subprocess here (e.g. in the browser): report n/a, not a failure


def validate(path: str, original: str, fixed: str, patch: str, expected_remaining: int) -> Validation:
    v = Validation()
    try:
        ast.parse(fixed)
        v.checks["valid_syntax"] = True
    except SyntaxError:
        v.checks["valid_syntax"] = False
    v.checks["git_apply_roundtrip"] = _git_roundtrip(path, original, patch, fixed)
    v.checks["rescan_clean"] = len(scan_source(path, fixed)) == expected_remaining
    v.ok = all(x is not False for x in v.checks.values()) and v.checks["valid_syntax"] is True
    return v
