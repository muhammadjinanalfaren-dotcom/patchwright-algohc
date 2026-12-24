"""Framework-free service layer: the web API and any other front end call this."""
import ast
import re
from io import StringIO

from .cli import display_patch
from .pipeline import FileReport, process_file

MAX_CHARS = 200_000
SAMPLE_NAME = "pasted.py"
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*$")


def _safe_path(path: str) -> str:
    """Names come from untrusted input and end up on disk, so only plain relative paths pass."""
    if not _SAFE_PATH.match(path) or ".." in path.split("/") or len(path) > 200:
        raise ValueError(f"Unsupported file name in input: {path[:60]!r}")
    return path


def _looks_like_diff(text: str) -> bool:
    head = text.lstrip()[:200]
    return head.startswith(("diff --git", "--- ", "@@")) or "\n@@ " in text[:2000]


def _rebuild_from_diff(text: str) -> list[tuple[str, str, set[int]]]:
    """New-side text of each changed .py file, padded so line numbers stay true."""
    from unidiff import PatchSet

    out = []
    for pf in PatchSet(StringIO(text)):
        if pf.is_removed_file or not pf.path.endswith(".py"):
            continue
        lines: dict[int, str] = {}
        added: set[int] = set()
        for hunk in pf:
            for ln in hunk:
                if (ln.is_added or ln.is_context) and ln.target_line_no:
                    lines[ln.target_line_no] = ln.value.rstrip("\n")
                    if ln.is_added:
                        added.add(ln.target_line_no)
        if lines:
            body = "\n".join(lines.get(i, "") for i in range(1, max(lines) + 1)) + "\n"
            out.append((_safe_path(pf.path), body, added))
    return out


def _file_result(r: FileReport, notes: list[str]) -> dict:
    why = {id(f): reason for f, reason in r.skipped}
    findings = []
    for f in r.findings:
        if f in r.applied and r.patch_ready:
            status, reason = "patched", ""
        elif f in r.applied:
            status, reason = "withheld", "the patch failed validation, so it is not shown"
        else:
            status, reason = "review", why.get(id(f), "no automatic fix")
        findings.append({"line": f.line_no, "kind": f.kind, "severity": f.severity,
                         "explanation": f.explanation, "status": status, "reason": reason})
    return {
        "path": r.path,
        "patch_ready": r.patch_ready,
        "checks": r.validation.checks if r.validation else {},
        "findings": findings,
        "patch": display_patch(r) if r.patch_ready else "",
        "notes": notes,
    }


def scan_text(text: str, filename: str = SAMPLE_NAME) -> dict:
    if not text.strip():
        raise ValueError("Paste some Python code or a unified diff first.")
    if len(text) > MAX_CHARS:
        raise ValueError(f"Input is too large for the demo (limit {MAX_CHARS:,} characters).")

    if _looks_like_diff(text):
        mode, jobs = "diff", _rebuild_from_diff(text)
        if not jobs:
            raise ValueError("No changed .py files found in that diff.")
    else:
        name = filename if _SAFE_PATH.match(filename) and ".." not in filename.split("/") else SAMPLE_NAME
        mode, jobs = "file", [(name if name.endswith(".py") else SAMPLE_NAME, text, None)]

    files, notes_all = [], []
    for path, source, touched in jobs:
        notes = []
        try:
            ast.parse(source)
        except SyntaxError:
            notes.append("This does not parse as complete Python, so only the secret scan ran."
                         + (" A diff needs enough context lines; paste the whole file or use the CLI."
                            if mode == "diff" else ""))
        files.append(_file_result(process_file(path, source, touched), notes))
        notes_all += notes

    total = sum(len(f["findings"]) for f in files)
    patched = sum(1 for f in files for x in f["findings"] if x["status"] == "patched")
    return {"mode": mode, "found": total, "patched": patched, "review": total - patched,
            "files": files}
