"""Command line entry point: scan what a change adds, fix what is safe to fix."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from .diff_parser import parse_diff
from .pipeline import FileReport, process_file
from .secrets import mask


def get_diff(args, root: Path) -> str:
    if args.diff:
        return sys.stdin.read() if args.diff == "-" else Path(args.diff).read_text()
    if args.staged:
        cmd = ["git", "diff", "--cached"]
    elif args.base:
        cmd = ["git", "diff", f"{args.base}...HEAD"]
    else:
        cmd = ["git", "diff", "HEAD"]
    out = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"patchwright: {' '.join(cmd)} failed:\n{out.stderr.strip()}")
    return out.stdout


def display_patch(report: FileReport) -> str:
    """The diff as shown on screen: secrets are masked so a screenshot or PR comment never leaks them."""
    text = report.patch
    for f in report.findings:
        if f.kind == "hardcoded_secret":
            text = text.replace(f.data["matched"], mask(f.data["matched"]))
    return text


def collect(args, root: Path) -> tuple[list[FileReport], int]:
    diff = get_diff(args, root)
    changes = parse_diff(diff) if diff.strip() else []
    reports, scanned = [], 0
    for ch in changes:
        target = root / ch.path
        if not ch.path.endswith(".py") or not target.is_file():
            continue
        scanned += 1
        touched = {a.line_no for a in ch.added}
        rep = process_file(ch.path, target.read_text(), touched)
        if rep.findings:
            reports.append(rep)
    return reports, scanned


def render(reports: list[FileReport], scanned: int) -> str:
    total = sum(len(r.findings) for r in reports)
    out = [f"patchwright: {scanned} changed Python file(s) scanned, {total} issue(s) found"]
    for r in reports:
        out.append(f"\n{r.path}")
        for f in r.findings:
            skipped = {id(x): why for x, why in r.skipped}
            if f in r.applied:
                status = "patch ready" if r.patch_ready else "patch withheld (failed validation)"
            else:
                status = f"needs review: {skipped.get(id(f), 'no automatic fix')}"
            out.append(f"  line {f.line_no:<4} {f.kind:<24} {f.severity:<7} [{status}]")
            out.append(f"           {f.explanation}")
        if r.validation:
            checks = ", ".join(f"{k}={'ok' if v else 'n/a' if v is None else 'FAIL'}"
                               for k, v in r.validation.checks.items())
            out.append(f"  checks: {checks}")
        if r.patch_ready:
            out.append("\n" + display_patch(r).rstrip("\n"))
    return "\n".join(out)


def to_json(reports: list[FileReport], scanned: int) -> str:
    return json.dumps({
        "scanned_files": scanned,
        "files": [{
            "path": r.path,
            "patch_ready": r.patch_ready,
            "checks": r.validation.checks if r.validation else {},
            "findings": [{"line": f.line_no, "kind": f.kind, "severity": f.severity,
                          "explanation": f.explanation, "fixed": f in r.applied and r.patch_ready}
                         for f in r.findings],
            "patch": display_patch(r) if r.patch_ready else "",
        } for r in reports],
    }, indent=2)


def apply_patches(reports: list[FileReport], root: Path) -> int:
    n = 0
    for r in reports:
        if not r.patch_ready:
            continue
        res = subprocess.run(["git", "apply"], input=r.patch, text=True, cwd=root, capture_output=True)
        if res.returncode == 0:
            n += 1
            print(f"applied patch to {r.path}")
        else:
            print(f"could not apply patch to {r.path}: {res.stderr.strip()}", file=sys.stderr)
    return n


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="patchwright",
        description="Scan the lines a change adds for leaked secrets and common vulnerabilities, "
                    "and propose patches that are validated before they are shown.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--staged", action="store_true", help="scan staged changes")
    src.add_argument("--base", metavar="REF", help="scan REF...HEAD (e.g. origin/main, like a pull request)")
    src.add_argument("--diff", metavar="FILE", help="read a unified diff from FILE (or - for stdin)")
    p.add_argument("--root", default=".", help="repository root (default: current directory)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--apply", action="store_true", help="apply validated patches to the working tree")
    p.add_argument("--exit-zero", action="store_true", help="always exit 0 (default: 1 when issues are found)")
    args = p.parse_args(argv)

    root = Path(args.root).resolve()
    reports, scanned = collect(args, root)
    print(to_json(reports, scanned) if args.json else render(reports, scanned))
    if args.apply:
        apply_patches(reports, root)
    return 0 if (args.exit_zero or not reports) else 1
