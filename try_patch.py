from pathlib import Path

from patchguard.pipeline import process_file

path = "tests/fixtures/vulnerable_app.py"
r = process_file(path, Path(path).read_text())

print(f"FOUND {len(r.findings)} issue(s)")
for f in r.findings:
    print(f"  line {f.line_no:>3}  {f.kind:<24} {f.severity}")
print(f"\nPATCHED {len(r.applied)}, NEEDS A HUMAN {len(r.skipped)}")
for f, why in r.skipped:
    print(f"  line {f.line_no:>3}  {f.kind}: {why}")
print("\nVALIDATION:", r.validation.checks if r.validation else "n/a")
print("PATCH READY:", r.patch_ready, "\n")
print(r.patch)
