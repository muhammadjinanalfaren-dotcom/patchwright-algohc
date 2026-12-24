from pathlib import Path

from patchguard.analyzer import analyze
from patchguard.diff_parser import parse_diff
from patchguard.secrets import scan_lines

changes = parse_diff(Path("tests/fixtures/vulnerable.diff").read_text())
secrets = scan_lines([a for c in changes for a in c.added])
print("SECRETS:", [(s.kind, s.line_no, s.masked) for s in secrets])
for v in analyze(changes, secrets):
    print("VULN:", v)
