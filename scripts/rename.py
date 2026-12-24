"""Usage: python scripts/rename.py "New Name"
Changes the product name everywhere a person can see it. The internal package folder stays `patchguard`."""
import re
import sys
from pathlib import Path

if len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 -]{0,29}", sys.argv[1]):
    sys.exit('Usage: python scripts/rename.py "New Name"   (letters, digits, spaces, hyphens; max 30)')
name = sys.argv[1]
low = name.lower().replace(" ", "-")
root = Path(__file__).resolve().parent.parent


def edit(rel: str, pairs: list[tuple[str, str]]) -> None:
    p = root / rel
    if not p.exists():
        print("skip (missing):", rel)
        return
    s = p.read_text()
    n = 0
    for old, new in pairs:
        n += s.count(old)
        s = s.replace(old, new)
    p.write_text(s)
    print(f"{rel}: {n} replacement(s)")


edit("web/index.html", [("PatchGuard AI", name), ("PatchGuard", name)])
edit("patchguard/web.py", [('title="PatchGuard AI"', f'title="{name}"')])
edit("patchguard/cli.py", [('prog="patchguard"', f'prog="{low}"'),
                           ('f"patchguard: {scanned}', f'f"{low}: {{scanned}}'),
                           ('f"patchguard: {\' \'.join(cmd)}', f'f"{low}: {{\' \'.join(cmd)}}')])
edit("README.md", [("PatchGuard AI", name), ("PatchGuard", name)])
