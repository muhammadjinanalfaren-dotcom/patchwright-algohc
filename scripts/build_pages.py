"""Builds docs/ for GitHub Pages: the same page, with the Python engine running in the browser."""
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
out = root / "docs"
out.mkdir(exist_ok=True)

skip = {"analyzer.py", "web.py", "__main__.py"}
bundle = {p.name: p.read_text() for p in sorted((root / "patchguard").glob("*.py")) if p.name not in skip}
(out / "pg_bundle.json").write_text(json.dumps(bundle))

flag = ('<script>window.PG_STATIC=true</script>\n'
        '<script src="https://cdn.jsdelivr.net/pyodide/v0.26.4/full/pyodide.js"></script>\n')
html = (root / "web" / "index.html").read_text()
(out / "index.html").write_text(html.replace("</head>", flag + "</head>", 1))
(out / ".nojekyll").write_text("")
print("built docs/ with", len(bundle), "python files")
