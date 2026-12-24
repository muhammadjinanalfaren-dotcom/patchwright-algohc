# Patchwright

**Review a code change before it merges.** Patchwright scans added Python lines for hardcoded secrets and selected security issues, proposes conservative fixes, and validates a patch before marking it ready.

[**Try the live browser demo**](https://muhammadjinanalfaren-dotcom.github.io/patchwright/) · [Source code](https://github.com/muhammadjinanalfaren-dotcom/patchwright)

> The scanner is rule-based and deterministic. It does not call an AI model in the shipped scan-and-fix flow.

## What it checks

| Finding | Current behavior |
| --- | --- |
| Hardcoded secrets and high-entropy credentials | Masks detected values in displayed output; can propose moving an assignment to an environment variable |
| SQL injection patterns | Can propose parameterized queries for supported source shapes |
| Shell command construction | Can propose quoting values for supported `os.system` / `subprocess` patterns |
| Unsafe YAML loading | Can replace supported `yaml.load` calls with `yaml.safe_load` |
| Unsafe deserialization such as `pickle.loads` | Reports the issue for human review; does not invent an automatic fix |

Coverage is intentionally limited. This is a lightweight review aid, not a complete security scanner or a substitute for code review, tests, or a dedicated SAST tool. Only changed/added lines are considered when scanning a diff.

## How patch validation works

A proposed patch is marked ready only when the validator confirms:

1. The resulting Python source parses.
2. The patch applies cleanly with `git apply` and recreates the expected fixed file (CLI/server environment).
3. A re-scan finds no unexpected additional findings.

If a safe transformation cannot be determined, the finding stays in **needs review**. In the browser-only GitHub Pages demo, the Git round-trip check is unavailable and is reported as `n/a`; syntax and re-scan checks still run. The CLI and self-hosted API can perform the Git check when Git is installed.

## Quick start

Requires Python 3.10+ and Git.

```bash
git clone https://github.com/muhammadjinanalfaren-dotcom/patchwright.git
cd patchwright

python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

python -m pip install -r requirements-dev.txt
python -m pytest -q
```

## Scan a repository

Run these commands from the repository you want to review:

```bash
# Scan unstaged changes against HEAD
python -m patchguard --root /path/to/repo

# Scan staged changes
python -m patchguard --root /path/to/repo --staged

# Compare a branch with its merge base (PR-style)
python -m patchguard --root /path/to/repo --base origin/main

# Read a unified diff from a file or stdin
python -m patchguard --root /path/to/repo --diff changes.patch
git diff origin/main...HEAD | python -m patchguard --root /path/to/repo --diff -

# Machine-readable output
python -m patchguard --root /path/to/repo --json

# Apply only patches that passed validation
python -m patchguard --root /path/to/repo --apply
```

The CLI scans changed `.py` files. Review the proposed diff before committing or deploying any change.

## Run the web interface locally

```bash
uvicorn patchguard.web:app --host 127.0.0.1 --port 8000
```

Then open [http://127.0.0.1:8000](http://127.0.0.1:8000). The self-hosted API receives submitted source text for processing. Do not expose an instance publicly without adding appropriate authentication, rate limiting, and deployment controls.

## Live demo and privacy

The GitHub Pages demo runs the Python scanner in the browser using Pyodide. The pasted code is processed client-side and is not sent to a Patchwright backend. The first scan downloads the browser runtime and may take a little longer.

The separate self-hosted FastAPI interface sends the submitted text to the server running that instance. These are different deployment modes; check which one you are using before pasting sensitive code.

## Project structure

- `patchguard/` — scanner, rules, patch generation, validation, CLI, and web API.
- `web/` — browser interface.
- `docs/` — generated GitHub Pages build; regenerate it with `python scripts/build_pages.py`.
- `tests/` — automated tests for parsing, detection, patching, validation, and service behavior.
- `scripts/` — demo repository and GitHub Pages build helpers.

The Python package is currently named `patchguard`; the project/repository name is **Patchwright**.

## Known limitations

- Python source only; the rule set covers selected patterns, not every vulnerability.
- Static rules can produce false positives and can miss issues outside their patterns.
- Automatic fixes are limited to recognized code shapes. A syntactically valid patch is not proof that application behavior is correct.
- The optional `patchguard/analyzer.py` file is an experimental LLM prototype. It is not wired into the shipped scan flow and is not required to run the scanner.
- The GitHub Pages build cannot run the Git-based patch round-trip check in the browser.

## Development

Install test and runtime dependencies with `python -m pip install -r requirements-dev.txt`, then run `python -m pytest -q`.

To rebuild the static demo after changing `web/index.html` or the Python engine:

```bash
python scripts/build_pages.py
```

Commit the generated `docs/` output together with the source change so GitHub Pages stays in sync.

## License

MIT. See [LICENSE](LICENSE).
