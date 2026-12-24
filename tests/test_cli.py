import contextlib
import io
import json
import subprocess
import tempfile
from pathlib import Path

from patchguard.cli import main

CLEAN = 'import sqlite3\n\n\ndef get(conn, n):\n    return conn.execute("SELECT * FROM t WHERE n = ?", (n,))\n'
RISKY = (
    'import sqlite3\n\nKEY = "AKIAIOSFODNN7EXAMPLE"\n\n\ndef get(conn, n):\n'
    '    return conn.execute("SELECT * FROM t WHERE n = ?", (n,))\n\n\n'
    'def bad(conn, n):\n    q = "SELECT * FROM t WHERE n = \'" + n + "\'"\n    return conn.execute(q)\n'
)


def _repo(d: Path) -> Path:
    git = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (d / "app.py").write_text(CLEAN)
    git("add", ".")
    git("commit", "-qm", "init")
    (d / "app.py").write_text(RISKY)  # uncommitted change = the "pull request"
    return d


def _run(*argv) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(list(argv))
    return code, buf.getvalue()


def test_cli_fails_when_issues_are_found():
    with tempfile.TemporaryDirectory() as t:
        code, _ = _run("--root", str(_repo(Path(t))))
        assert code == 1


def test_cli_json_masks_secret_and_has_validated_patch():
    with tempfile.TemporaryDirectory() as t:
        _, out = _run("--root", str(_repo(Path(t))), "--json")
        f = json.loads(out)["files"][0]
        assert f["patch_ready"] is True
        assert "AKIAIOSFODNN7EXAMPLE" not in out
        assert {x["kind"] for x in f["findings"]} == {"hardcoded_secret", "sql_injection"}


def test_apply_then_rescan_is_clean():
    with tempfile.TemporaryDirectory() as t:
        root = _repo(Path(t))
        _run("--root", str(root), "--apply", "--exit-zero")
        code, _ = _run("--root", str(root))
        assert code == 0
        text = (root / "app.py").read_text()
        assert 'os.environ["KEY"]' in text and "execute(q, (n,))" in text


def test_clean_change_exits_zero():
    with tempfile.TemporaryDirectory() as t:
        root = _repo(Path(t))
        (root / "app.py").write_text(CLEAN + "\n\ndef extra():\n    return 1\n")
        code, _ = _run("--root", str(root))
        assert code == 0
