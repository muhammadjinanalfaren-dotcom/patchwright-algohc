import json

from patchguard.service import scan_text

CODE = '''import os
import yaml

API_TOKEN = "x9Kq2LmZp8Rt4VwB7nYc1Hs6"


def find_by_email(conn, email):
    query = f"SELECT * FROM users WHERE email = '{email}'"
    return conn.execute(query).fetchall()


def read_config(text):
    return yaml.load(text)
'''

NEW_FILE_DIFF = (
    "diff --git a/app/new.py b/app/new.py\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/app/new.py\n"
    "@@ -0,0 +1,4 @@\n"
    "+import yaml\n"
    "+\n"
    "+def cfg(t):\n"
    "+    return yaml.load(t)\n"
)


def test_pasted_file_is_scanned_and_secret_is_masked():
    res = scan_text(CODE)
    assert res["mode"] == "file" and res["found"] == 3 and res["patched"] == 3
    assert res["files"][0]["patch_ready"] is True
    assert "x9Kq2LmZp8Rt4VwB7nYc1Hs6" not in json.dumps(res)


def test_new_file_diff_is_rebuilt_and_scanned():
    res = scan_text(NEW_FILE_DIFF)
    assert res["mode"] == "diff"
    assert res["files"][0]["path"] == "app/new.py"
    assert "yaml.safe_load(t)" in res["files"][0]["patch"]


def test_broken_python_still_runs_secret_scan_and_explains():
    res = scan_text('KEY = "AKIAIOSFODNN7EXAMPLE"\ndef broken(:\n')
    assert res["found"] == 1 and res["patched"] == 0
    assert "does not parse" in res["files"][0]["notes"][0]


def test_empty_and_oversized_input_are_rejected():
    for bad in ("   ", "x = 1\n" * 100_000):
        try:
            scan_text(bad)
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_path_traversal_in_a_diff_is_rejected():
    evil = NEW_FILE_DIFF.replace("b/app/new.py", "b/../../tmp/evil.py")
    try:
        scan_text(evil)
    except ValueError as e:
        assert "Unsupported file name" in str(e)
        return
    raise AssertionError("expected ValueError")


def test_validator_refuses_to_write_outside_its_temp_dir():
    from pathlib import Path

    from patchguard.validator import _git_roundtrip

    outside = Path("/tmp/patchguard_escape_test.py")
    outside.unlink(missing_ok=True)
    assert _git_roundtrip("../patchguard_escape_test.py", "x = 1\n", "", "x = 2\n") is False
    assert not outside.exists()
