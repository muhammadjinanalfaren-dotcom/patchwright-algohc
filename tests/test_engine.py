import ast

from patchguard.patcher import make_patch
from patchguard.pipeline import process_file
from patchguard.rules import scan_source

DB = '''import sqlite3

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

def get_user(conn, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(query)
'''


def test_detects_secret_and_sql_injection():
    kinds = {f.kind: f.line_no for f in scan_source("app/db.py", DB)}
    assert kinds["hardcoded_secret"] == 3
    assert kinds["sql_injection"] == 7


def test_only_touched_lines_are_reported():
    assert len(process_file("app/db.py", DB, touched={3}).findings) == 1
    assert process_file("app/db.py", DB, touched={3}).findings[0].kind == "hardcoded_secret"
    assert process_file("app/db.py", DB, touched={1}).findings == []


def test_sql_patch_is_parameterized_and_validated():
    r = process_file("app/db.py", DB)
    assert r.patch_ready
    assert 'query = "SELECT * FROM users WHERE name = ?"' in r.patch
    assert "conn.execute(query, (name,))" in r.patch
    assert all(v is not False for v in r.validation.checks.values())


def test_secret_moves_to_environment():
    r = process_file("app/db.py", DB)
    assert 'AWS_KEY = os.environ["AWS_KEY"]' in r.patch
    assert "+import os" in r.patch


def test_command_injection_is_quoted():
    src = 'import subprocess\n\ndef ls(p):\n    subprocess.run(f"ls {p}", shell=True)\n'
    r = process_file("a.py", src)
    assert r.patch_ready
    assert "shlex.quote(str(p))" in r.patch and "+import shlex" in r.patch


def test_yaml_load_becomes_safe_load():
    r = process_file("a.py", "import yaml\n\ndef f(t):\n    return yaml.load(t)\n")
    assert r.patch_ready and "yaml.safe_load(t)" in r.patch


def test_pickle_is_reported_but_not_auto_fixed():
    r = process_file("a.py", "import pickle\n\ndef f(b):\n    return pickle.loads(b)\n")
    assert len(r.findings) == 1 and r.patch == ""
    assert "human" in r.skipped[0][1]


def test_unsafe_shape_is_refused_not_guessed():
    src = 'def s(c, t):\n    return c.execute("SELECT * FROM t WHERE n LIKE \'%" + t + "%\'")\n'
    r = process_file("a.py", src)
    assert len(r.findings) == 1 and r.patch == ""
    assert "quoted literal" in r.skipped[0][1]


def test_clean_code_has_no_findings():
    r = process_file("a.py", 'def f(c):\n    return c.execute("SELECT 1")\n')
    assert r.findings == [] and not r.patch_ready


def test_fixed_source_still_compiles():
    fixed = make_patch("app/db.py", DB, scan_source("app/db.py", DB)).fixed_source
    ast.parse(fixed)
