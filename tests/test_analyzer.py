from patchguard.analyzer import build_prompt, parse_response
from patchguard.diff_parser import parse_diff
from patchguard.secrets import scan_lines
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable.diff"


def test_prompt_never_contains_the_secret():
    changes = parse_diff(FIXTURE.read_text())
    lines = [a for c in changes for a in c.added]
    prompt = build_prompt(changes[0], scan_lines(lines))
    assert "AKIAIOSFODNN7EXAMPLE" not in prompt
    assert "[REDACTED:AWS_ACCESS_KEY]" in prompt
    assert "3:" in prompt


def test_parse_response_handles_fenced_json():
    raw = '```json\n[{"line": 6, "kind": "sql_injection", "severity": "high", "explanation": "String concat."}]\n```'
    vulns = parse_response(raw, "app/db.py")
    assert len(vulns) == 1 and vulns[0].line_no == 6


def test_parse_response_survives_garbage():
    assert parse_response("sorry, no idea", "x.py") == []
    assert parse_response("[not json]", "x.py") == []
