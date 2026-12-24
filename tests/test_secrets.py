from pathlib import Path

from patchguard.diff_parser import parse_diff
from patchguard.models import AddedLine
from patchguard.secrets import redact, scan_lines

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable.diff"


def _lines():
    return [a for c in parse_diff(FIXTURE.read_text()) for a in c.added]


def test_detects_aws_key_with_location():
    findings = scan_lines(_lines())
    aws = [f for f in findings if f.kind == "AWS Access Key"]
    assert len(aws) == 1
    assert aws[0].file == "app/db.py"
    assert aws[0].line_no == 3


def test_masked_value_hides_middle():
    f = scan_lines(_lines())[0]
    assert f.masked.startswith("AKIA") and "*" in f.masked
    assert "IOSFODNN7" not in f.masked


def test_redact_removes_secret_from_text():
    lines = _lines()
    findings = scan_lines(lines)
    source = "\n".join(a.text for a in lines)
    cleaned = redact(source, findings)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "[REDACTED:AWS_ACCESS_KEY]" in cleaned


def test_normal_code_is_not_flagged():
    clean = [AddedLine("a.py", 1, 'name = "hello world"')]
    assert scan_lines(clean) == []


def test_high_entropy_assignment_is_flagged():
    line = AddedLine("a.py", 1, 'api_key = "x9Kq2LmZp8Rt4VwB7nYc1Hs6"')
    findings = scan_lines([line])
    assert len(findings) == 1
    assert findings[0].kind == "High-entropy secret"
