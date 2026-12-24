from pathlib import Path

from patchguard.diff_parser import parse_diff

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable.diff"


def test_only_added_lines_are_returned():
    changes = parse_diff(FIXTURE.read_text())
    assert len(changes) == 1
    assert changes[0].path == "app/db.py"
    texts = [a.text for a in changes[0].added]
    assert any("AKIA" in t for t in texts)
    assert not any("name = ?" in t for t in texts)


def test_line_numbers_point_to_new_file():
    changes = parse_diff(FIXTURE.read_text())
    key_line = next(a for a in changes[0].added if "AKIA" in a.text)
    assert key_line.line_no == 3
