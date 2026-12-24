import math
import re
from dataclasses import dataclass

from .models import AddedLine

# (name, compiled pattern)
PATTERNS = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Stripe Secret Key", re.compile(r"\bsk_(live|test)_[0-9a-zA-Z]{24,}\b")),
    ("Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]

# assignment like: api_key = "xxxxx" / SECRET: 'xxxxx'
ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<name>[a-z0-9_]*(secret|token|passw(or)?d|api[_-]?key|credential)[a-z0-9_]*)
    \s*[:=]\s*
    (?P<q>["'])(?P<value>[^"']{12,})(?P=q)
    """
)

ENTROPY_THRESHOLD = 3.8


@dataclass
class SecretFinding:
    file: str
    line_no: int
    kind: str
    matched: str

    @property
    def masked(self) -> str:
        return mask(self.matched)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan_line(line: AddedLine) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    seen: set[str] = set()

    for kind, pattern in PATTERNS:
        for m in pattern.finditer(line.text):
            findings.append(SecretFinding(line.file, line.line_no, kind, m.group(0)))
            seen.add(m.group(0))

    for m in ASSIGNMENT.finditer(line.text):
        value = m.group("value")
        if value in seen:
            continue
        if shannon_entropy(value) >= ENTROPY_THRESHOLD:
            findings.append(
                SecretFinding(line.file, line.line_no, "High-entropy secret", value)
            )
            seen.add(value)
    return findings


def scan_lines(lines: list[AddedLine]) -> list[SecretFinding]:
    out: list[SecretFinding] = []
    for line in lines:
        out.extend(scan_line(line))
    return out


def redact(text: str, findings: list[SecretFinding]) -> str:
    """Replace every found secret with a placeholder before text leaves the machine."""
    for f in sorted(findings, key=lambda x: len(x.matched), reverse=True):
        text = text.replace(f.matched, "[REDACTED:" + f.kind.upper().replace(" ", "_") + "]")
    return text
