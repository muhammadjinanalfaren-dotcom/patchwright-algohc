import json
import os
import re
from dataclasses import dataclass

import anthropic

from .models import FileChange
from .secrets import SecretFinding, redact

MODEL = os.environ.get("PATCHGUARD_MODEL", "claude-sonnet-5-5")

SYSTEM = """You are a security reviewer for code diffs.
You receive ONLY the lines added by a change, each prefixed with its line number in the new file.
Find these classes of vulnerability: sql_injection, command_injection, unsafe_deserialization, path_traversal.
Ignore style issues. Ignore anything shown as [REDACTED:...]; secrets are handled elsewhere.
Only report issues you can point to on a specific added line. If there are none, return [].
Respond with a JSON array and nothing else. Each item:
{"line": <int>, "kind": "<class>", "severity": "low|medium|high|critical",
 "explanation": "<max 2 sentences: why this line is exploitable>"}"""


@dataclass
class Vulnerability:
    file: str
    line_no: int
    kind: str
    severity: str
    explanation: str


def build_prompt(change: FileChange, findings: list[SecretFinding]) -> str:
    """Numbered added lines with secrets redacted before leaving the machine."""
    numbered = "\n".join(f"{a.line_no}: {a.text}" for a in change.added)
    header = f"File: {change.path}\n"
    return header + redact(numbered, findings)


def parse_response(raw: str, path: str) -> list[Vulnerability]:
    start, end = raw.find("["), raw.rfind("]")
    if start == -1 or end == -1:
        return []
    try:
        items = json.loads(raw[start : end + 1])
    except json.JSONDecodeError:
        return []
    out = []
    for it in items:
        try:
            out.append(
                Vulnerability(
                    file=path,
                    line_no=int(it["line"]),
                    kind=str(it["kind"]),
                    severity=str(it.get("severity", "medium")),
                    explanation=str(it["explanation"]),
                )
            )
        except (KeyError, ValueError, TypeError):
            continue
    return out


def analyze(changes: list[FileChange], findings: list[SecretFinding]) -> list[Vulnerability]:
    client = anthropic.Anthropic()
    results: list[Vulnerability] = []
    for change in changes:
        file_findings = [f for f in findings if f.file == change.path]
        msg = client.messages.create(
            model=MODEL,
            max_tokens=1000,
            system=SYSTEM,
            messages=[{"role": "user", "content": build_prompt(change, file_findings)}],
        )
        text = "".join(b.text for b in msg.content if b.type == "text")
        results.extend(parse_response(text, change.path))
    return results
