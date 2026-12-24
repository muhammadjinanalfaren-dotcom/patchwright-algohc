from dataclasses import dataclass, field


@dataclass
class AddedLine:
    """One line added by the diff, with its location in the new file."""
    file: str
    line_no: int
    text: str


@dataclass
class FileChange:
    path: str
    added: list[AddedLine] = field(default_factory=list)
    is_new_file: bool = False
