from io import StringIO

from unidiff import PatchSet

from .models import AddedLine, FileChange


def parse_diff(diff_text: str) -> list[FileChange]:
    """Parse a unified diff and keep only the lines this change adds."""
    changes: list[FileChange] = []
    patch = PatchSet(StringIO(diff_text))

    for pf in patch:
        if pf.is_removed_file:
            continue
        path = pf.path
        change = FileChange(path=path, is_new_file=pf.is_added_file)
        for hunk in pf:
            for line in hunk:
                if line.is_added and line.target_line_no is not None:
                    change.added.append(
                        AddedLine(
                            file=path,
                            line_no=line.target_line_no,
                            text=line.value.rstrip("\n"),
                        )
                    )
        if change.added:
            changes.append(change)
    return changes
