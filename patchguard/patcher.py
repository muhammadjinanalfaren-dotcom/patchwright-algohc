"""Applies known-safe fix recipes as span edits, then renders a unified diff."""
import ast
import difflib
import json
import re
from dataclasses import dataclass

from .rules import Finding, flatten_add

# An edit replaces bytes [start, end) with `text`. Offsets are into the UTF-8 source.
Edit = tuple[int, int, str, bool]  # (start, end, text, is_insert)


class Unpatchable(Exception):
    pass


def _starts(src: bytes) -> list[int]:
    out, pos = [0], 0
    for line in src.split(b"\n"):
        pos += len(line) + 1
        out.append(pos)
    return out


def _span(starts, node: ast.AST) -> tuple[int, int]:
    return (starts[node.lineno - 1] + node.col_offset,
            starts[node.end_lineno - 1] + node.end_col_offset)


def _ensure_import(tree: ast.Module, starts: list[int], name: str, edits: list[Edit]) -> None:
    for n in tree.body:
        if isinstance(n, ast.Import) and any(a.name == name for a in n.names):
            return
    after = 0
    body = tree.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        after = body[0].end_lineno
    for n in body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            after = max(after, n.end_lineno)
    pos = starts[min(after, len(starts) - 1)]
    edits.append((pos, pos, f"import {name}\n", True))


# ---------------- recipes: each adds edits or raises Unpatchable

def _fix_sql(f: Finding, tree, starts, edits):
    expr, call = f.data["expr"], f.data["call"]
    if len(call.args) != 1 or call.keywords:
        raise Unpatchable("execute() already has other arguments")
    if f.data["var"] and f.data["name_loads"][f.data["var"]] > 1:
        raise Unpatchable("the query variable is reused elsewhere")

    parts: list[tuple[str, object]] = []
    if isinstance(expr, ast.JoinedStr):
        for v in expr.values:
            if isinstance(v, ast.Constant):
                parts.append(("s", v.value))
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                parts.append(("v", v.value))
            else:
                raise Unpatchable("f-string uses conversions or format specs")
    else:
        leaves = flatten_add(expr)
        if leaves is None:
            raise Unpatchable("only + and f-strings are auto-fixed for SQL")
        for leaf in leaves:
            if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str):
                parts.append(("s", leaf.value))
            else:
                parts.append(("v", leaf))

    joined, params = "", []
    for kind, x in parts:
        if kind == "s":
            joined += x
        else:
            joined += "\0"
            params.append(x)
    joined = re.sub(r"""(['"])\0\1""", "\0", joined)  # drop quotes around a placeholder
    if re.search(r"'[^']*\0[^']*'|\"[^\"]*\0[^\"]*\"", joined):
        raise Unpatchable("a value sits inside a larger quoted literal (e.g. LIKE '%x%')")
    joined = joined.replace("\0", f.data["placeholder"])

    values = [ast.unparse(p) for p in params]
    tup = f"({values[0]},)" if len(values) == 1 else "(" + ", ".join(values) + ")"

    s, e = _span(starts, expr)
    edits.append((s, e, json.dumps(joined, ensure_ascii=False), False))
    _, arg_end = _span(starts, call.args[0])
    edits.append((arg_end, arg_end, ", " + tup, True))


def _quote(node: ast.AST) -> ast.AST:
    return ast.Call(
        func=ast.Attribute(value=ast.Name("shlex", ast.Load()), attr="quote", ctx=ast.Load()),
        args=[ast.Call(func=ast.Name("str", ast.Load()), args=[node], keywords=[])],
        keywords=[],
    )


def _wrap_add(n: ast.AST) -> ast.AST:
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return ast.BinOp(_wrap_add(n.left), ast.Add(), _wrap_add(n.right))
    return n if isinstance(n, ast.Constant) else _quote(n)


def _match_quote_style(new_text: str, original: str) -> str:
    """ast.unparse prefers single quotes; keep the author's double quotes when it is safe."""
    if '"' not in original:
        return new_text
    return re.sub(r"""(?<![\w'])(f?)'([^'"\\\n]*)'""", r'\1"\2"', new_text)


def _fix_shell(f: Finding, tree, starts, edits):
    expr = f.data["expr"]
    if f.data["var"] and f.data["name_loads"][f.data["var"]] > 1:
        raise Unpatchable("the command variable is reused elsewhere")
    if isinstance(expr, ast.JoinedStr):
        new_vals, prev = [], None
        for v in expr.values:
            if isinstance(v, ast.FormattedValue):
                if isinstance(prev, ast.Constant) and str(prev.value)[-1:] in "'\"":
                    raise Unpatchable("value is already inside quotes in the command")
                new_vals.append(ast.FormattedValue(_quote(v.value), v.conversion, v.format_spec))
            else:
                new_vals.append(v)
            prev = v
        new = ast.JoinedStr(values=new_vals)
    elif isinstance(expr, ast.BinOp) and flatten_add(expr) is not None:
        new = _wrap_add(expr)
    else:
        raise Unpatchable("only f-strings and + concatenation are auto-fixed")
    s, e = _span(starts, expr)
    original = f.data["source"].encode()[s:e].decode()
    edits.append((s, e, _match_quote_style(ast.unparse(new), original), False))
    _ensure_import(tree, starts, "shlex", edits)


def _fix_yaml(f: Finding, tree, starts, edits):
    s, e = _span(starts, f.data["call"].func)
    edits.append((s, e, "yaml.safe_load", False))


def _fix_env(f: Finding, tree, starts, edits):
    if tree is None:
        raise Unpatchable("file does not parse")
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                and isinstance(n.value, ast.Constant) and n.value.value == f.data["matched"] \
                and n.value.lineno == f.line_no:
            s, e = _span(starts, n.value)
            edits.append((s, e, f'os.environ["{n.targets[0].id.upper()}"]', False))
            _ensure_import(tree, starts, "os", edits)
            return
    raise Unpatchable("secret is not a plain `NAME = \"...\"` assignment")


RECIPES = {"sql_params": _fix_sql, "shell_quote": _fix_shell, "yaml_safe": _fix_yaml, "env_var": _fix_env}


@dataclass
class PatchResult:
    fixed_source: str
    patch: str
    applied: list[Finding]
    skipped: list[tuple[Finding, str]]  # (finding, honest reason)


def make_patch(path: str, source: str, findings: list[Finding]) -> PatchResult:
    if source and not source.endswith("\n"):
        source += "\n"
    src = source.encode()
    starts = _starts(src)

    edits: list[Edit] = []
    applied, skipped = [], []
    for f in findings:
        if f.fixer is None:
            skipped.append((f, "no safe automatic fix; needs a human decision"))
            continue
        local: list[Edit] = []
        try:
            RECIPES[f.fixer](f, f.data.get("tree"), starts, local)
        except Unpatchable as why:
            skipped.append((f, str(why)))
            continue
        edits.extend(local)
        applied.append(f)

    seen, uniq = set(), []  # de-duplicate identical import inserts
    for ed in edits:
        key = (ed[0], ed[1], ed[2])
        if key not in seen:
            seen.add(key)
            uniq.append(ed)

    out = src
    for s, e, text, is_insert in sorted(uniq, key=lambda x: (x[0], 0 if x[3] else 1), reverse=True):
        out = out[:s] + text.encode() + out[e:]
    fixed = out.decode()

    patch = "".join(difflib.unified_diff(
        source.splitlines(True), fixed.splitlines(True), f"a/{path}", f"b/{path}"))
    return PatchResult(fixed, patch, applied, skipped)
