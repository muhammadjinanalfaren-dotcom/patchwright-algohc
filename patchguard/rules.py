"""Rule engine: finds vulnerabilities in Python source with the stdlib `ast`.

No network, no LLM. Every finding that has a known-safe fix carries a `fixer`
name that patcher.py knows how to apply.
"""
import ast
from collections import Counter
from dataclasses import dataclass, field

from .models import AddedLine
from .secrets import scan_line

SQL_METHODS = {"execute"}
OS_SHELL = {"os.system", "os.popen"}
SUBPROCESS = {"run", "call", "check_call", "check_output", "Popen"}
UNSAFE_LOADS = {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads"}


@dataclass
class Finding:
    file: str
    line_no: int
    kind: str  # sql_injection | command_injection | unsafe_deserialization | hardcoded_secret
    severity: str
    explanation: str
    fixer: str | None = None  # None = detect only, no safe automatic fix
    lines: set[int] = field(default_factory=set)  # every source line this finding touches
    data: dict = field(default_factory=dict, repr=False)


def dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def flatten_add(node: ast.AST) -> list[ast.AST] | None:
    if isinstance(node, ast.BinOp):
        if not isinstance(node.op, ast.Add):
            return None
        left, right = flatten_add(node.left), flatten_add(node.right)
        if left is None or right is None:
            return None
        return left + right
    return [node]


def _is_quoted(node: ast.AST) -> bool:
    """A value already passed through shlex.quote is treated as safe."""
    return isinstance(node, ast.Call) and dotted(node.func) == "shlex.quote"


def is_dynamic_str(node: ast.AST) -> bool:
    """True if the string is built from non-constant, unsanitised pieces."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and not _is_quoted(v.value) for v in node.values)
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            leaves = flatten_add(node) or []
            return any(not isinstance(x, ast.Constant) and not _is_quoted(x) for x in leaves)
        if isinstance(node.op, ast.Mod):
            return not isinstance(node.right, ast.Constant)
        return False
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
    ):
        return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, source: str):
        self.path = path
        self.findings: list[Finding] = []
        self.scopes: list[dict[str, tuple[ast.AST, ast.AST]]] = [{}]
        self.placeholder = "%s" if any(
            k in source for k in ("psycopg", "pymysql", "mysql")
        ) else "?"

    # ---- scope tracking: name -> (value expr, assign statement)
    def _scoped(self, node):
        self.scopes.append({})
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _scoped

    def visit_Assign(self, node: ast.Assign):
        self.generic_visit(node)
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self.scopes[-1][node.targets[0].id] = (node.value, node)

    def _resolve(self, node: ast.AST):
        """Return (expr, assign_stmt|None, name|None)."""
        if isinstance(node, ast.Name):
            for scope in reversed(self.scopes):
                if node.id in scope:
                    expr, stmt = scope[node.id]
                    return expr, stmt, node.id
        return node, None, None

    # ---- rules
    def visit_Call(self, call: ast.Call):
        self.generic_visit(call)
        name = dotted(call.func)

        if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS and call.args:
            expr, stmt, var = self._resolve(call.args[0])
            if is_dynamic_str(expr):
                self._add(call, "sql_injection", "high",
                          "SQL is built from user-controllable text, so input can change the query. "
                          "Use placeholders and pass values separately.",
                          "sql_params", stmt, expr=expr, call=call, var=var)

        elif name in OS_SHELL and call.args:
            expr, stmt, var = self._resolve(call.args[0])
            if is_dynamic_str(expr):
                self._add(call, "command_injection", "high",
                          f"{name} runs a shell command built from variable text; "
                          "input like '; rm -rf ~' becomes extra commands.",
                          "shell_quote", stmt, expr=expr, call=call, var=var)

        elif name.startswith("subprocess.") and name.split(".")[-1] in SUBPROCESS and call.args:
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in call.keywords)
            expr, stmt, var = self._resolve(call.args[0])
            if shell and is_dynamic_str(expr):
                self._add(call, "command_injection", "high",
                          f"{name}(..., shell=True) with a command built from variable text "
                          "lets input inject extra shell commands.",
                          "shell_quote", stmt, expr=expr, call=call, var=var)

        elif name in UNSAFE_LOADS:
            self._add(call, "unsafe_deserialization", "high",
                      f"{name} can execute arbitrary code when given untrusted bytes. "
                      "Prefer a data format such as JSON.", None, None, call=call)

        elif name == "yaml.load" and not any(k.arg == "Loader" for k in call.keywords) and len(call.args) < 2:
            self._add(call, "unsafe_deserialization", "high",
                      "yaml.load without a safe Loader can construct arbitrary Python objects.",
                      "yaml_safe", None, call=call)

    def _add(self, node, kind, severity, explanation, fixer, stmt, **data):
        lines = {node.lineno}
        if stmt is not None:
            lines.add(stmt.lineno)
        data["placeholder"] = self.placeholder
        self.findings.append(Finding(self.path, node.lineno, kind, severity, explanation, fixer, lines, data))


def scan_source(path: str, source: str, only_lines: set[int] | None = None) -> list[Finding]:
    """Scan a whole Python file. If only_lines is given, keep findings touching those lines."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        tree = None

    if tree is not None:
        v = _Visitor(path, source)
        v.visit(tree)
        loads = Counter(
            n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        )
        for f in v.findings:
            f.data["tree"] = tree
            f.data["name_loads"] = loads
            f.data["source"] = source
        findings.extend(v.findings)

    for i, text in enumerate(source.splitlines(), start=1):
        for s in scan_line(AddedLine(path, i, text)):
            findings.append(Finding(
                path, i, "hardcoded_secret", "high",
                f"{s.kind} committed in source ({s.masked}). Anyone with repo access can use it; "
                "rotate it and load it from the environment instead.",
                "env_var" if tree is not None else None, {i},
                {"matched": s.matched, "secret_kind": s.kind, "tree": tree},
            ))

    if only_lines is not None:
        findings = [f for f in findings if f.lines & only_lines]
    findings.sort(key=lambda f: f.line_no)
    return findings
