"""Two CodeQL rules read without CodeQL, for the hygiene test (`tests/test_repo.py`, T-238).

The CodeQL sprint lane runs only after the push; PR #580 went red there three times with rules the pre-push hook did
not know. This module mirrors them on the syntax tree:

- `import_cycles`: `py/unsafe-cyclic-import` and `py/cyclic-import` (`Imports/Cyclic.qll`). CodeQL counts an import
  under `if TYPE_CHECKING:` as executed. Measured on #580 and on `main`: a cycle whose imports all run when the modules
  load is a finding, and so is a cycle that starts with a `TYPE_CHECKING` import, even when the way back is an import
  inside a function (#580, `gate_client` ↔ `_gate_permissions`). A cycle closed only by imports inside functions, or
  by one plain import at the top and one inside a function, is no finding on `main` (`templates` ↔ `_area`,
  `templates` ↔ `_account_page`), so the mirror does not report it either.
- `unused_globals`: `py/unused-global-variable` (`Variables/UnusedModuleVariable.ql`). A module-level variable no
  statement of its module reads, unless the module exports it: named in `__all__`, or a public name bound directly in
  the module body. A public name bound only inside an `if`, a loop or a `try` is not exported, and CodeQL reports it
  like a private one (`tests/test_fail2ban_reason.py`, October 2026). Use by another module does not count (#580:
  `_PART_METHODS`, `_FETCH_TIMEOUT`).

Both read more uses than CodeQL does where in doubt (a string equal to the name, any read in a nested scope): the
mirror may miss a finding, it must never report one CodeQL does not.
"""

import ast
import os
import re

# The scopes of their own: a read in one of them reaches the module's variable from anywhere in the module.
_INNER_SCOPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_BLOCKS = (ast.If, ast.With, ast.AsyncWith, ast.Try, *_LOOPS) + ((ast.TryStar,) if hasattr(ast, "TryStar") else ())


def _is_type_checking(test) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _is_name_main(test) -> bool:
    return isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"


def module_imports(source: str, path: str, known) -> list:
    """(line, target, kind) of every import in the file `path` of another file of `known` (repository paths): kind
    `top` (runs when the module loads), `typing` (under `if TYPE_CHECKING:`) or `func` (inside a function). Like
    CodeQL it skips imports under `if __name__ == "__main__":` and a package (`__init__.py`) as a target."""
    here = os.path.dirname(path)
    package = here.split("/") if here else []

    def target(dotted: str):
        parts = dotted.split(".")
        for candidate in (os.path.join(*parts) + ".py", os.path.join(here, *parts) + ".py"):
            if candidate in known and candidate != path:
                return candidate
        return None

    def resolve(node) -> list:
        if isinstance(node, ast.Import):
            return [target(a.name) for a in node.names]
        if node.level:
            module = ".".join(package[: len(package) - node.level + 1] + ([node.module] if node.module else []))
        else:
            module = node.module or ""
        whole = target(module) if module else None
        if whole:
            return [whole]
        return [target(f"{module}.{a.name}" if module else a.name) for a in node.names]

    found = []

    def visit(node, kind: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                found.extend((child.lineno, t, kind) for t in resolve(child) if t)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                visit(child, "func")
            elif isinstance(child, ast.If) and kind != "func" and _is_name_main(child.test):
                continue
            elif isinstance(child, ast.If) and kind != "func" and _is_type_checking(child.test):
                for statement in child.body:
                    visit(ast.Module(body=[statement], type_ignores=[]), "typing")
                for statement in child.orelse:
                    visit(ast.Module(body=[statement], type_ignores=[]), kind)
            else:
                visit(child, kind)

    visit(ast.parse(source), "top")
    return found


def import_cycles(sources: dict) -> list:
    """(path, line, target) of every import that begins a cycle CodeQL reports, over `sources` ({path: text}): an
    import at the top whose target comes back through imports that all run at load time (a `TYPE_CHECKING` import
    counts), or a `TYPE_CHECKING` import whose target comes back by any import."""
    edges = {path: module_imports(text, path, sources) for path, text in sources.items()}

    def reaches(start: str, goal: str, kinds: set) -> bool:
        seen, todo = {start}, [start]
        while todo:
            for _, nxt, kind in edges[todo.pop()]:
                if kind in kinds and nxt not in seen:
                    if nxt == goal:
                        return True
                    seen.add(nxt)
                    todo.append(nxt)
        return False

    found = []
    for path, imports in sorted(edges.items()):
        for line, nxt, kind in imports:
            back = {"top": {"top", "typing"}, "typing": {"top", "typing", "func"}}.get(kind)
            if back and reaches(nxt, path, back):
                found.append((path, line, nxt))
    return found


def _bound_names(target) -> list:
    if isinstance(target, ast.Name):
        return [target]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for e in target.elts for n in _bound_names(e)]
    if isinstance(target, ast.Starred):
        return _bound_names(target.value)
    return []


def _acceptable(name: str) -> bool:
    """CodeQL's `name_acceptable_for_unused_variable`."""
    return bool(re.fullmatch(r"_+", name)) or name in ("empty", "dummy") or "unused" in name or name.startswith("__")


def unused_globals(source: str) -> list:
    """(line, name) of every module-level variable of `source` that CodeQL reports as `py/unused-global-variable`."""
    tree = ast.parse(source)
    exported = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            names = node.value.elts if isinstance(node.value, ast.List) else None
            if names is None or not all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in names):
                return []  # a computed `__all__`: CodeQL reports nothing in the module
            exported |= {e.value for e in names}
    for node in ast.walk(tree):
        func = node.func if isinstance(node, ast.Call) else None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "__all__":
            return []

    # Every binding at module level: (anchor, loop, names, nested). A read counts when it comes after the anchor, or
    # anywhere inside the same module-level loop.
    bindings = []

    def walk(statements, loop, nested: bool) -> None:
        for st in statements:
            groups = []
            if isinstance(st, ast.Assign):
                groups = [_bound_names(t) for t in st.targets]
            elif isinstance(st, (ast.AnnAssign, ast.AugAssign)) and st.value is not None:
                groups = [_bound_names(st.target)]
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                groups = [_bound_names(st.target)]
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                groups = [_bound_names(i.optional_vars) for i in st.items if i.optional_vars is not None]
            for names in filter(None, groups):
                anchor = st if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)) else names[-1]
                bindings.append((anchor, st if isinstance(st, _LOOPS) else loop, names, nested))
            if isinstance(st, _BLOCKS):
                inner = loop or (st if isinstance(st, _LOOPS) else None)
                for field in ("body", "orelse", "finalbody"):
                    walk(getattr(st, field, []), inner, True)
                for handler in getattr(st, "handlers", []):
                    walk(handler.body, inner, True)

    walk(tree.body, None, False)
    exported |= {n.id for _, _, names, nested in bindings if not nested for n in names if not n.id.startswith("_")}
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            exported.add(st.name)
        elif isinstance(st, (ast.Import, ast.ImportFrom)):
            exported |= {(a.asname or a.name).split(".")[0] for a in st.names}

    inner_reads = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    top_reads = []

    def reads(node, inner: bool, loop) -> None:
        for child in ast.iter_child_nodes(node):
            deeper = inner or isinstance(child, _INNER_SCOPES)
            here = child if (not inner and loop is None and isinstance(child, _LOOPS)) else loop
            name = child.target if isinstance(child, ast.AugAssign) else child
            if isinstance(name, ast.Name) and (isinstance(name.ctx, ast.Load) or name is not child):
                if deeper:
                    inner_reads.add(name.id)
                else:
                    top_reads.append((name, here))
            reads(child, deeper, here)

    reads(tree, False, None)

    def read_later(name, anchor, loop) -> bool:
        end = (anchor.end_lineno, anchor.end_col_offset)
        return any(
            r.id == name.id and ((r.lineno, r.col_offset) > end or (loop is not None and in_loop is loop))
            for r, in_loop in top_reads
        )

    found = []
    for anchor, loop, names, _ in bindings:
        unused = [
            n
            for n in names
            if n.id not in exported
            and not _acceptable(n.id)
            and n.id not in inner_reads
            and not read_later(n, anchor, loop)
        ]
        if len(unused) == len(names) or len(names) == 1:  # a tuple counts only when none of its names is read
            found += [(n.lineno, n.id) for n in unused]
    return sorted(set(found))
