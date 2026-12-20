"""Conservative, non-executing AST SQL injection source review."""
import ast
from typing import Any

SOURCE_CALLS = {"input"}
REQUEST_ATTRIBUTES = {"args", "form", "values", "json", "query", "body", "params"}
SQL_SINKS = {"execute", "executemany", "exec_driver_sql"}


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _is_source(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id in SOURCE_CALLS:
            return True
        if isinstance(item, ast.Attribute) and item.attr in REQUEST_ATTRIBUTES:
            return True
    return False


def _dynamic(node: ast.AST, tainted: set[str]) -> bool:
    if not (_names(node) & tainted):
        return False
    return any(
        isinstance(item, (ast.BinOp, ast.JoinedStr))
        or (isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr == "format")
        for item in ast.walk(node)
    )


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    return ""


def analyse_python_source(source: str, filename: str, module: str) -> list[dict[str, Any]]:
    """Find local and one-or-more-hop helper-function taint flows without executing source."""
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError, TypeError):
        return []

    functions = {
        node.name: node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    # A summary records parameter positions that can reach an unsafe SQL sink,
    # and whether a function returns a tainted value.
    summaries: dict[str, tuple[set[int], bool]] = {name: (set(), False) for name in functions}

    def analyse_scope(scope: ast.AST, initial: set[str], summaries_now: dict[str, tuple[set[int], bool]]):
        tainted = set(initial)
        dynamic_queries: set[str] = set()
        sink_nodes: list[ast.Call] = []
        returned_tainted = False
        for node in sorted(ast.walk(scope), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node is not scope:
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is None:
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                assigned = {name for target in targets for name in _names(target)}
                if _is_source(value):
                    tainted.update(assigned)
                elif _names(value) & tainted:
                    tainted.update(assigned)
                    if _dynamic(value, tainted):
                        dynamic_queries.update(assigned)
                elif isinstance(value, ast.Call) and _call_name(value) in summaries_now:
                    _, returns_tainted = summaries_now[_call_name(value)]
                    if returns_tainted and any(_names(arg) & tainted or _is_source(arg) for arg in value.args):
                        tainted.update(assigned)
                        dynamic_queries.update(assigned)
            elif isinstance(node, ast.Return) and node.value is not None:
                returned_tainted |= bool(_names(node.value) & tainted) or _is_source(node.value)
                if isinstance(node.value, ast.Call) and _call_name(node.value) in summaries_now:
                    returned_tainted |= summaries_now[_call_name(node.value)][1]
            elif isinstance(node, ast.Call):
                method = node.func.attr if isinstance(node.func, ast.Attribute) else _call_name(node)
                if method in SQL_SINKS and node.args:
                    arg = node.args[0]
                    if _dynamic(arg, tainted) or bool(_names(arg) & dynamic_queries):
                        sink_nodes.append(node)
                helper = _call_name(node)
                if helper in summaries_now:
                    param_indexes, _ = summaries_now[helper]
                    for index in param_indexes:
                        if index < len(node.args) and (_names(node.args[index]) & tainted or _is_source(node.args[index])):
                            # The helper's sink is reported at its own line in the final pass.
                            break
        return tainted, dynamic_queries, sink_nodes, returned_tainted

    # Fixed-point summaries allow helper-to-helper propagation regardless of definition order.
    for _ in range(max(1, len(functions) + 1)):
        changed = False
        for name, fn in functions.items():
            params = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
            param_names = {p.arg for p in params}
            _, _, sinks, returns = analyse_scope(fn, param_names, summaries)
            indexes = {i for i, p in enumerate(params) if p.arg in param_names and sinks}
            summary = (indexes, returns)
            if summary != summaries[name]:
                summaries[name] = summary
                changed = True
        if not changed:
            break

    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    def add(node: ast.Call):
        method = node.func.attr if isinstance(node.func, ast.Attribute) else _call_name(node)
        line = getattr(node, "lineno", 1)
        key = (line, method)
        if key in seen:
            return
        seen.add(key)
        lines = source.splitlines()
        evidence = lines[line - 1].strip() if line <= len(lines) else "SQL execution call"
        findings.append({
            "id": f"ast-sql-{line}-{method}", "rule_id": "SG-SQL-011",
            "title": "AST analysis: user-controlled data reaches dynamic SQL",
            "severity": "high", "confidence": "medium", "category": "source_to_sink",
            "cwe": "CWE-89", "module": module, "filename": filename, "line": line,
            "evidence": evidence[:500],
            "remediation": "Use a fixed SQL statement with driver-supported placeholders and pass user-controlled values separately. Review the complete data flow.",
            "status": "open", "created_at": "",
        })

    # Analyse each function with tainted parameters, then confirm call sites pass tainted data.
    for fn in functions.values():
        params = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
        _, _, sinks, _ = analyse_scope(fn, {p.arg for p in params}, summaries)
        for sink in sinks:
            add(sink)

    # Caller-to-helper flows: tainted argument enters a helper parameter that reaches a sink.
    for scope in [tree, *functions.values()]:
        local_taint: set[str] = set()
        for node in sorted(ast.walk(scope), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not scope:
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is not None:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    assigned = {name for target in targets for name in _names(target)}
                    if _is_source(value) or (_names(value) & local_taint):
                        local_taint.update(assigned)
            elif isinstance(node, ast.Call):
                helper = _call_name(node)
                if helper in summaries:
                    indexes, _ = summaries[helper]
                    if any(i < len(node.args) and (_is_source(node.args[i]) or (_names(node.args[i]) & local_taint)) for i in indexes):
                        # Report the helper's SQL sink(s), not the call site.
                        fn = functions[helper]
                        _, _, sinks, _ = analyse_scope(fn, {p.arg for p in fn.args.args}, summaries)
                        for sink in sinks:
                            add(sink)

    # Local flows in module and functions.
    for scope in [tree, *functions.values()]:
        _, _, sinks, _ = analyse_scope(scope, set(), summaries)
        for sink in sinks:
            add(sink)

    return sorted(findings, key=lambda item: item["line"])
