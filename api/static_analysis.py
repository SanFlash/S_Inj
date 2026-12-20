"""Conservative AST-based Python SQL injection source review.

This module parses source only. It never imports, compiles, or executes submitted code.
"""
import ast
from typing import Any


SOURCE_CALLS = {"input"}
REQUEST_ATTRIBUTES = {"args", "form", "values", "json", "query", "body", "params"}
SQL_SINKS = {"execute", "executemany", "exec_driver_sql"}
SQL_BUILDERS = {"format"}


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _is_user_source(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id in SOURCE_CALLS:
            return True
        if isinstance(item, ast.Attribute) and item.attr in REQUEST_ATTRIBUTES:
            return True
    return False


def _is_dynamic_sql(node: ast.AST, tainted: set[str]) -> bool:
    if not (_names(node) & tainted):
        return False
    for item in ast.walk(node):
        if isinstance(item, (ast.BinOp, ast.JoinedStr)):
            return True
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr in SQL_BUILDERS:
            return True
    return False


def analyse_python_source(source: str, filename: str, module: str) -> list[dict[str, Any]]:
    """Return AST-derived SQL source-to-sink findings with conservative local taint flow."""
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError, TypeError):
        return []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    # Process each lexical scope independently to avoid leaking taint between functions.
    scopes: list[ast.AST] = [tree]
    scopes.extend(node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))
    for scope in scopes:
        tainted: set[str] = set()
        dynamic_queries: set[str] = set()
        nodes = list(ast.walk(scope))
        nodes.sort(key=lambda node: (getattr(node, "lineno", 0), getattr(node, "col_offset", 0)))
        for node in nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is None:
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                assigned_names = {name for target in targets for name in _names(target)}
                if _is_user_source(value):
                    tainted.update(assigned_names)
                elif _names(value) & tainted:
                    tainted.update(assigned_names)
                    if _is_dynamic_sql(value, tainted):
                        dynamic_queries.update(assigned_names)
            elif isinstance(node, ast.Call):
                method = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""
                if method not in SQL_SINKS or not node.args:
                    continue
                query_arg = node.args[0]
                unsafe = _is_dynamic_sql(query_arg, tainted) or bool(_names(query_arg) & dynamic_queries)
                if not unsafe:
                    continue
                line = getattr(node, "lineno", 1)
                key = (line, method)
                if key in seen:
                    continue
                seen.add(key)
                evidence_lines = source.splitlines()
                evidence = evidence_lines[line - 1].strip() if line <= len(evidence_lines) else "SQL execution call"
                findings.append({
                    "id": f"ast-sql-{line}-{method}",
                    "rule_id": "SG-SQL-011",
                    "title": "AST analysis: user-controlled data reaches dynamic SQL",
                    "severity": "high",
                    "confidence": "high",
                    "category": "source_to_sink",
                    "cwe": "CWE-89",
                    "module": module,
                    "filename": filename,
                    "line": line,
                    "evidence": evidence[:500],
                    "remediation": "Use a fixed SQL statement with driver-supported placeholders and pass user-controlled values separately. Review the complete data flow.",
                    "status": "open",
                    "created_at": "",
                })
    return findings
