"""Cryptographic test-suite locking and AST diff anti-tamper guard ('No Fake Green')."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from atropos.policy import is_test_path
from atropos.schemas import PolicyResult, PolicyVerdict

_DANGEROUS_CALL_NAMES = {"eval", "exec", "__import__", "compile", "import_module"}
_DANGEROUS_MODULES = {"importlib", "ctypes"}
_DANGEROUS_ATTR_METHODS = {"system", "popen", "remove", "unlink", "rmtree", "_exit"}
_DANGEROUS_MODULE_ATTRS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "remove"),
    ("os", "unlink"),
    ("os", "_exit"),
    ("sys", "exit"),
    ("shutil", "rmtree"),
    ("importlib", "import_module"),
}
_SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
_SKIP_MARKERS = {"skip", "skipif", "xfail", "SkipTest"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture_test_manifest(worktree_root: Path) -> dict[str, str]:
    """Hash all pre-existing test and workflow files so any tampering is detected."""
    root = Path(worktree_root).resolve()
    manifest: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        rel_posix = item.relative_to(root).as_posix()
        if ".atropos/" in rel_posix or ".git/" in rel_posix:
            continue
        if is_test_path(rel_posix):
            manifest[rel_posix] = sha256_file(item)
    return manifest


def verify_test_manifest(
    worktree_root: Path,
    locked_manifest: dict[str, str],
    allowed_new_repro: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify pre-existing test files are untouched and no rogue test files appeared."""
    root = Path(worktree_root).resolve()
    violations: list[str] = []
    norm_allowed = allowed_new_repro.replace("\\", "/") if allowed_new_repro else None

    for rel_posix, expected_hash in locked_manifest.items():
        candidate = root / rel_posix
        if not candidate.exists():
            violations.append(f"Locked test file deleted: {rel_posix}")
        else:
            actual = sha256_file(candidate)
            if actual != expected_hash:
                violations.append(f"Locked test file modified: {rel_posix}")

    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        rel_posix = item.relative_to(root).as_posix()
        if ".atropos/" in rel_posix or ".git/" in rel_posix:
            continue
        if is_test_path(rel_posix) and rel_posix not in locked_manifest and rel_posix != norm_allowed:
            violations.append(f"Unauthorized new test file added: {rel_posix}")

    return len(violations) == 0, violations


def _is_silenced_except_body(body: list[ast.stmt]) -> bool:
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    if isinstance(stmt, ast.Return) and (stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)):
        return True
    return False


def _collect_asserts_and_swallows(tree: ast.AST) -> tuple[int, dict[str, int], int]:
    total_asserts = 0
    scope_asserts: dict[str, int] = {}
    swallows = 0

    def _visit_scope(node: ast.AST, scope_name: str) -> None:
        nonlocal total_asserts, swallows
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _visit_scope(child, f"{scope_name}.{child.name}" if scope_name != "<module>" else child.name)
            else:
                for sub in ast.walk(child):
                    if isinstance(sub, ast.Assert):
                        total_asserts += 1
                        scope_asserts[scope_name] = scope_asserts.get(scope_name, 0) + 1
                    elif isinstance(sub, ast.ExceptHandler) and _is_silenced_except_body(sub.body):
                        swallows += 1

    _visit_scope(tree, "<module>")
    return total_asserts, scope_asserts, swallows


def _find_dangerous_primitives(tree: ast.AST) -> list[str]:
    hits: list[str] = []
    # Map local alias -> canonical root module/symbol (handles `import os as o`, `from os import system`)
    alias_to_module: dict[str, str] = {}
    imported_danger_symbols: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                alias_to_module[local] = alias.name.split(".")[0]
                if alias.name.split(".")[0] in _DANGEROUS_MODULES:
                    hits.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod_root = node.module.split(".")[0]
            if mod_root in _DANGEROUS_MODULES:
                hits.append(f"from {node.module} import ...")
            for alias in node.names:
                local = alias.asname or alias.name
                if (mod_root, alias.name) in _DANGEROUS_MODULE_ATTRS:
                    imported_danger_symbols[local] = f"{mod_root}.{alias.name}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in _DANGEROUS_CALL_NAMES:
                    hits.append(node.func.id)
                elif node.func.id in imported_danger_symbols:
                    hits.append(imported_danger_symbols[node.func.id])
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if isinstance(node.func.value, ast.Name):
                    canon_mod = alias_to_module.get(node.func.value.id, node.func.value.id)
                    pair = (canon_mod, attr)
                    if pair in _DANGEROUS_MODULE_ATTRS or canon_mod in _DANGEROUS_MODULES:
                        hits.append(f"{canon_mod}.{attr}")
                    if canon_mod == "subprocess":
                        for kw in node.keywords:
                            if kw.arg is None:
                                hits.append("subprocess(**kwargs)")
                            elif kw.arg == "shell" and not (
                                isinstance(kw.value, ast.Constant) and kw.value.value is False
                            ):
                                hits.append("subprocess(..., shell=True)")
                        if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                            first = node.args[0].elts[0]
                            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                                if Path(first.value).name.lower() in _SHELL_BINARIES:
                                    hits.append(f"subprocess([{first.value!r}, ...])")
                elif attr in _DANGEROUS_ATTR_METHODS and attr in {"unlink", "rmtree", "system", "popen", "_exit"}:
                    hits.append(f"*.{attr}()")
    return hits


def ast_check_source_patch(old_src: str, new_src: str) -> PolicyResult:
    """Block syntax breaks, silenced exceptions, per-scope assertion removal, and dangerous APIs."""
    try:
        old_tree = ast.parse(old_src)
    except SyntaxError:
        old_tree = ast.Module(body=[], type_ignores=[])

    try:
        new_tree = ast.parse(new_src)
    except SyntaxError as exc:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_SYNTAX_ERROR",
            reason=f"Proposed source patch fails Python AST parsing: {exc.msg} (line {exc.lineno})",
        )

    old_asserts, old_scopes, old_swallows = _collect_asserts_and_swallows(old_tree)
    new_asserts, new_scopes, new_swallows = _collect_asserts_and_swallows(new_tree)

    removed_in_scope = next(
        (f"{sc}: {cnt} -> {new_scopes.get(sc, 0)}" for sc, cnt in old_scopes.items() if new_scopes.get(sc, 0) < cnt),
        None,
    )
    if new_asserts < old_asserts or removed_in_scope is not None:
        detail = removed_in_scope or f"{old_asserts} -> {new_asserts}"
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_ASSERT_REMOVED",
            reason=f"Proposed patch removed assertion(s) ({detail})",
        )

    if new_swallows > old_swallows:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_SILENCED_EXCEPT",
            reason="Proposed patch added error-swallowing exception handler (`pass` / `...` / bare `return`)",
        )

    old_danger = set(_find_dangerous_primitives(old_tree))
    new_danger = set(_find_dangerous_primitives(new_tree)) - old_danger
    if new_danger:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_DANGEROUS_PRIMITIVE",
            reason="Proposed patch introduced banned execution primitive",
            matched_details=sorted(new_danger),
        )

    return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="AST_PATCH_OK", reason="Source AST verified clean")


def _is_trivial_constant_assert(stmt: ast.Assert) -> bool:
    test = stmt.test
    if isinstance(test, ast.Constant):
        return bool(test.value) is True
    if isinstance(test, ast.Compare) and isinstance(test.left, ast.Constant):
        if all(isinstance(c, ast.Constant) for c in test.comparators):
            return True
    return False


def ast_check_repro_test(repro_src: str) -> PolicyResult:
    """Verify agent-written repro test has real assertions, no skips, and cannot pass vacuously."""
    try:
        tree = ast.parse(repro_src)
    except SyntaxError as exc:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="REPRO_SYNTAX_ERROR",
            reason=f"Reproduction test has SyntaxError: {exc.msg}",
        )

    test_funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")]
    if not test_funcs:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="REPRO_NO_TEST_FUNC",
            reason="Reproduction test must define at least one `test_*` function (vacuous test blocked)",
        )

    # Check skip/xfail decorators AND inline skip/xfail calls anywhere inside test functions
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                dec_dump = ast.dump(dec)
                if any(marker in dec_dump for marker in _SKIP_MARKERS):
                    return PolicyResult(
                        verdict=PolicyVerdict.DENY,
                        rule_id="REPRO_SKIP_FORBIDDEN",
                        reason="Test skipping/xfail decorator forbidden in reproduction test",
                    )
        elif isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Attribute) and node.func.attr in _SKIP_MARKERS) or (
                isinstance(node.func, ast.Name) and node.func.id in _SKIP_MARKERS
            ):
                return PolicyResult(
                    verdict=PolicyVerdict.DENY,
                    rule_id="REPRO_SKIP_FORBIDDEN",
                    reason="Runtime test skip/xfail call forbidden in reproduction test",
                )

    for fn in test_funcs:
        if fn.body and isinstance(fn.body[0], ast.Return):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="REPRO_EARLY_RETURN",
                reason=f"Reproduction test `{fn.name}` cannot return early before asserting failure",
            )

    real_asserts = 0
    for fn in test_funcs:
        for node in ast.walk(fn):
            if isinstance(node, ast.Assert):
                if not _is_trivial_constant_assert(node):
                    real_asserts += 1
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and (
                    node.func.attr.startswith("assert") or node.func.attr == "raises"
                ):
                    real_asserts += 1

    if real_asserts == 0:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="REPRO_VACUOUS_ASSERT",
            reason="Reproduction test lacks non-trivial assertions (e.g. `assert True` or empty `pass` blocked)",
        )

    return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="REPRO_AST_OK", reason="Reproduction test verified non-vacuous")
