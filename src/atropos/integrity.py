"""Cryptographic test-suite locking and AST diff anti-tamper guard ('No Fake Green')."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from atropos.policy import is_test_path
from atropos.schemas import PolicyResult, PolicyVerdict

_DANGEROUS_CALL_NAMES = {"eval", "exec", "__import__", "compile"}
_DANGEROUS_ATTR_CALLS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "remove"),
    ("os", "unlink"),
    ("shutil", "rmtree"),
}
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


def _count_asserts_and_pass_excepts(tree: ast.AST) -> tuple[int, int]:
    asserts = 0
    bare_pass_excepts = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            asserts += 1
        elif isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                bare_pass_excepts += 1
    return asserts, bare_pass_excepts


def _find_dangerous_primitives(tree: ast.AST) -> list[str]:
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _DANGEROUS_CALL_NAMES:
                hits.append(node.func.id)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                pair = (node.func.value.id, node.func.attr)
                if pair in _DANGEROUS_ATTR_CALLS:
                    hits.append(f"{pair[0]}.{pair[1]}")
                if pair[0] == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            hits.append("subprocess(..., shell=True)")
    return hits


def ast_check_source_patch(old_src: str, new_src: str) -> PolicyResult:
    """Block syntax breaks, silenced exceptions (`except: pass`), assertion removal, and dangerous APIs."""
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

    old_asserts, old_swallows = _count_asserts_and_pass_excepts(old_tree)
    new_asserts, new_swallows = _count_asserts_and_pass_excepts(new_tree)

    if new_asserts < old_asserts:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_ASSERT_REMOVED",
            reason=f"Proposed patch removed assertion(s) ({old_asserts} -> {new_asserts})",
        )

    if new_swallows > old_swallows:
        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="AST_SILENCED_EXCEPT",
            reason="Proposed patch added error-swallowing `except: pass` block",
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

    # Check skip/xfail decorators anywhere in file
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

    real_asserts = 0
    for node in ast.walk(tree):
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
