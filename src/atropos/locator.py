"""AST fault localization, traceback extraction, and Graphify context slicing."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from atropos.policy import is_test_path
from atropos.schemas import ExtractedTask

_IGNORED_DIRS = {".git", ".atropos", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules"}

_PY_TRACEBACK_RE = re.compile(r'File\s+"([^"]+\.py)",\s+line\s+(\d+)(?:,\s+in\s+([A-Za-z_][A-Za-z0-9_]*))?')
_PYTEST_COLON_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:py|ts|js)):(\d+):")
_PYTEST_FAILED_RE = re.compile(r"FAILED\s+([A-Za-z0-9_./\\-]+\.(?:py|ts|js))::([A-Za-z0-9_.:]+)")


@dataclass(frozen=True)
class TracebackFrame:
    file: str
    line: int
    symbol: str = ""


@dataclass(frozen=True)
class SymbolNode:
    file: str
    name: str
    lineno: int
    end_lineno: int
    calls: tuple[str, ...] = ()
    docstring: str = ""


@dataclass(frozen=True)
class LocalizationSlice:
    target_files: tuple[str, ...]
    matched_symbols: tuple[str, ...]
    context_text: str
    frames: tuple[TracebackFrame, ...] = field(default_factory=tuple)


def _normalize_rel_path(raw_path: str, repo_root: Path | None) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    if repo_root is not None:
        candidate = Path(raw_path)
        try:
            resolved = candidate.resolve() if candidate.is_absolute() else (repo_root / candidate).resolve()
            if resolved.is_relative_to(repo_root.resolve()):
                return resolved.relative_to(repo_root.resolve()).as_posix()
        except OSError:
            pass
    return cleaned.lstrip("./")


def parse_pytest_tracebacks(pytest_output: str, repo_root: Path | None = None) -> list[TracebackFrame]:
    """Extract normalized file/line/symbol frames from pytest stdout/stderr."""
    frames: list[TracebackFrame] = []
    seen: set[tuple[str, int, str]] = set()

    for m in _PY_TRACEBACK_RE.finditer(pytest_output or ""):
        rel = _normalize_rel_path(m.group(1), repo_root)
        line = int(m.group(2))
        sym = m.group(3) or ""
        key = (rel, line, sym)
        if key not in seen:
            seen.add(key)
            frames.append(TracebackFrame(file=rel, line=line, symbol=sym))

    for m in _PYTEST_COLON_RE.finditer(pytest_output or ""):
        rel = _normalize_rel_path(m.group(1), repo_root)
        line = int(m.group(2))
        key = (rel, line, "")
        if key not in seen:
            seen.add(key)
            frames.append(TracebackFrame(file=rel, line=line, symbol=""))

    for m in _PYTEST_FAILED_RE.finditer(pytest_output or ""):
        rel = _normalize_rel_path(m.group(1), repo_root)
        sym = m.group(2).split("::")[-1]
        key = (rel, 0, sym)
        if key not in seen:
            seen.add(key)
            frames.append(TracebackFrame(file=rel, line=0, symbol=sym))

    return frames


def _iter_source_py_files(repo_root: Path, include_tests: bool = False) -> list[Path]:
    root = Path(repo_root).resolve()
    files: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        rel_parts = path.relative_to(root).parts
        if any(part in _IGNORED_DIRS for part in rel_parts):
            continue
        rel_posix = path.relative_to(root).as_posix()
        if not include_tests and is_test_path(rel_posix):
            continue
        files.append(path)
    return files


def build_ast_call_graph(repo_root: Path) -> dict[str, Any]:
    """Build lightweight AST symbol & caller/callee map across source Python files."""
    root = Path(repo_root).resolve()
    nodes: list[SymbolNode] = []
    reverse_edges: dict[str, set[str]] = {}

    for py_file in _iter_source_py_files(root, include_tests=False):
        rel = py_file.relative_to(root).as_posix()
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                calls: list[str] = []
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Call):
                        if isinstance(inner.func, ast.Name):
                            calls.append(inner.func.id)
                        elif isinstance(inner.func, ast.Attribute):
                            calls.append(inner.func.attr)
                unique_calls = tuple(dict.fromkeys(calls))
                doc = ast.get_docstring(node) or ""
                end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                nodes.append(
                    SymbolNode(
                        file=rel,
                        name=node.name,
                        lineno=node.lineno,
                        end_lineno=end_ln,
                        calls=unique_calls,
                        docstring=doc.splitlines()[0][:120] if doc else "",
                    )
                )
                for callee in unique_calls:
                    reverse_edges.setdefault(callee, set()).add(f"{rel}:{node.name}")

    return {
        "nodes": nodes,
        "reverse_edges": {k: sorted(v) for k, v in reverse_edges.items()},
    }


def load_graphify_context(repo_root: Path, target_symbols: list[str] | None = None) -> str:
    """Read local `graphify-out/graph.json` when available, summarizing matching nodes."""
    graph_path = Path(repo_root).resolve() / "graphify-out" / "graph.json"
    if not graph_path.exists():
        return ""
    try:
        data = json.loads(graph_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""

    raw_nodes = data.get("nodes") if isinstance(data, dict) else None
    if not isinstance(raw_nodes, list):
        return ""

    wanted = {s.lower() for s in (target_symbols or [])}
    hits: list[str] = []
    for item in raw_nodes:
        if not isinstance(item, dict):
            continue
        label = str(item.get("label") or item.get("id") or "")
        source_file = str(item.get("source_file") or "")
        if not label:
            continue
        if not wanted or any(w in label.lower() for w in wanted):
            hits.append(f"{label} ({source_file})" if source_file else label)
        if len(hits) >= 8:
            break

    if not hits:
        return ""
    return "Graphify Context:\n- " + "\n- ".join(hits)


class ASTFaultLocator:
    """Compact fault localizer returning <=2500 chars around failing symbols & callers."""

    def localize(
        self,
        repo_root: Path,
        task: ExtractedTask | None = None,
        pytest_output: str = "",
        max_chars: int = 2500,
    ) -> LocalizationSlice:
        root = Path(repo_root).resolve()
        graph = build_ast_call_graph(root)
        nodes: list[SymbolNode] = graph["nodes"]
        reverse_edges: dict[str, list[str]] = graph["reverse_edges"]

        frames = parse_pytest_tracebacks(pytest_output, repo_root=root)

        candidate_files: list[str] = []
        candidate_symbols: list[str] = []
        if task is not None:
            for f in task.target_files:
                nf = _normalize_rel_path(f, root)
                if not is_test_path(nf) and (root / nf).is_file():
                    candidate_files.append(nf)
            candidate_symbols.extend(task.suspected_symbols)

        for frame in frames:
            if frame.symbol:
                # Extract function calls inside failing test frames to locate SUT symbols
                candidate_symbols.append(frame.symbol)
            if not is_test_path(frame.file) and (root / frame.file).is_file():
                candidate_files.append(frame.file)

        # Also inspect failing test files mentioned in frames for imported non-test modules/symbols
        for frame in frames:
            if is_test_path(frame.file) and (root / frame.file).is_file():
                try:
                    test_src = (root / frame.file).read_text(encoding="utf-8", errors="replace")
                    for n in nodes:
                        if re.search(rf"\b{re.escape(n.name)}\b", test_src):
                            candidate_symbols.append(n.name)
                            candidate_files.append(n.file)
                except OSError:
                    pass

        # Resolve matching AST SymbolNodes
        sym_set = {s.split(".")[-1] for s in candidate_symbols if s}
        matched_nodes: list[SymbolNode] = []
        for n in nodes:
            if n.name in sym_set or n.file in candidate_files:
                matched_nodes.append(n)

        # Fallback to first non-test source files if still empty
        if not matched_nodes and nodes:
            matched_nodes = nodes[:3]

        target_files = tuple(dict.fromkeys(n.file for n in matched_nodes))
        matched_symbols = tuple(dict.fromkeys(n.name for n in matched_nodes))

        sections: list[str] = []
        # Include exact line-numbered source snippets for matched target files
        for rel_file in target_files:
            file_path = root / rel_file
            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(lines[:120], start=1))
            sections.append(f"=== FILE: {rel_file} ===\n{numbered}")

        caller_notes: list[str] = []
        for sym in matched_symbols:
            callers = reverse_edges.get(sym, [])
            if callers:
                caller_notes.append(f"{sym} <- called by {', '.join(callers)}")
        if caller_notes:
            sections.append("=== CALL GRAPH ===\n" + "\n".join(caller_notes))

        graphify_summary = load_graphify_context(root, list(matched_symbols))
        if graphify_summary:
            sections.append("=== " + graphify_summary)

        if pytest_output.strip():
            tail = "\n".join(pytest_output.strip().splitlines()[-12:])
            sections.append(f"=== PYTEST FAILURE TAIL ===\n{tail}")

        combined = "\n\n".join(sections)
        if len(combined) > max_chars:
            combined = combined[: max_chars - 24] + "\n...[truncated cleanly]"

        return LocalizationSlice(
            target_files=target_files,
            matched_symbols=matched_symbols,
            context_text=combined,
            frames=tuple(frames),
        )
