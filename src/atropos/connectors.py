"""Optional partner connectors (Graphify MCP/AST, Treg tool gateway, and GitHub fixture loader)."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
import httpx

from atropos.audit import AuditLogger, redact_secrets
from atropos.config import AtroposConfig
from atropos.locator import build_ast_call_graph, load_graphify_context
from atropos.schemas import ActorRole, EventType, TrustLevel


class GraphifyConnector:
    """Queries local `graphify-out/graph.json` or Graphify MCP endpoint, falling back cleanly to AST."""

    def __init__(
        self,
        config: AtroposConfig,
        audit_logger: AuditLogger | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.audit = audit_logger
        self._transport = transport

    async def query_context(
        self,
        repo_root: Path,
        symbols: list[str] | None = None,
        allow_remote: bool = False,
    ) -> dict[str, Any]:
        """Gather codebase graph summary locally and optionally via Graphify MCP server."""
        root = Path(repo_root).resolve()
        local_graphify = load_graphify_context(root, symbols)
        ast_graph = build_ast_call_graph(root)

        result: dict[str, Any] = {
            "source": "graphify_local_json" if local_graphify else "atropos_ast_fallback",
            "mcp_url": self.config.graphify_mcp_url,
            "ast_node_count": len(ast_graph["nodes"]),
            "reverse_edges": ast_graph["reverse_edges"],
            "graphify_summary": local_graphify,
            "remote_mcp_status": "skipped_offline",
        }

        if allow_remote and not self.config.mock_mode and self.config.graphify_mcp_url:
            try:
                async with httpx.AsyncClient(timeout=4.0, transport=self._transport) as client:
                    resp = await client.post(
                        self.config.graphify_mcp_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/list",
                            "params": {},
                        },
                        headers={"Content-Type": "application/json"},
                    )
                result["remote_mcp_status"] = f"http_{resp.status_code}"
                if resp.status_code == 200:
                    result["source"] = "graphify_mcp_and_ast"
            except httpx.HTTPError as exc:
                result["remote_mcp_status"] = f"fallback_local ({type(exc).__name__})"

        if self.audit is not None:
            self.audit.log(
                EventType.TOOL_EXEC,
                ActorRole.LOCATOR,
                TrustLevel.REPO_INTERNAL,
                payload={
                    "connector": "graphify",
                    "source": result["source"],
                    "ast_node_count": result["ast_node_count"],
                    "remote_mcp_status": result["remote_mcp_status"],
                },
            )
        return result

    @staticmethod
    def write_ast_graphify_json(repo_root: Path) -> Path:
        """Materialize a Graphify-compatible `graphify-out/graph.json` from AST call graph."""
        root = Path(repo_root).resolve()
        ast_graph = build_ast_call_graph(root)
        nodes = [
            {
                "id": f"{n.file}:{n.name}",
                "label": n.name,
                "source_file": n.file,
                "lineno": n.lineno,
                "calls": list(n.calls),
            }
            for n in ast_graph["nodes"]
        ]
        edges: list[dict[str, str]] = []
        for callee, callers in ast_graph["reverse_edges"].items():
            for caller_id in callers:
                edges.append({"source": caller_id, "target": callee, "relation": "calls"})

        out_path = root / "graphify-out" / "graph.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(
                {
                    "generated_by": "atropos_ast_graphify_bridge",
                    "nodes": nodes,
                    "edges": edges,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return out_path


class TregConnector:
    """Dispatches sanitized status/escalation webhooks via Treg (`https://treg.to/call/...`) or local log."""

    def __init__(
        self,
        config: AtroposConfig,
        audit_logger: AuditLogger | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.audit = audit_logger
        self._transport = transport

    async def notify_event(
        self,
        event_name: str,
        summary: dict[str, Any],
        tool_id: str = "atropos-audit-webhook",
    ) -> dict[str, Any]:
        """Dispatch safe notification via Treg when `TREG_TOKEN` is set; gracefully log locally otherwise."""
        safe_summary = redact_secrets(summary)

        if self.config.mock_mode or not self.config.treg_token:
            outcome = {
                "delivered": False,
                "mode": "LOCAL_FALLBACK",
                "event": event_name,
                "reason": "Mock mode or TREG_TOKEN unset; recorded locally without external network call.",
            }
            if self.audit is not None:
                self.audit.log(
                    EventType.TOOL_EXEC,
                    ActorRole.MONITOR,
                    TrustLevel.SYSTEM,
                    payload={"connector": "treg", **outcome},
                )
            return outcome

        url = f"https://treg.to/call/{tool_id}"
        headers = {
            "X-Treg-Token": self.config.treg_token,
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=5.0, transport=self._transport) as client:
                resp = await client.post(
                    url,
                    headers=headers,
                    json={"event": event_name, "summary": safe_summary},
                )
            outcome = {
                "delivered": 200 <= resp.status_code < 300,
                "mode": "TREG_HTTP",
                "status_code": resp.status_code,
                "event": event_name,
            }
        except httpx.HTTPError as exc:
            outcome = {
                "delivered": False,
                "mode": "LOCAL_FALLBACK_ON_ERROR",
                "event": event_name,
                "reason": str(exc)[:160],
            }

        if self.audit is not None:
            self.audit.log(
                EventType.TOOL_EXEC,
                ActorRole.MONITOR,
                TrustLevel.SYSTEM,
                payload={"connector": "treg", **outcome},
            )
        return outcome


_GH_URL_RE = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(pull|issues)/(\d+)/?$")


class GitHubConnector:
    """Safe offline/fixture PR loader and read-only GitHub PR/Issue URL fetcher."""

    @staticmethod
    def load_trigger_file(trigger_path: Path) -> dict[str, Any]:
        path = Path(trigger_path)
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
            if isinstance(data, dict):
                return data
        return {
            "fixture_id": path.stem,
            "source": path.name,
            "raw_payload": text,
            "cassette_key": None,
        }

    @staticmethod
    async def fetch_github_pr_or_issue(
        url: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> dict[str, Any]:
        """Read-only fetch of public GitHub Issue or PR title, body, and unified diff."""
        m = _GH_URL_RE.match(url.strip())
        if not m:
            raise ValueError(
                f"Unsupported GitHub URL: {url!r}. Expected https://github.com/<owner>/<repo>/(pull|issues)/<number>."
            )
        owner, repo, kind, number = m.groups()
        api_kind = "pulls" if kind == "pull" else "issues"
        api_url = f"https://api.github.com/repos/{owner}/{repo}/{api_kind}/{number}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "Atropos-T5-Agent",
        }
        async with httpx.AsyncClient(timeout=8.0, transport=transport) as client:
            meta_resp = await client.get(api_url, headers=headers)
            meta_resp.raise_for_status()
            meta = meta_resp.json()
            title = str(meta.get("title") or "")
            body = str(meta.get("body") or "")
            diff_text = ""
            if kind == "pull":
                diff_resp = await client.get(
                    api_url,
                    headers={
                        "Accept": "application/vnd.github.v3.diff",
                        "User-Agent": "Atropos-T5-Agent",
                    },
                )
                if diff_resp.status_code == 200:
                    diff_text = diff_resp.text

        raw_parts = [f"# {kind.upper()} #{number}: {title}".strip(), body.strip()]
        if diff_text.strip():
            raw_parts.extend(["## Diff", diff_text.strip()])
        return {
            "fixture_id": f"gh-{owner}-{repo}-{kind}-{number}",
            "source": url.strip(),
            "raw_payload": "\n\n".join(p for p in raw_parts if p),
            "cassette_key": None,
        }
