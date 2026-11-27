"""Optional partner connectors (Graphify MCP/AST, Treg tool gateway, and GitHub fixture loader)."""

from __future__ import annotations

import json
from pathlib import Path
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


class GitHubConnector:
    """Safe offline/fixture PR loader and dry-run review formatter (never sends unsolicited posts)."""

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
