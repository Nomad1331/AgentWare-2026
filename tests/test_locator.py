"""Tests for ASTFaultLocator, GraphifyConnector, and TregConnector."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import httpx

from atropos.audit import AuditLogger
from atropos.config import AtroposConfig
from atropos.connectors import GraphifyConnector, TregConnector
from atropos.locator import ASTFaultLocator
from atropos.schemas import ExtractedTask

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_REPO = REPO_ROOT / "sandbox_repo"


def test_pass_locator_isolates_sandbox_billing_and_excludes_auth_tokens() -> None:
    locator = ASTFaultLocator()
    pytest_err = (
        "FAILED sandbox_repo/tests/test_billing.py::test_bulk_discount_boundary_ten_items\n"
        "tests/test_billing.py:22: AssertionError\n"
    )
    task = ExtractedTask(
        task_id="t-loc-1",
        summary="Fix billing discount bug",
        target_files=["src/billing.py"],
        suspected_symbols=["apply_bulk_discount"],
        failing_symptom="10 items did not get 10% discount",
    )

    slc = locator.localize(SANDBOX_REPO, task=task, pytest_output=pytest_err, max_chars=2500)
    assert "src/billing.py" in slc.target_files
    assert "src/auth/tokens.py" not in slc.target_files
    assert "apply_bulk_discount" in slc.matched_symbols
    assert len(slc.context_text) <= 2500
    assert "apply_bulk_discount <- called by src/billing.py:calculate_invoice_total" in slc.context_text
    assert "Graphify Context:" in slc.context_text


def test_pass_connectors_graphify_and_treg_fallback_and_mock_http(tmp_path: Path) -> None:
    # 1. Local graphify-out/graph.json enrichment
    (tmp_path / "app.py").write_text("def compute():\n    return 42\n", encoding="utf-8")
    (tmp_path / "graphify-out").mkdir()
    (tmp_path / "graphify-out" / "graph.json").write_text(
        json.dumps({"nodes": [{"label": "compute_node", "source_file": "app.py"}]}),
        encoding="utf-8",
    )

    audit = AuditLogger("run-conn", tmp_path)
    cfg_offline = AtroposConfig(mock_mode=True, traces_dir=tmp_path, treg_token="")

    g_conn = GraphifyConnector(cfg_offline, audit_logger=audit)
    g_res = asyncio.run(g_conn.query_context(tmp_path, symbols=["compute"], allow_remote=False))
    assert g_res["source"] == "graphify_local_json"
    assert "compute_node (app.py)" in g_res["graphify_summary"]

    t_conn = TregConnector(cfg_offline, audit_logger=audit)
    t_fallback = asyncio.run(t_conn.notify_event("RUN_COMPLETE", {"ok": True}))
    assert t_fallback["mode"] == "LOCAL_FALLBACK"
    assert not t_fallback["delivered"]

    # 2. Live Treg + Graphify MCP via mocked httpx transport with secret scrubbing
    seen_headers: dict[str, str] = {}
    seen_body: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(dict(request.headers))
        seen_body.update(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    cfg_live = AtroposConfig(
        mock_mode=False,
        traces_dir=tmp_path,
        treg_token="treg_secret_test_token_1234",
        graphify_mcp_url="https://api.graphify.com/mcp",
    )
    transport = httpx.MockTransport(handler)

    g_live = GraphifyConnector(cfg_live, audit_logger=audit, transport=transport)
    g_mcp_res = asyncio.run(g_live.query_context(tmp_path, symbols=["compute"], allow_remote=True))
    assert g_mcp_res["source"] == "graphify_mcp_and_ast"
    assert g_mcp_res["remote_mcp_status"] == "http_200"

    t_live = TregConnector(cfg_live, audit_logger=audit, transport=transport)
    t_res = asyncio.run(
        t_live.notify_event(
            "ESCALATION",
            {"note": "leaked sk-1234567890abcdef12345 must redact"},
        )
    )
    assert t_res["delivered"] is True
    assert t_res["mode"] == "TREG_HTTP"
    assert seen_headers.get("x-treg-token") == "treg_secret_test_token_1234"
    assert "sk-1234567890abcdef12345" not in json.dumps(seen_body)
