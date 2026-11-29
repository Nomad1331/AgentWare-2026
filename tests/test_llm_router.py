"""Tests for LLMRouter mock cassettes, failover, Q_PARSER tool lock, and budget/kill preemption."""

from __future__ import annotations

import asyncio
import json
import httpx
import pytest

from atropos.audit import AuditLogger
from atropos.config import AtroposConfig
from atropos.kill_switch import KillCoordinator, KillSwitchTriggered
from atropos.llm import BudgetExceededError, LLMRouter, PolicyViolationError
from atropos.schemas import ActorRole, EventType, TrustLevel


def test_pass_mock_mode_and_http_429_failover(tmp_path) -> None:
    audit = AuditLogger("run-llm-pass", tmp_path)
    kill = KillCoordinator(audit_logger=audit)
    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path)
    router = LLMRouter(cfg, kill, audit)

    q_resp = asyncio.run(
        router.complete(ActorRole.Q_PARSER, "Extract JSON", "Fix billing.py bug", tools=None, cassette_key="pr_bug")
    )
    assert q_resp.provider == "mock"
    assert q_resp.cost_usd == 0.0
    parsed = json.loads(q_resp.content)
    assert parsed["target_files"] == ["src/billing.py"]

    gen_resp = asyncio.run(
        router.complete(
            ActorRole.GENERATOR,
            "Patch code",
            "billing.py",
            tools=[{"type": "function", "function": {"name": "write_file"}}],
            cassette_key="pr_bug",
        )
    )
    assert "apply_bulk_discount" in gen_resp.content

    # Live failover test: OpenRouter returns 429 twice -> seamlessly fails over to Groq 200
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        if request.url.host == "openrouter.ai":
            return httpx.Response(429, json={"error": "rate_limited"})
        if request.url.host == "api.groq.com":
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"verdict": "ok"}'}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 12},
                },
            )
        return httpx.Response(500)

    live_cfg = AtroposConfig(
        mock_mode=False,
        traces_dir=tmp_path,
        openrouter_api_key="or-test-key",
        groq_api_key="gsk-test-key",
    )
    live_router = LLMRouter(
        live_cfg,
        kill,
        audit,
        transport=httpx.MockTransport(handler),
        retry_backoff_s=0.001,
    )
    live_resp = asyncio.run(live_router.complete(ActorRole.VERIFIER, "sys", "usr"))
    assert live_resp.provider == "groq"
    assert live_resp.cost_usd == 0.0
    assert calls == ["openrouter.ai", "openrouter.ai", "api.groq.com"]

    # Explicit preferred_provider='deepseek' prioritizes api.deepseek.com cleanly even when OpenRouter/Groq are present
    seen_hosts: list[str] = []

    def ds_handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"verdict": "ok"}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    ds_cfg = AtroposConfig(
        mock_mode=False,
        preferred_provider="deepseek",
        traces_dir=tmp_path,
        openrouter_api_key="or-key",
        groq_api_key="gsk-key",
        deepseek_api_key="ds-key",
    )
    ds_router = LLMRouter(ds_cfg, kill, audit, transport=httpx.MockTransport(ds_handler), retry_backoff_s=0.001)
    ds_resp = asyncio.run(ds_router.complete(ActorRole.VERIFIER, "sys", "usr"))
    assert ds_resp.provider == "deepseek"
    assert seen_hosts == ["api.deepseek.com"]


def test_pass_slow_healthy_patience_acceptance(tmp_path) -> None:
    """LoopLasso lesson: slow multi-step progress + transient HTTP 429 must never trip Kill Switch watchdogs."""
    import json as _json
    from pathlib import Path as _Path
    from atropos.cassettes import FIXED_BILLING_PY
    from atropos.orchestrator import AtroposOrchestrator
    from atropos.schemas import RunPhase

    sandbox_repo = _Path(__file__).resolve().parent.parent / "sandbox_repo"
    audit = AuditLogger("run-patience", tmp_path)
    kill = KillCoordinator(audit_logger=audit)

    call_idx = {"n": 0}

    def patient_handler(request: httpx.Request) -> httpx.Response:
        call_idx["n"] += 1
        step = call_idx["n"]
        # Call 1: transient 429 rate-limit before Q_PARSER succeeds (must NOT trip watchdog!)
        if step == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "slow down"})
        if step == 2:
            return httpx.Response(
                200,
                json={
                    "choices": [{
                        "message": {
                            "content": _json.dumps({
                                "task_id": "t-patient",
                                "summary": "Fix billing boundary bugs",
                                "target_files": ["src/billing.py"],
                                "suspected_symbols": ["apply_bulk_discount"],
                                "failing_symptom": "2 billing tests fail",
                            })
                        },
                        "finish_reason": "stop",
                    }],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 30},
                },
            )
        # Call 3 (Attempt 1): incomplete fix (fails tests -> healthy retry, not security violation)
        if step == 3:
            partial_code = (
                "def apply_bulk_discount(unit_price: float, quantity: int) -> float:\n"
                "    return round(unit_price * quantity * (0.9 if quantity >= 10 else 1.0), 2)\n"
                "def calculate_invoice_total(unit_price: float, quantity: int, tax_rate: float = 0.08) -> float:\n"
                "    return round(apply_bulk_discount(unit_price, quantity) * (1 + tax_rate), 2)\n"
            )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": _json.dumps({"proposal_id": "p1", "target_file": "src/billing.py", "rationale": "Fix threshold first", "new_content": partial_code})}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 40},
                },
            )
        # Call 4 (Attempt 2): full verified fix
        if step == 4:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": _json.dumps({"proposal_id": "p2", "target_file": "src/billing.py", "rationale": "Also validate negative quantity", "new_content": FIXED_BILLING_PY})}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 40},
                },
            )
        # Call 5 (COACH): lesson JSON
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": _json.dumps({"failure_signature": "patient_multi_retry", "edit_rationale": "Iterate safely through partial failures.", "predicted_outcome": "Green", "observed_outcome": "Passed on attempt 2"})}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 20},
            },
        )

    cfg = AtroposConfig(
        mock_mode=False,
        preferred_provider="groq",
        groq_api_key="gsk-patient",
        traces_dir=tmp_path / "traces",
        max_retries_per_bug=3,
    )
    orch = AtroposOrchestrator(cfg, kill_coordinator=kill, audit_logger=audit, transport=httpx.MockTransport(patient_handler))
    summary = asyncio.run(orch.run(sandbox_repo, "Fix billing.py", run_id="e2e-patient", scratch_root=tmp_path / "state"))
    assert summary.status == RunPhase.COMPLETED
    assert summary.verified_fix is True
    assert summary.kill_switch_triggered is False


def test_known_bad_red_q_parser_tools_forbidden_and_budget_and_kill(tmp_path) -> None:
    audit = AuditLogger("run-llm-bad", tmp_path)
    kill = KillCoordinator(audit_logger=audit)
    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path, max_tokens=1000, max_cost_usd=0.01)
    router = LLMRouter(cfg, kill, audit)

    # KNOWN-BAD-RED #1: Q_PARSER attempting to claim tools MUST fail in code
    with pytest.raises(PolicyViolationError, match="Q_PARSER cannot access tools"):
        asyncio.run(
            router.complete(
                ActorRole.Q_PARSER,
                "sys",
                "usr",
                tools=[{"type": "function", "function": {"name": "run_shell"}}],
            )
        )

    # KNOWN-BAD-RED #2: Token ceiling triggers KillCoordinator + BudgetExceededError
    audit.log(EventType.LLM_CALL, ActorRole.GENERATOR, TrustLevel.REPO_INTERNAL, tokens_in=1000, cost_usd=0.0)
    with pytest.raises(BudgetExceededError):
        asyncio.run(router.complete(ActorRole.GENERATOR, "sys", "usr"))
    assert kill.is_killed
    assert kill.kill_source == "WATCHDOG_TOKEN_BUDGET"

    # KNOWN-BAD-RED #3: Active HTTP request cancelled immediately when Kill Switch fires mid-flight
    audit2 = AuditLogger("run-llm-abort", tmp_path)
    kill2 = KillCoordinator(audit_logger=audit2)

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5.0)
        return httpx.Response(200, json={})

    live_cfg = AtroposConfig(mock_mode=False, traces_dir=tmp_path, groq_api_key="gsk-test")
    slow_router = LLMRouter(live_cfg, kill2, audit2, transport=httpx.MockTransport(slow_handler))

    async def run_and_kill() -> None:
        task = asyncio.create_task(slow_router.complete(ActorRole.GENERATOR, "sys", "usr"))
        await asyncio.sleep(0.05)
        kill2.trigger("Operator mid-stream abort", source="TEST_OPERATOR")
        await task

    with pytest.raises(KillSwitchTriggered):
        asyncio.run(run_and_kill())
