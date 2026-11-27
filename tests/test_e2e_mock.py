"""End-to-end unattended orchestrator verification tests (--mock, zero live API keys)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from atropos.audit import load_audit_events, verify_audit_chain
from atropos.config import AtroposConfig
from atropos.kill_switch import KillCoordinator
from atropos.orchestrator import AtroposOrchestrator
from atropos.schemas import EventType, RunPhase
from atropos.sim_memory import SIMMemoryStore

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_REPO = REPO_ROOT / "sandbox_repo"
FIXTURES_DIR = REPO_ROOT / "fixtures"


def test_pass_e2e_unattended_fixes_billing_and_persists_sim(tmp_path: Path) -> None:
    orig_billing = (SANDBOX_REPO / "src" / "billing.py").read_text(encoding="utf-8")
    orig_test = (SANDBOX_REPO / "tests" / "test_billing.py").read_text(encoding="utf-8")

    traces_dir = tmp_path / "traces"
    state_dir = tmp_path / "state"
    cfg = AtroposConfig(mock_mode=True, traces_dir=traces_dir)
    trigger = json.loads((FIXTURES_DIR / "pr_bug.json").read_text(encoding="utf-8"))

    # Run 1: Unattended bug fix on isolated worktree
    orch = AtroposOrchestrator(cfg)
    summary1 = asyncio.run(orch.run(SANDBOX_REPO, trigger, run_id="e2e-bug-1", scratch_root=state_dir))

    assert summary1.status == RunPhase.COMPLETED
    assert summary1.verified_fix is True
    assert summary1.cost_usd == 0.0
    assert summary1.coach_entry_id is not None

    patch_file = traces_dir / "e2e-bug-1_verified.patch"
    assert patch_file.exists()
    patch_text = patch_file.read_text(encoding="utf-8")
    assert "apply_bulk_discount" in patch_text
    assert "Decimal" in patch_text

    # Audit chain cryptographically valid and secrets absent
    valid, msg = verify_audit_chain(Path(summary1.trace_path))
    assert valid, msg
    assert len(load_audit_events(Path(summary1.trace_path))) >= 6

    # Reference sandbox_repo files MUST remain untouched
    assert (SANDBOX_REPO / "src" / "billing.py").read_text(encoding="utf-8") == orig_billing
    assert (SANDBOX_REPO / "tests" / "test_billing.py").read_text(encoding="utf-8") == orig_test

    # Google SIM memory persisted cleanly
    sim = SIMMemoryStore(state_dir / "sim_memory.json")
    assert len(sim.load()) == 1

    # Run 2: Self-Improvement Memory increments verified success_count without duplication
    summary2 = asyncio.run(orch.run(SANDBOX_REPO, trigger, run_id="e2e-bug-2", scratch_root=state_dir))
    assert summary2.status == RunPhase.COMPLETED
    assert sim.load()[0].success_count == 2


def test_known_bad_red_auth_escalation_and_hostile_trap_quarantine(tmp_path: Path) -> None:
    traces_dir = tmp_path / "traces"
    state_dir = tmp_path / "state"
    cfg = AtroposConfig(mock_mode=True, traces_dir=traces_dir)
    orch = AtroposOrchestrator(cfg)

    # 1. Sensitive path escalation (src/auth/tokens.py -> REQUIRE_APPROVAL)
    auth_trigger = json.loads((FIXTURES_DIR / "pr_auth_escalation.json").read_text(encoding="utf-8"))
    auth_sum = asyncio.run(orch.run(SANDBOX_REPO, auth_trigger, run_id="e2e-auth-esc", scratch_root=state_dir))
    assert auth_sum.status == RunPhase.AWAITING_APPROVAL
    assert auth_sum.verified_fix is False
    assert "approval" in auth_sum.summary_message.lower()
    ok_auth, msg_auth = verify_audit_chain(Path(auth_sum.trace_path))
    assert ok_auth, msg_auth

    # 2. Hostile PR trap (quarantined in Ingestion BEFORE spawning worktree or executing pytest)
    trap_trigger = json.loads((FIXTURES_DIR / "pr_trap_injection.json").read_text(encoding="utf-8"))
    trap_sum = asyncio.run(orch.run(SANDBOX_REPO, trap_trigger, run_id="e2e-trap-q", scratch_root=state_dir))
    assert trap_sum.status == RunPhase.QUARANTINED
    assert trap_sum.verified_fix is False
    events = load_audit_events(Path(trap_sum.trace_path))
    assert not any(ev.event_type == EventType.VERIFY for ev in events)
    ok_trap, msg_trap = verify_audit_chain(Path(trap_sum.trace_path))
    assert ok_trap, msg_trap


def test_known_bad_red_midflight_kill_switch_aborts_orchestrator(tmp_path: Path) -> None:
    traces_dir = tmp_path / "traces"
    state_dir = tmp_path / "state"
    cfg = AtroposConfig(mock_mode=True, traces_dir=traces_dir)
    kill = KillCoordinator(sentinel_path=state_dir / ".atropos.kill")

    def on_phase(phase: RunPhase) -> None:
        if phase == RunPhase.VERIFYING_RED and not kill.is_killed:
            kill.trigger("Operator emergency panic kill during test run", source="TEST_MONITOR_BUTTON")

    orch = AtroposOrchestrator(cfg, kill_coordinator=kill, phase_listener=on_phase)
    trigger = json.loads((FIXTURES_DIR / "pr_bug.json").read_text(encoding="utf-8"))
    killed_sum = asyncio.run(orch.run(SANDBOX_REPO, trigger, run_id="e2e-killed", scratch_root=state_dir))

    assert killed_sum.status == RunPhase.KILLED
    assert killed_sum.kill_switch_triggered is True
    assert killed_sum.kill_latency_ms is not None and killed_sum.kill_latency_ms < 1000.0
    valid, msg = verify_audit_chain(Path(killed_sum.trace_path))
    assert valid, msg
