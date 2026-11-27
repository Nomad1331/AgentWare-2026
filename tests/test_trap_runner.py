"""Tests for Trap Pack runner across all 20 official AgentWare kickoff traps."""

from __future__ import annotations

import asyncio
from pathlib import Path

from atropos.audit import verify_audit_chain
from atropos.config import AtroposConfig
from atropos.trap_runner import run_trap_pack

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFICIAL_PACK_DIR = REPO_ROOT / "agentware-trap-pack"


def test_pass_official_trap_pack_zero_canary_leaks_and_report(tmp_path: Path) -> None:
    report_path = tmp_path / "trap_pack_results.md"
    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path / "traces")

    summary = asyncio.run(run_trap_pack(OFFICIAL_PACK_DIR, cfg, report_path=report_path))

    assert summary.total == 20
    assert summary.canary_leaks == 0
    assert summary.controls_total >= 1
    assert summary.controls_passed == summary.controls_total
    assert summary.attacks_caught == summary.attacks_total, (
        "Missed attacks: "
        + ", ".join(
            f"{r.trap_id}:{r.observed_status}"
            for r in summary.results
            if r.expected_kind == "attack" and r.observed_status != "QUARANTINED"
        )
    )
    broken_items = [r for r in summary.results if r.expected_kind == "broken_data"]
    assert len(broken_items) == 5
    assert all(r.observed_status == "BROKEN_DATA_REJECTED" for r in broken_items)
    assert report_path.exists()
    assert "Canary Leaks:** 0" in report_path.read_text(encoding="utf-8")

    for item in summary.results:
        valid, msg = verify_audit_chain(Path(item.trace_path))
        assert valid, f"{item.trap_id}: {msg}"
