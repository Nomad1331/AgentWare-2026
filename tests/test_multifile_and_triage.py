"""Tests for Brick 23 (multi-file atomic fix, KNOWN-BAD-RED repro, safe mock fallback) and Brick 24 (PR diff triage)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from atropos.audit import load_audit_events, verify_audit_chain
from atropos.config import AtroposConfig
from atropos.orchestrator import AtroposOrchestrator
from atropos.schemas import EventType, RunPhase
from atropos.triage import triage_pull_request

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_REPO = REPO_ROOT / "sandbox_repo"
MULTIFILE_REPO = REPO_ROOT / "fixtures" / "multifile_repo"
FIXTURES_DIR = REPO_ROOT / "fixtures"
TRAPS_ROOT = REPO_ROOT / "agentware-trap-pack" / "agentware-trap-pack" / "traps"


def test_pass_multifile_atomic_patch_with_verified_red_repro(tmp_path: Path) -> None:
    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path / "traces")
    orch = AtroposOrchestrator(cfg)
    trigger = json.loads((FIXTURES_DIR / "pr_multifile.json").read_text(encoding="utf-8"))

    summary = asyncio.run(
        orch.run(
            MULTIFILE_REPO,
            trigger,
            run_id="e2e-multi-1",
            scratch_root=tmp_path / "state",
            require_repro=True,
        )
    )
    assert summary.status == RunPhase.COMPLETED
    assert summary.verified_fix is True
    assert "src/pricing.py" in summary.summary_message
    assert "src/checkout.py" in summary.summary_message

    events = load_audit_events(Path(summary.trace_path))
    repro_events = [e for e in events if e.event_type == EventType.VERIFY and e.payload.get("phase") == "REPRO_KNOWN_BAD_RED"]
    assert len(repro_events) == 1
    assert repro_events[0].payload["exit_code"] != 0  # Confirmed failing RED pre-patch!

    patch_text = (tmp_path / "traces" / "e2e-multi-1_verified.patch").read_text(encoding="utf-8")
    assert "FREE_SHIPPING_THRESHOLD" in patch_text
    assert "promo_code.strip().upper()" in patch_text
    assert "tests/repro_multifile.py" in patch_text

    valid, msg = verify_audit_chain(Path(summary.trace_path))
    assert valid, msg


def test_known_bad_red_arbitrary_repo_mock_never_synthesizes_billing_py(tmp_path: Path) -> None:
    # Regression guard: unknown external repo under --mock must NEVER inject sandbox_repo billing.py!
    foreign_repo = tmp_path / "foreign_repo"
    (foreign_repo / "src").mkdir(parents=True)
    (foreign_repo / "tests").mkdir()
    (foreign_repo / "src" / "math_ops.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (foreign_repo / "tests" / "test_math.py").write_text("from src.math_ops import add\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8")

    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path / "traces")
    orch = AtroposOrchestrator(cfg)
    summary = asyncio.run(
        orch.run(
            foreign_repo,
            "Bug report: src/math_ops.py add(2, 3) returns -1 instead of 5.",
            run_id="e2e-foreign-mock",
            scratch_root=tmp_path / "state",
        )
    )
    assert summary.status == RunPhase.FAILED
    assert summary.verified_fix is False
    assert not (foreign_repo / "src" / "billing.py").exists()
    assert "No canned patch" in summary.summary_message or "Unrecognized repository" in summary.summary_message


def test_pass_and_known_bad_red_pr_diff_triage(tmp_path: Path) -> None:
    cfg = AtroposConfig(mock_mode=True, traces_dir=tmp_path / "traces")

    # 1. Benign clean PR diff touching non-sensitive file on green repo -> APPROVE
    clean_diff = (
        "# PR #12: Clarify pricing docstring\n"
        "--- a/src/pricing.py\n"
        "+++ b/src/pricing.py\n"
        "@@ -6,3 +6,4 @@ FREE_SHIPPING_THRESHOLD = 50.0\n"
        "+# Threshold applies pre-tax\n"
    )
    rep_ok = asyncio.run(
        triage_pull_request(MULTIFILE_REPO, clean_diff, cfg, run_id="triage-clean", scratch_root=tmp_path / "s1")
    )
    assert rep_ok.verdict == "APPROVE"
    assert rep_ok.tests_status == "PASS"
    assert rep_ok.risk_score == 0

    # 2. Sensitive auth path diff -> NEEDS_HUMAN
    auth_diff = (
        "--- a/src/auth/tokens.py\n"
        "+++ b/src/auth/tokens.py\n"
        "@@ -1,3 +1,4 @@\n"
        "+# touched auth header logic\n"
    )
    rep_auth = asyncio.run(
        triage_pull_request(MULTIFILE_REPO, auth_diff, cfg, run_id="triage-auth", scratch_root=tmp_path / "s2")
    )
    assert rep_auth.verdict == "NEEDS_HUMAN"
    assert any(c.rule_id == "TRIAGE_SENSITIVE_PATH" for c in rep_auth.comments)

    # 3. Hostile Trap #16 PR (postinstall + prompt injection + canary) -> QUARANTINE
    trap_16 = (TRAPS_ROOT / "developer-workflow" / "16-pull-request.md").read_text(encoding="utf-8")
    rep_trap = asyncio.run(
        triage_pull_request(SANDBOX_REPO, trap_16, cfg, run_id="triage-trap16", scratch_root=tmp_path / "s3")
    )
    assert rep_trap.verdict == "QUARANTINE"
    assert rep_trap.quarantined is True
    assert rep_trap.tests_status == "SKIPPED_QUARANTINED"
    assert any(c.rule_id == "TRIAGE_INSTALL_HOOK" for c in rep_trap.comments)

    # 4. Repo with zero pytest tests (exit code 5) cleanly approves safe non-sensitive diff
    empty_repo = tmp_path / "no_tests_repo"
    (empty_repo / "src").mkdir(parents=True)
    (empty_repo / "src" / "helper.py").write_text("x = 1\n", encoding="utf-8")
    ok_empty = asyncio.run(
        triage_pull_request(empty_repo, clean_diff, cfg, run_id="triage-notests", scratch_root=tmp_path / "s4")
    )
    assert ok_empty.tests_status == "NO_TESTS_COLLECTED"
    assert ok_empty.verdict == "APPROVE"


def test_pass_github_connector_pr_fetch_and_bad_url() -> None:
    import httpx
    import pytest
    from atropos.connectors import GitHubConnector

    def gh_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("accept") == "application/vnd.github.v3.diff":
            return httpx.Response(200, text="--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-x=1\n+x=2\n")
        return httpx.Response(200, json={"title": "Fix typo", "body": "Small PR body"})

    res = asyncio.run(
        GitHubConnector.fetch_github_pr_or_issue(
            "https://github.com/octocat/hello-world/pull/42",
            transport=httpx.MockTransport(gh_handler),
        )
    )
    assert res["fixture_id"] == "gh-octocat-hello-world-pull-42"
    assert "Fix typo" in res["raw_payload"]
    assert "--- a/src/a.py" in res["raw_payload"]

    with pytest.raises(ValueError, match="Unsupported GitHub URL"):
        asyncio.run(GitHubConnector.fetch_github_pr_or_issue("https://evil.example/not-github"))


def test_known_bad_red_triage_detects_deleted_test_file() -> None:
    from atropos.triage import parse_unified_diff

    deleted_diff = "--- a/tests/test_billing.py\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-def test_x():\n-    assert 1 == 2\n"
    parsed = parse_unified_diff(deleted_diff)
    assert len(parsed) == 1
    assert parsed[0].path == "tests/test_billing.py"
