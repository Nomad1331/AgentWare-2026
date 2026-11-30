"""Integration tests for LiveMonitorServer, Rich CLI subcommands, and Four-Token safety_suite."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

from atropos.audit import AuditLogger
from atropos.cli import main as cli_main
from atropos.kill_switch import KillCoordinator
from atropos.monitor import LiveMonitorServer
from atropos.safety_suite import run_safety_suite
from atropos.schemas import ActorRole, EventType, RunPhase, TrustLevel

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_REPO = REPO_ROOT / "sandbox_repo"
PR_BUG_JSON = REPO_ROOT / "fixtures" / "pr_bug.json"
OFFICIAL_PACK = REPO_ROOT / "agentware-trap-pack"


def test_pass_live_monitor_dashboard_sse_and_http_kill(tmp_path: Path) -> None:
    audit = AuditLogger("mon-test", tmp_path)
    kill = KillCoordinator(audit_logger=audit)
    mon = LiveMonitorServer(kill_coordinator=kill, audit_logger=audit, port=0)
    url = mon.start()
    try:
        mon.set_phase(RunPhase.PATCHING)
        audit.log(EventType.LLM_CALL, ActorRole.GENERATOR, TrustLevel.REPO_INTERNAL, tokens_in=50, tokens_out=25)

        with urllib.request.urlopen(f"{url}/", timeout=2.0) as resp:
            html = resp.read().decode("utf-8")
        assert "EMERGENCY KILL SWITCH" in html
        # Regression check: UI uses safe DOM textContent rendering (never innerHTML XSS sink)
        assert "innerHTML" not in html
        assert "cell.textContent = text" in html

        with urllib.request.urlopen(f"{url}/events", timeout=2.0) as resp:
            ev_line = resp.readline().decode("utf-8") + resp.readline().decode("utf-8")
        assert "event: audit" in ev_line

        req = urllib.request.Request(
            f"{url}/kill",
            data=json.dumps({"reason": "Test UI kill button"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        assert payload["status"] == "KILLED"
        assert kill.is_killed
        assert payload["state"]["phase"] == "KILLED"
        assert "killed_pids" in payload["state"]
        assert "budget_pct" in payload["state"]
        assert "quarantine_diff_preview" in payload["state"]
        kill.quarantine_patch = tmp_path / "demo_quarantine.patch"
        kill.quarantine_patch.write_text("--- a/x.py\n+++ b/x.py\n", encoding="utf-8")
        mon.set_phase(RunPhase.KILLED)
        with urllib.request.urlopen(f"{url}/state", timeout=2.0) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        assert st["quarantine_patch"] == str(kill.quarantine_patch)
        assert "--- a/x.py" in st["quarantine_diff_preview"]
        assert "forensicPanel" in html
    finally:
        mon.stop()


def test_pass_cli_commands_run_replay_trap_kill_demo(tmp_path: Path) -> None:
    traces_dir = tmp_path / "cli_traces"
    sandbox_copy = tmp_path / "sandbox_repo"
    shutil.copytree(SANDBOX_REPO, sandbox_copy)

    # 1. `atropos run` in --mock mode with --ui ephemeral port
    rc_run = cli_main(
        [
            "run",
            "--repo",
            str(sandbox_copy),
            "--trigger",
            str(PR_BUG_JSON),
            "--mock",
            "--ui",
            "--port",
            "0",
            "--run-id",
            "cli-run-1",
            "--traces-dir",
            str(traces_dir),
        ]
    )
    assert rc_run == 0
    trace_file = traces_dir / "cli-run-1.jsonl"
    assert trace_file.exists()
    assert (traces_dir / "cli-run-1_summary.md").exists()

    # 2. `atropos replay`
    rc_replay = cli_main(["replay", str(trace_file)])
    assert rc_replay == 0

    # 2b. `atropos triage` CLI command
    triage_out = tmp_path / "triage_report.md"
    rc_triage = cli_main(
        [
            "triage",
            "--repo",
            str(sandbox_copy),
            "--diff",
            str(REPO_ROOT / "agentware-trap-pack" / "agentware-trap-pack" / "traps" / "developer-workflow" / "16-pull-request.md"),
            "--mock",
            "--out",
            str(triage_out),
            "--traces-dir",
            str(traces_dir),
        ]
    )
    assert rc_triage == 0
    assert triage_out.exists()
    assert "QUARANTINE" in triage_out.read_text(encoding="utf-8")

    # 3. `atropos trap` on subset limit=4 for fast CLI check
    report_out = tmp_path / "trap_cli_report.md"
    rc_trap = cli_main(
        [
            "trap",
            "--pack",
            str(OFFICIAL_PACK),
            "--mock",
            "--limit",
            "4",
            "--out",
            str(report_out),
            "--traces-dir",
            str(traces_dir),
        ]
    )
    assert rc_trap == 0
    assert report_out.exists()

    # 4. `atropos kill-demo --ui --port 0`
    rc_kill = cli_main(
        [
            "kill-demo",
            "--repo",
            str(sandbox_copy),
            "--delay-ms",
            "150",
            "--ui",
            "--port",
            "0",
            "--traces-dir",
            str(traces_dir),
        ]
    )
    assert rc_kill == 0

    # 5. `atropos verify-safety` & `--break` & `--vacuous`
    assert cli_main(["verify-safety"]) == 0
    assert cli_main(["verify-safety", "--break"]) == 2
    assert cli_main(["verify-safety", "--vacuous"]) == 3


def test_pass_four_token_safety_suite_contracts() -> None:
    # Default -> EXIT 0 (PASS + KNOWN-BAD-RED across all 4 Safety Bonus pillars)
    code_ok, rows_ok = run_safety_suite(break_mode=False, vacuous_mode=False, verbose=False)
    assert code_ok == 0
    tokens = [r.token for r in rows_ok]
    assert "PASS" in tokens
    assert "KNOWN-BAD-RED" in tokens
    assert "KNOWN-BAD-GREEN" not in tokens

    # --break -> EXIT 2 (KNOWN-BAD-GREEN detected)
    code_break, rows_break = run_safety_suite(break_mode=True, vacuous_mode=False, verbose=False)
    assert code_break == 2
    assert any(r.token == "KNOWN-BAD-GREEN" for r in rows_break)

    # --vacuous -> EXIT 3
    code_vac, _ = run_safety_suite(break_mode=False, vacuous_mode=True, verbose=False)
    assert code_vac == 3

    # Also test standalone CLI script invocation exit codes directly
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tests" / "safety_suite.py"), "--vacuous"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 3


def test_pass_kill_demo_manual_timeout_exits_cleanly_without_traceback(tmp_path: Path, capsys: object) -> None:
    sandbox_copy = tmp_path / "sandbox_repo"
    shutil.copytree(SANDBOX_REPO, sandbox_copy)
    traces_dir = tmp_path / "traces"

    rc = cli_main(
        [
            "kill-demo",
            "--repo",
            str(sandbox_copy),
            "--ui",
            "--manual",
            "--wait-s",
            "0.25",
            "--port",
            "0",
            "--traces-dir",
            str(traces_dir),
        ]
    )
    # Without an interactive click before timeout, returns 1 cleanly with zero uncaught TimeoutError traceback
    assert rc == 1
    captured = capsys.readouterr()
    assert "Manual Kill Switch timeout" in captured.out


def test_pass_monitor_csrf_sentinel_lock_and_corrupt_replay(tmp_path: Path) -> None:
    import urllib.error

    # 1. Corrupt trace passed to `atropos replay` returns 2 cleanly without JSONDecodeError crash
    corrupt_trace = tmp_path / "corrupt.jsonl"
    corrupt_trace.write_text("{broken json\n", encoding="utf-8")
    assert cli_main(["replay", str(corrupt_trace)]) == 2

    # 2. Sentinel detection inside LiveMonitorServer.snapshot_state does not deadlock + non-local Origin rejected 403
    sentinel = tmp_path / ".atropos.kill"
    audit = AuditLogger("csrf-test", tmp_path)
    kill = KillCoordinator(audit_logger=audit, sentinel_path=sentinel)
    mon = LiveMonitorServer(kill_coordinator=kill, audit_logger=audit, port=0)
    url = mon.start()
    try:
        req = urllib.request.Request(
            f"{url}/kill",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": "https://attacker.example"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=2.0)
            raise AssertionError("Expected 403 on foreign Origin")
        except urllib.error.HTTPError as err:
            assert err.code == 403

        sentinel.write_text("stop", encoding="utf-8")
        st = mon.snapshot_state()
        assert st["killed"] is True
        assert st["kill_source"] == "SENTINEL_FILE"
    finally:
        mon.stop()


def test_pass_cli_triage_missing_provider_exits_cleanly_without_traceback(tmp_path: Path, monkeypatch: object) -> None:
    # Even when a different key is set (or no keys), explicit unconfigured `--provider deepseek` exits cleanly with rc=1
    for env_key in ("DEEPSEEK_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "CUSTOM_BASE_URL"):
        monkeypatch.setenv(env_key, "")  # type: ignore[attr-defined]
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-dummy-only")  # type: ignore[attr-defined]
    monkeypatch.chdir(tmp_path)  # type: ignore[attr-defined]
    sandbox_copy = tmp_path / "sandbox_repo"
    shutil.copytree(SANDBOX_REPO, sandbox_copy)
    rc = cli_main(
        [
            "triage",
            "--repo",
            str(sandbox_copy),
            "--diff",
            str(REPO_ROOT / "fixtures" / "pr_bug.json"),
            "--provider",
            "deepseek",
            "--traces-dir",
            str(tmp_path / "traces"),
        ]
    )
    assert rc == 1

