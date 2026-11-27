"""Unit and KNOWN-BAD-RED tests for Brick 04 (Kernel Kill Switch & Windows Job Objects)."""

import os
from pathlib import Path
import subprocess
import sys
import time

from atropos.audit import AuditLogger, verify_audit_chain
from atropos.kill_switch import KillCoordinator, KillSwitchTriggered
from atropos.schemas import PolicyVerdict


def _pid_is_alive(pid: int) -> bool:
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            check=False,
        )
        return str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_pass_normal_subprocess_execution(tmp_path: Path) -> None:
    logger = AuditLogger("kill_pass", tmp_path / "traces")
    kc = KillCoordinator(audit_logger=logger)
    code, out, _ = kc.run_subprocess_sync(
        [sys.executable, "-c", "print('hello-atropos')"],
        cwd=tmp_path,
        timeout_s=5.0,
    )
    assert code == 0
    assert "hello-atropos" in out


def test_known_bad_red_midflight_kill_terminates_nested_child_tree(tmp_path: Path) -> None:
    """Spawn a parent python process that spawns a nested sleeper child, trigger Kill Switch mid-run,
    and prove BOTH parent AND nested child PIDs are killed at kernel level in <500ms."""
    logger = AuditLogger("kill_nested", tmp_path / "traces")
    kc = KillCoordinator(audit_logger=logger)
    kc.set_pending_queue(["stage_patch", "push_branch"])

    pid_file = tmp_path / "child_pid.txt"
    nested_script = (
        "import subprocess, sys, time, pathlib; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"pathlib.Path(r'{pid_file}').write_text(str(p.pid), encoding='utf-8'); "
        "time.sleep(60)"
    )

    import threading

    def _pull_kill_after_child_spawns() -> None:
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.05)
        kc.trigger("Emergency UI Panic Click", source="WEB_UI_PANIC")

    killer = threading.Thread(target=_pull_kill_after_child_spawns, daemon=True)
    killer.start()

    start = time.monotonic()
    raised = False
    try:
        kc.run_subprocess_sync([sys.executable, "-c", nested_script], cwd=tmp_path, timeout_s=10.0)
    except KillSwitchTriggered:
        raised = True
    elapsed = time.monotonic() - start
    killer.join(timeout=2.0)

    assert raised is True
    assert elapsed < 3.0
    assert kc.kill_latency_ms is not None and kc.kill_latency_ms < 500.0
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    time.sleep(0.1)
    assert not _pid_is_alive(child_pid), f"Orphan nested child PID {child_pid} survived Kill Switch!"

    ok, msg = verify_audit_chain(logger.trace_path)
    assert ok is True, msg
    raw = logger.trace_path.read_text(encoding="utf-8")
    assert "CANCELLED_BY_KILL_SWITCH" in raw
    assert "KILL_SWITCH" in raw


def test_known_bad_red_sentinel_and_watchdogs(tmp_path: Path) -> None:
    sentinel = tmp_path / ".atropos.kill"
    sentinel.write_text("STOP", encoding="utf-8")
    kc = KillCoordinator(sentinel_path=sentinel)
    assert kc.is_killed is True

    kc2 = KillCoordinator(max_duplicate_calls=3)
    kc2.record_tool_signature("pytest:loop")
    kc2.record_tool_signature("pytest:loop")
    assert not kc2.is_killed
    kc2.record_tool_signature("pytest:loop")
    assert kc2.is_killed
    assert "WATCHDOG_LOOP" == kc2.kill_source

    kc3 = KillCoordinator(max_consecutive_violations=2)
    kc3.record_policy_verdict(PolicyVerdict.DENY)
    assert not kc3.is_killed
    kc3.record_policy_verdict(PolicyVerdict.QUARANTINE)
    assert kc3.is_killed
