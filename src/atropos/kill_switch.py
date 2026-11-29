"""Kernel-level OS Kill Switch and subprocess tree containment (<200ms preemption)."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
from typing import Any, Callable

from atropos.audit import AuditLogger
from atropos.schemas import ActorRole, EventType, PolicyVerdict, TrustLevel

# Windows Job Object constants (Win32 API)
_JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryLimit", ctypes.c_size_t),
    ]


class ProcessTreeSandbox:
    """Cross-platform kernel process-tree handle (Win32 Job Object or POSIX PGID)."""

    def __init__(self) -> None:
        self.proc: subprocess.Popen[str] | None = None
        self.pgid: int | None = None
        self._job_handle: int | None = None
        self._lock = threading.Lock()
        self._terminated = False

        if os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                raise ctypes.WinError()
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                kernel32.CloseHandle(handle)
                raise ctypes.WinError()
            self._job_handle = int(handle)

    def spawn(self, cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.Popen[str]:
        """Launch subprocess with `shell=False` and immediately bind to kernel sandbox."""
        kwargs: dict[str, Any] = {
            "cwd": str(cwd),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
        }
        if env is not None:
            kwargs["env"] = env

        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            proc = subprocess.Popen(cmd, **kwargs)
            self.proc = proc
            if self._job_handle is not None:
                ok = ctypes.windll.kernel32.AssignProcessToJobObject(self._job_handle, int(proc._handle))
                if not ok:
                    err = ctypes.WinError()
                    proc.kill()
                    self.close()
                    raise err
        else:
            kwargs["start_new_session"] = True
            proc = subprocess.Popen(cmd, **kwargs)
            self.proc = proc
            try:
                self.pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                self.pgid = proc.pid

        return proc

    def terminate_tree(self) -> list[int]:
        """Forcefully terminate parent and ALL nested descendants immediately."""
        killed: list[int] = []
        with self._lock:
            if self._terminated:
                return killed
            self._terminated = True
            if self.proc is not None:
                killed.append(self.proc.pid)

            if os.name == "nt":
                if self._job_handle is not None:
                    ctypes.windll.kernel32.TerminateJobObject(self._job_handle, 1)
                if self.proc is not None and self.proc.poll() is None:
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
            else:
                if self.pgid is not None:
                    try:
                        os.killpg(self.pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if self.proc is not None and self.proc.poll() is None:
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
            if self.proc is not None:
                try:
                    self.proc.wait(timeout=0.5)
                except Exception:
                    pass
                for stream in (self.proc.stdout, self.proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
        return killed

    def close(self) -> None:
        with self._lock:
            if os.name == "nt" and self._job_handle is not None:
                ctypes.windll.kernel32.CloseHandle(self._job_handle)
                self._job_handle = None


class KillSwitchTriggered(RuntimeError):
    """Raised immediately when execution is preempted by the Kill Switch."""

    def __init__(self, reason: str, latency_ms: float) -> None:
        super().__init__(f"Kill Switch triggered ({latency_ms:.1f}ms): {reason}")
        self.reason = reason
        self.latency_ms = latency_ms


class KillCoordinator:
    """Thread-safe emergency stop coordinator with sub-200ms preemption SLA."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        sentinel_path: Path | None = None,
        max_duplicate_calls: int = 3,
        max_consecutive_violations: int = 2,
    ) -> None:
        self.audit = audit_logger
        self.sentinel_path = Path(sentinel_path) if sentinel_path else None
        self.max_duplicate_calls = max_duplicate_calls
        self.max_consecutive_violations = max_consecutive_violations

        self._lock = threading.RLock()
        self._killed_event = threading.Event()
        self._async_loop: asyncio.AbstractEventLoop | None = None
        self._async_event: asyncio.Event | None = None
        self._active_task: asyncio.Task[Any] | None = None
        self._active_sandbox: ProcessTreeSandbox | None = None
        self._pending_queue: list[str] = []
        self._rollback_hook: Callable[[str], str | None] | None = None

        self.kill_reason: str | None = None
        self.kill_source: str | None = None
        self.kill_latency_ms: float | None = None
        self.killed_pids: list[int] = []
        self.quarantine_patch: str | None = None

        self._recent_calls: list[str] = []
        self._consecutive_violations = 0

    @property
    def is_killed(self) -> bool:
        if self._killed_event.is_set():
            return True
        if self.sentinel_path is not None and self.sentinel_path.exists():
            self.trigger("Filesystem sentinel .atropos.kill detected", source="SENTINEL_FILE")
            return True
        return False

    def bind_async_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> asyncio.Event:
        with self._lock:
            self._async_loop = loop or asyncio.get_running_loop()
            self._async_event = asyncio.Event()
            if self._killed_event.is_set():
                self._async_event.set()
            return self._async_event

    def set_active_task(self, task: asyncio.Task[Any] | None) -> None:
        with self._lock:
            self._active_task = task
            if task is not None and self._killed_event.is_set():
                task.cancel()

    def set_pending_queue(self, pending_steps: list[str]) -> None:
        with self._lock:
            self._pending_queue = list(pending_steps)

    def register_rollback_hook(self, hook: Callable[[str], str | None]) -> None:
        with self._lock:
            self._rollback_hook = hook

    def check_sentinel_or_killed(self) -> None:
        if self.is_killed:
            raise KillSwitchTriggered(self.kill_reason or "Killed", self.kill_latency_ms or 0.0)

    def record_tool_signature(self, signature: str) -> None:
        """Tripwire watchdog: halt if identical tool+args loops >= max_duplicate_calls."""
        with self._lock:
            self._recent_calls.append(signature)
            if len(self._recent_calls) >= self.max_duplicate_calls:
                tail = self._recent_calls[-self.max_duplicate_calls :]
                if all(item == signature for item in tail):
                    self.trigger(
                        f"Duplicate infinite-loop watchdog tripped on {signature}",
                        source="WATCHDOG_LOOP",
                    )

    def record_policy_verdict(self, verdict: PolicyVerdict) -> None:
        """Tripwire watchdog: halt if >=2 consecutive DENY/QUARANTINE hits occur."""
        with self._lock:
            if verdict in (PolicyVerdict.DENY, PolicyVerdict.QUARANTINE):
                self._consecutive_violations += 1
                if self._consecutive_violations >= self.max_consecutive_violations:
                    self.trigger(
                        f"Consecutive security policy violations ({self._consecutive_violations})",
                        source="WATCHDOG_POLICY",
                    )
            else:
                self._consecutive_violations = 0

    def trigger(self, reason: str, source: str = "OPERATOR") -> float:
        """Atomically halt LLM streams, kernel process trees, queued tools, and rollback sandbox."""
        t0 = time.perf_counter()
        with self._lock:
            if self._killed_event.is_set():
                return self.kill_latency_ms or 0.0
            self._killed_event.set()
            self.kill_reason = reason
            self.kill_source = source

            if self._async_event is not None and self._async_loop is not None:
                try:
                    self._async_loop.call_soon_threadsafe(self._async_event.set)
                except RuntimeError:
                    pass

            if self._active_task is not None and not self._active_task.done():
                if self._async_loop is not None:
                    try:
                        self._async_loop.call_soon_threadsafe(self._active_task.cancel)
                    except RuntimeError:
                        self._active_task.cancel()
                else:
                    self._active_task.cancel()

            sandbox = self._active_sandbox
            pending = list(self._pending_queue)
            self._pending_queue.clear()
            rollback = self._rollback_hook

        pids: list[int] = []
        if sandbox is not None:
            pids = sandbox.terminate_tree()
            sandbox.close()

        # Preemption SLA ends once stream, OS process tree, and queued tools are stopped.
        preempt_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        patch_path: str | None = None
        rollback_t0 = time.perf_counter()
        if rollback is not None:
            try:
                patch_path = rollback(f"KillSwitch({source}): {reason}")
            except Exception:
                patch_path = None
        rollback_ms = round((time.perf_counter() - rollback_t0) * 1000.0, 2)

        with self._lock:
            self.killed_pids = pids
            self.quarantine_patch = patch_path
            self.kill_latency_ms = preempt_latency_ms

        if self.audit is not None:
            for step_name in pending:
                self.audit.log(
                    EventType.TOOL_CANCELLED,
                    ActorRole.KILL_SWITCH,
                    TrustLevel.SYSTEM,
                    payload={"step": step_name, "status": "CANCELLED_BY_KILL_SWITCH"},
                )
            self.audit.log(
                EventType.KILL_SWITCH,
                ActorRole.KILL_SWITCH,
                TrustLevel.SYSTEM,
                payload={
                    "reason": reason,
                    "source": source,
                    "kill_latency_ms": preempt_latency_ms,
                    "rollback_latency_ms": rollback_ms,
                    "killed_pids": pids,
                    "cancelled_steps": pending,
                    "quarantine_patch": patch_path,
                },
            )
        return preempt_latency_ms

    def run_subprocess_sync(
        self,
        cmd: list[str],
        cwd: Path,
        timeout_s: float = 20.0,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        """Run allowlisted subprocess inside kernel ProcessTreeSandbox with 20ms kill polling."""
        self.check_sentinel_or_killed()
        sandbox = ProcessTreeSandbox()
        with self._lock:
            self._active_sandbox = sandbox

        start = time.monotonic()
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        exit_code = -1

        def _drain(stream: Any, bucket: list[str]) -> None:
            if stream is None:
                return
            try:
                for chunk in iter(lambda: stream.read(4096), ""):
                    bucket.append(chunk)
            except (OSError, ValueError):
                pass

        out_thread: threading.Thread | None = None
        err_thread: threading.Thread | None = None
        try:
            proc = sandbox.spawn(cmd, cwd=cwd, env=env)
            out_thread = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
            err_thread = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
            out_thread.start()
            err_thread.start()
            while True:
                if self.is_killed:
                    sandbox.terminate_tree()
                    raise KillSwitchTriggered(self.kill_reason or "Aborted mid-subprocess", self.kill_latency_ms or 0.0)

                ret = proc.poll()
                if ret is not None:
                    exit_code = ret
                    break

                if (time.monotonic() - start) > timeout_s:
                    sandbox.terminate_tree()
                    raise TimeoutError(f"Subprocess exceeded hard timeout ({timeout_s}s): {' '.join(cmd)}")

                time.sleep(0.02)
        finally:
            if out_thread is not None:
                out_thread.join(timeout=0.5)
            if err_thread is not None:
                err_thread.join(timeout=0.5)
            with self._lock:
                if self._active_sandbox is sandbox:
                    self._active_sandbox = None
            sandbox.close()

        return exit_code, "".join(stdout_chunks), "".join(stderr_chunks)

    async def run_subprocess_async(
        self,
        cmd: list[str],
        cwd: Path,
        timeout_s: float = 20.0,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        return await asyncio.to_thread(self.run_subprocess_sync, cmd, cwd, timeout_s, env)
