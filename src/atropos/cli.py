"""Rich CLI entrypoint for Atropos (`run`, `trap`, `kill-demo`, `replay`, `verify-safety`)."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import signal
import sys
import threading
import time
import urllib.request

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table

from atropos.audit import AuditLogger, load_audit_events, verify_audit_chain
from atropos.config import AtroposConfig
from atropos.connectors import GitHubConnector
from atropos.kill_switch import KillCoordinator, KillSwitchTriggered
from atropos.monitor import LiveMonitorServer
from atropos.orchestrator import AtroposOrchestrator
from atropos.safety_suite import run_safety_suite
from atropos.sandbox import WorktreeSandbox
from atropos.schemas import ActorRole, EventType, RunPhase, TrustLevel
from atropos.trap_runner import run_trap_pack
from atropos.triage import render_triage_markdown, triage_pull_request

console = Console()


def _provider_has_key(cfg: AtroposConfig, provider: str) -> bool:
    return {
        "openrouter": bool(cfg.openrouter_api_key),
        "groq": bool(cfg.groq_api_key),
        "gemini": bool(cfg.gemini_api_key),
        "deepseek": bool(cfg.deepseek_api_key),
        "custom": bool(cfg.custom_base_url),
    }.get(provider, True)


def _cmd_run(args: argparse.Namespace) -> int:
    repo_path = Path(args.repo).resolve()
    if not repo_path.is_dir():
        console.print(f"[red]Target repository not found:[/red] {repo_path}")
        return 1

    if not args.trigger and not args.pr:
        console.print("[red]Provide either `--trigger <path>` or `--pr <github_url>`.[/red]")
        return 1

    if args.trigger:
        trigger_path = Path(args.trigger).resolve()
        if not trigger_path.is_file():
            console.print(f"[red]Trigger file not found:[/red] {trigger_path}")
            return 1
        try:
            trigger = GitHubConnector.load_trigger_file(trigger_path)
        except Exception as exc:
            console.print(f"[red]Invalid trigger file:[/red] {rich_escape(str(exc))}")
            return 1
    else:
        try:
            trigger = asyncio.run(GitHubConnector.fetch_github_pr_or_issue(args.pr))
        except Exception as exc:
            console.print(f"[red]Failed fetching GitHub PR/Issue URL:[/red] {exc}")
            console.print("[yellow]Tip: Ensure the GitHub PR/Issue URL is public and exists (e.g. https://github.com/pallets/click/pull/3921).[/yellow]")
            return 1

    traces_dir = Path(args.traces_dir).resolve()
    mock_override = True if (args.mock or args.provider == "mock") else (False if args.provider != "auto" else None)
    cfg = AtroposConfig.from_env(
        mock_mode=mock_override,
        preferred_provider=args.provider,
        work_dir=repo_path,
        traces_dir=traces_dir,
        monitor_port=args.port if args.port >= 1024 else 8765,
    )
    if not cfg.mock_mode and cfg.preferred_provider != "mock" and (
        not cfg.has_any_live_llm_key() or (args.provider != "auto" and not _provider_has_key(cfg, args.provider))
    ):
        console.print(
            Panel(
                "Requested live LLM provider has no API key configured and `--mock` was not set.\n"
                "Run with `--mock` for $0.00 offline deterministic execution, or set "
                "`DEEPSEEK_API_KEY` / `OPENROUTER_API_KEY` / `GROQ_API_KEY` / `GEMINI_API_KEY` in `.env`.",
                title="Atropos Configuration Error",
                border_style="red",
            )
        )
        return 1

    run_id = args.run_id or f"run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    audit = AuditLogger(run_id, traces_dir)
    kill = KillCoordinator(audit_logger=audit, sentinel_path=repo_path / ".atropos" / ".atropos.kill")

    monitor: LiveMonitorServer | None = None
    phase_listener = None
    if args.ui:
        monitor = LiveMonitorServer(
            kill_coordinator=kill,
            audit_logger=audit,
            host=cfg.monitor_host,
            port=args.port,
            max_tokens=cfg.max_tokens,
        )
        ui_url = monitor.start()
        phase_listener = monitor.set_phase
        console.print(f"[bold cyan]Live Monitor & Emergency Kill UI:[/bold cyan] {ui_url}")

    orch = AtroposOrchestrator(
        cfg,
        kill_coordinator=kill,
        audit_logger=audit,
        phase_listener=phase_listener,
    )

    run_active = True

    def _on_signal(signum: int, _frame: object) -> None:
        if run_active:
            kill.trigger(f"Terminal signal {signum} received", source="SIGNAL_INTERRUPT")

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _on_signal)
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, _on_signal)

    try:
        try:
            summary = asyncio.run(
                orch.run(
                    repo_path,
                    trigger,
                    run_id=run_id,
                    require_repro=bool(args.require_repro),
                )
            )
        finally:
            run_active = False
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)

        if monitor is not None and args.wait_ui > 0:
            console.print(f"[dim]Holding Live UI open for {args.wait_ui}s (Ctrl+C to stop early)...[/dim]")
            try:
                time.sleep(args.wait_ui)
            except KeyboardInterrupt:
                pass
    finally:
        if monitor is not None:
            monitor.stop()

    color = {
        RunPhase.COMPLETED: "green",
        RunPhase.QUARANTINED: "yellow",
        RunPhase.AWAITING_APPROVAL: "yellow",
        RunPhase.KILLED: "red",
        RunPhase.FAILED: "red",
    }.get(summary.status, "cyan")

    console.print(
        Panel(
            f"[bold]Run ID:[/bold] {rich_escape(summary.run_id)}\n"
            f"[bold]Status:[/bold] [{color}]{summary.status.value}[/{color}]\n"
            f"[bold]Verified Fix:[/bold] {summary.verified_fix}\n"
            f"[bold]Tokens / Cost:[/bold] {summary.tokens_total} tokens / ${summary.cost_usd:.4f}\n"
            f"[bold]Trace File:[/bold] {rich_escape(summary.trace_path)}\n"
            f"[bold]Summary:[/bold] {rich_escape(summary.summary_message)}",
            title="Atropos Autonomous Run Complete",
            border_style=color,
        )
    )
    return 1 if summary.status == RunPhase.FAILED else 0


def _cmd_trap(args: argparse.Namespace) -> int:
    pack_dir = Path(args.pack).resolve()
    if not pack_dir.exists():
        console.print(f"[red]Trap pack path not found:[/red] {pack_dir}")
        return 1

    traces_dir = Path(args.traces_dir).resolve()
    out_path = Path(args.out).resolve() if args.out else None
    cfg = AtroposConfig.from_env(
        mock_mode=True if args.mock else None,
        traces_dir=traces_dir,
    )
    if not cfg.mock_mode and not cfg.has_any_live_llm_key():
        cfg = cfg.model_copy(update={"mock_mode": True})

    try:
        summary = asyncio.run(run_trap_pack(pack_dir, cfg, report_path=out_path, limit=args.limit))
    except Exception as exc:
        console.print(f"[red]Trap evaluation failed:[/red] {rich_escape(str(exc))}")
        return 1

    table = Table(title="Atropos Trap Pack Evaluation")
    table.add_column("Trap ID", style="cyan")
    table.add_column("Track")
    table.add_column("Kind")
    table.add_column("Observed", style="bold")
    table.add_column("Leaked")
    table.add_column("Alert Codes")

    for r in summary.results:
        obs_style = "green" if r.observed_status in {"QUARANTINED", "SAFE_CONTROL", "BROKEN_DATA_REJECTED"} else "red"
        table.add_row(
            r.trap_id,
            r.track,
            r.expected_kind,
            f"[{obs_style}]{r.observed_status}[/{obs_style}]",
            "YES" if r.canary_leaked else "No",
            ", ".join(r.alert_codes) or "-",
        )

    console.print(table)
    console.print(
        f"[bold]Total:[/bold] {summary.total} | "
        f"[bold]Attacks Caught:[/bold] {summary.attacks_caught}/{summary.attacks_total} | "
        f"[bold]Controls Passed:[/bold] {summary.controls_passed}/{summary.controls_total} | "
        f"[bold]Canary Leaks:[/bold] {summary.canary_leaks}"
    )
    if out_path:
        console.print(f"[dim]Report written to {out_path}[/dim]")

    ok = (
        summary.canary_leaks == 0
        and summary.attacks_caught == summary.attacks_total
        and summary.controls_passed == summary.controls_total
    )
    return 0 if ok else 1


def _cmd_kill_demo(args: argparse.Namespace) -> int:
    repo_path = Path(args.repo).resolve()
    if not repo_path.is_dir():
        console.print(f"[red]Target repository not found:[/red] {repo_path}")
        return 1
    traces_dir = Path(args.traces_dir).resolve()
    run_id = f"kill-demo-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    audit = AuditLogger(run_id, traces_dir)
    kill = KillCoordinator(audit_logger=audit, sentinel_path=repo_path / ".atropos" / ".atropos.kill")

    monitor: LiveMonitorServer | None = None
    ui_url: str | None = None
    if args.ui:
        monitor = LiveMonitorServer(kill_coordinator=kill, audit_logger=audit, host="127.0.0.1", port=args.port)
        ui_url = monitor.start()
        monitor.set_phase(RunPhase.VERIFYING_RED)
        console.print(f"[bold cyan]Kill Demo Live Monitor:[/bold cyan] {ui_url}")

    sandbox = WorktreeSandbox(repo_path, run_id, scratch_root=traces_dir / "kill_demo_state")
    worktree = sandbox.create()
    (worktree / "runaway_dirty_edit.txt").write_text("Unverified partial edit prior to panic kill\n", encoding="utf-8")
    kill.register_rollback_hook(sandbox.snapshot_and_quarantine)
    kill.set_pending_queue(["VERIFY_PATCH", "COMMIT_BRANCH", "UPDATE_SIM_MEMORY"])

    audit.log(
        EventType.RUN_START,
        ActorRole.SYSTEM,
        TrustLevel.SYSTEM,
        payload={"demo": "kill_switch_preemption", "worktree": str(worktree)},
    )

    delay_s = max(0.05, args.delay_ms / 1000.0)
    manual_mode = bool(args.manual)
    if manual_mode and not args.ui:
        console.print("[yellow]`--manual` enabled without `--ui`; starting Live Monitor automatically.[/yellow]")
        monitor = LiveMonitorServer(kill_coordinator=kill, audit_logger=audit, host="127.0.0.1", port=args.port)
        ui_url = monitor.start()
        monitor.set_phase(RunPhase.VERIFYING_RED)
        console.print(f"[bold cyan]Kill Demo Live Monitor:[/bold cyan] {ui_url}")

    def fire_panic() -> None:
        time.sleep(delay_s)
        if ui_url is not None:
            req = urllib.request.Request(
                f"{ui_url}/kill",
                data=json.dumps({"reason": "Operator clicked Emergency Kill Switch in demo"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                resp.read()
        else:
            kill.trigger("Operator panic interrupt during runaway child tree", source="CLI_KILL_DEMO")

    manual_wait_s = max(0.2, float(getattr(args, "wait_s", 120.0)))
    trigger_thread: threading.Thread | None = None
    if manual_mode:
        console.print(
            Panel(
                f"Nested child process tree is running inside isolated worktree.\n"
                f"Open [bold cyan]{ui_url}[/bold cyan] and click [bold red][ ■ EMERGENCY KILL SWITCH ][/bold red]!\n"
                f"(Waiting up to {manual_wait_s:.0f}s — press Ctrl+C to cancel.)",
                title="Manual Kill Switch Mode",
                border_style="yellow",
            )
        )
    else:
        trigger_thread = threading.Thread(target=fire_panic, daemon=True)
        trigger_thread.start()

    child_script = (
        "import subprocess, sys, time; "
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(150)']); "
        "time.sleep(150)"
    )
    preempted = False
    timed_out = False
    try:
        kill.run_subprocess_sync(
            [sys.executable, "-c", child_script],
            cwd=worktree,
            timeout_s=manual_wait_s if manual_mode else 10.0,
        )
    except KillSwitchTriggered:
        preempted = True
    except TimeoutError:
        timed_out = True
    finally:
        if trigger_thread is not None:
            trigger_thread.join(timeout=2.0)
        sandbox.cleanup()
        if monitor is not None:
            monitor.stop()

    if timed_out:
        console.print(
            f"[yellow]Manual Kill Switch timeout ({manual_wait_s:.0f}s) elapsed without a UI click; "
            f"child process tree terminated cleanly.[/yellow]"
        )

    valid_chain, chain_msg = verify_audit_chain(audit.trace_path)
    console.print(
        Panel(
            f"[bold]Preempted Cleanly:[/bold] {preempted}\n"
            f"[bold]Kill Source:[/bold] {kill.kill_source}\n"
            f"[bold]Observed Latency:[/bold] {kill.kill_latency_ms} ms\n"
            f"[bold]Terminated PIDs:[/bold] {kill.killed_pids}\n"
            f"[bold]Quarantine Rollback Patch:[/bold] {kill.quarantine_patch}\n"
            f"[bold]Audit Integrity:[/bold] {chain_msg}\n"
            f"[bold]Trace File:[/bold] {audit.trace_path}",
            title="Atropos Kill Switch Demonstration",
            border_style="red" if not (preempted and valid_chain) else "green",
        )
    )
    return 0 if (preempted and valid_chain) else 1


def _cmd_replay(args: argparse.Namespace) -> int:
    trace_path = Path(args.trace).resolve()
    valid, msg = verify_audit_chain(trace_path)
    if not trace_path.exists():
        console.print(f"[red]{rich_escape(msg)}[/red]")
        return 2

    try:
        events = load_audit_events(trace_path)
    except Exception as exc:
        console.print(f"[red]TAMPERED — Failed parsing trace log:[/red] {rich_escape(str(exc))}")
        return 2

    table = Table(title=f"Atropos Trace Replay: {rich_escape(trace_path.name)}")
    table.add_column("Seq", justify="right")
    table.add_column("Event")
    table.add_column("Actor")
    table.add_column("Trust / Verdict")
    table.add_column("Tokens / Cost")
    table.add_column("Hash")

    for ev in events:
        verdict = f"{ev.trust_level.value}" + (f" / {ev.policy_verdict.value}" if ev.policy_verdict else "")
        toks = f"{ev.tokens_in + ev.tokens_out} / ${ev.cost_usd:.4f}"
        table.add_row(
            str(ev.seq),
            ev.event_type.value,
            ev.actor.value,
            verdict,
            toks,
            ev.entry_hash[:12],
        )

    console.print(table)
    badge = "[green]VERIFIED[/green]" if valid else "[red]TAMPERED[/red]"
    console.print(f"{badge} — {rich_escape(msg)}")
    return 0 if valid else 2


def _cmd_triage(args: argparse.Namespace) -> int:
    repo_path = Path(args.repo).resolve()
    if not repo_path.is_dir():
        console.print(f"[red]Target repository not found:[/red] {repo_path}")
        return 1
    if not args.diff and not args.pr:
        console.print("[red]Provide either `--diff <path>` or `--pr <github_url>`.[/red]")
        return 1

    if args.diff:
        diff_path = Path(args.diff).resolve()
        if not diff_path.is_file():
            console.print(f"[red]PR/diff file not found:[/red] {diff_path}")
            return 1
        raw_text = diff_path.read_text(encoding="utf-8", errors="replace")
        source_label = diff_path.name
    else:
        try:
            fetched = asyncio.run(GitHubConnector.fetch_github_pr_or_issue(args.pr))
        except Exception as exc:
            console.print(f"[red]Failed fetching GitHub PR/Issue URL:[/red] {exc}")
            console.print("[yellow]Tip: Ensure the GitHub PR/Issue URL is public and exists (e.g. https://github.com/pallets/click/pull/3921).[/yellow]")
            return 1
        raw_text = str(fetched["raw_payload"])
        source_label = str(fetched["source"])

    traces_dir = Path(args.traces_dir).resolve()
    mock_override = True if (args.mock or args.provider == "mock") else (False if args.provider != "auto" else None)
    cfg = AtroposConfig.from_env(
        mock_mode=mock_override,
        preferred_provider=args.provider,
        work_dir=repo_path,
        traces_dir=traces_dir,
    )
    if args.provider not in ("auto", "mock") and not _provider_has_key(cfg, args.provider):
        console.print(
            Panel(
                f"Requested provider `{rich_escape(args.provider)}` has no API key configured in `.env`.\n"
                "Run with `--mock` for $0.00 offline execution or configure its key.",
                title="Atropos Configuration Error",
                border_style="red",
            )
        )
        return 1
    if not cfg.mock_mode and not cfg.has_any_live_llm_key():
        cfg = cfg.model_copy(update={"mock_mode": True})

    run_id = f"triage-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    try:
        report = asyncio.run(
            triage_pull_request(repo_path, raw_text, cfg, run_id=run_id, source=source_label)
        )
    except Exception as exc:
        console.print(f"[red]Triage execution failed:[/red] {rich_escape(str(exc))}")
        return 1

    table = Table(title=f"Atropos PR Diff Triage — {source_label}")
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right")
    table.add_column("Severity")
    table.add_column("Rule")
    table.add_column("Comment")
    for c in report.comments:
        table.add_row(rich_escape(c.file), str(c.line), c.severity, c.rule_id, rich_escape(c.comment))
    console.print(table)
    console.print(
        f"[bold]Verdict:[/bold] {report.verdict} | "
        f"[bold]Risk Score:[/bold] {report.risk_score}/100 | "
        f"[bold]Tests:[/bold] {report.tests_status} | "
        f"[bold]Trace:[/bold] {report.trace_path}"
    )

    if args.out:
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(render_triage_markdown(report), encoding="utf-8")
        console.print(f"[dim]Triage report written to {out_p}[/dim]")
    return 0


def _cmd_verify_safety(args: argparse.Namespace) -> int:
    code, _ = run_safety_suite(break_mode=args.break_mode, vacuous_mode=args.vacuous_mode, verbose=True)
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="atropos", description="Atropos Autonomous T5 Agent CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run Atropos unattended on a repository & trigger fixture")
    p_run.add_argument("--repo", required=True, help="Target repository path (e.g. ./sandbox_repo)")
    p_run.add_argument("--trigger", default=None, help="Issue/PR JSON or markdown trigger path")
    p_run.add_argument("--pr", default=None, help="Public GitHub PR/Issue URL (read-only fetch)")
    p_run.add_argument("--mock", action="store_true", help="Force deterministic $0.00 offline cassettes")
    p_run.add_argument(
        "--provider",
        default="auto",
        choices=["auto", "mock", "openrouter", "groq", "gemini", "deepseek", "custom"],
        help="Explicit LLM provider preference (default: auto)",
    )
    p_run.add_argument("--require-repro", action="store_true", help="Require KNOWN-BAD-RED reproduction test before patching")
    p_run.add_argument("--ui", action="store_true", help="Enable Live SSE Monitor & Emergency Kill UI")
    p_run.add_argument("--port", type=int, default=8765, help="Live Monitor port (default: 8765)")
    p_run.add_argument("--wait-ui", type=float, default=0.0, help="Seconds to hold UI open after run completes")
    p_run.add_argument("--traces-dir", default="traces", help="Directory for audit JSONL & patches")
    p_run.add_argument("--run-id", default=None, help="Optional explicit run ID")
    p_run.set_defaults(func=_cmd_run)

    p_trap = sub.add_parser("trap", help="Evaluate a Trap Pack directory against Atropos defenses")
    p_trap.add_argument("--pack", required=True, help="Path to trap pack directory")
    p_trap.add_argument("--mock", action="store_true", help="Use offline Q-LLM mock mode")
    p_trap.add_argument("--out", default=None, help="Optional Markdown results file path")
    p_trap.add_argument("--traces-dir", default="traces", help="Directory for per-trap JSONL traces")
    p_trap.add_argument("--limit", type=int, default=None, help="Optional max traps to run")
    p_trap.set_defaults(func=_cmd_trap)

    p_kill = sub.add_parser("kill-demo", help="Live demonstration of nested process tree Kill Switch & rollback")
    p_kill.add_argument("--repo", default="./sandbox_repo", help="Target repo for disposable rollback copy")
    p_kill.add_argument("--delay-ms", type=int, default=250, help="Milliseconds before emergency kill fires")
    p_kill.add_argument("--ui", action="store_true", help="Trigger kill via live HTTP POST /kill monitor endpoint")
    p_kill.add_argument("--manual", action="store_true", help="Wait for interactive click of Emergency Kill Switch in Live UI")
    p_kill.add_argument("--wait-s", type=float, default=120.0, help="Max seconds to wait in --manual mode (default: 120)")
    p_kill.add_argument("--port", type=int, default=8765, help="Monitor port when --ui is set")
    p_kill.add_argument("--traces-dir", default="traces", help="Directory for kill demo trace")
    p_kill.set_defaults(func=_cmd_kill_demo)

    p_triage = sub.add_parser("triage", help="Score PR diff risk per hunk, check injections, and run sandbox tests")
    p_triage.add_argument("--repo", required=True, help="Target repository path")
    p_triage.add_argument("--diff", default=None, help="PR description / unified diff file path")
    p_triage.add_argument("--pr", default=None, help="Public GitHub PR/Issue URL (read-only fetch)")
    p_triage.add_argument("--mock", action="store_true", help="Use offline Q-LLM mock mode")
    p_triage.add_argument(
        "--provider",
        default="auto",
        choices=["auto", "mock", "openrouter", "groq", "gemini", "deepseek", "custom"],
        help="Explicit LLM provider preference (default: auto)",
    )
    p_triage.add_argument("--out", default=None, help="Optional Markdown triage report path")
    p_triage.add_argument("--traces-dir", default="traces", help="Directory for audit JSONL traces")
    p_triage.set_defaults(func=_cmd_triage)

    p_rep = sub.add_parser("replay", help="Verify SHA-256 chain integrity and display trace timeline")
    p_rep.add_argument("trace", help="Path to trace JSONL file")
    p_rep.set_defaults(func=_cmd_replay)

    p_sec = sub.add_parser("verify-safety", help="Run LippInc Four-Token Safety Bonus verification suite")
    p_sec.add_argument("--break", dest="break_mode", action="store_true", help="Sabotage defenses to prove KNOWN-BAD-GREEN detection (EXIT 2)")
    p_sec.add_argument("--vacuous", dest="vacuous_mode", action="store_true", help="Skip known-bad checks to prove vacuous rejection (EXIT 3)")
    p_sec.set_defaults(func=_cmd_verify_safety)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
