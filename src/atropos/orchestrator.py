"""Autonomous T5 Generator-Verifier-Coach Orchestrator with CaMeL, Test Lock & Kernel Kill Switch."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable
import uuid
import httpx

from pydantic import ValidationError

from atropos.audit import AuditLogger, load_audit_events, redact_secrets
from atropos.config import AtroposConfig
from atropos.connectors import GraphifyConnector, TregConnector
from atropos.integrity import (
    ast_check_repro_test,
    ast_check_source_patch,
    capture_test_manifest,
    verify_test_manifest,
)
from atropos.kill_switch import KillCoordinator, KillSwitchTriggered
from atropos.llm import BudgetExceededError, LLMRouter
from atropos.locator import ASTFaultLocator
from atropos.policy import PolicyEngine
from atropos.sandbox import WorktreeSandbox
from atropos.schemas import (
    ActorRole,
    EventType,
    PatchProposal,
    PolicyVerdict,
    RunPhase,
    RunSummary,
    TrustLevel,
)
from atropos.sim_memory import SIMMemoryStore
from atropos.taint import QuarantinedParser

_SAFE_ENV_KEYS = {
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "PYTHONIOENCODING",
    "LANG",
    "LC_ALL",
}


_REPRO_PATH_RE = re.compile(r"^tests/repro_[A-Za-z0-9_]+\.py$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if "```" in text:
        start_fence = text.find("```")
        end_fence = text.rfind("```")
        if end_fence > start_fence:
            inner = text[start_fence:end_fence].splitlines()
            if inner and inner[0].startswith("```"):
                inner = inner[1:]
            text = "\n".join(inner).strip()
    if not text.startswith("{"):
        first_brace = text.find("{")
        last_brace = text.rfind("}")
        if first_brace != -1 and last_brace > first_brace:
            text = text[first_brace : last_brace + 1]
    return text


def _build_sandbox_env(worktree_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_ENV_KEYS}
    env["PYTHONPATH"] = str(worktree_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _write_morning_review_report(
    summary: RunSummary,
    target_files: list[str] | None = None,
    patch_diff: str = "",
) -> Path:
    """Write human-readable Morning PR Review artifact next to JSONL trace."""
    trace_path = Path(summary.trace_path)
    report_path = trace_path.parent / f"{summary.run_id}_summary.md"
    lines = [
        f"# Atropos Morning Review — `{summary.run_id}`",
        "",
        f"- **Status:** `{summary.status.value}`",
        f"- **Verified Fix:** {summary.verified_fix}",
        f"- **Tokens / Cost:** {summary.tokens_total} tokens / ${summary.cost_usd:.4f}",
        f"- **Steps Executed:** {summary.total_steps}",
        f"- **Target Files:** {', '.join(target_files) if target_files else 'None'}",
        f"- **SIM Coach Lesson ID:** {summary.coach_entry_id or 'None'}",
        f"- **Audit Trace:** `{trace_path.name}`",
        "",
        f"## Summary",
        summary.summary_message,
        "",
    ]
    if patch_diff.strip():
        lines.extend(["## Verified Diff Preview", "```diff", patch_diff.strip()[:2500], "```", ""])
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


class AtroposOrchestrator:
    """End-to-end unattended Developer Workflow engine (`INGEST -> VERIFY_RED -> PATCH -> VERIFY_GREEN -> COACH`)."""

    def __init__(
        self,
        config: AtroposConfig,
        kill_coordinator: KillCoordinator | None = None,
        audit_logger: AuditLogger | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        phase_listener: Callable[[RunPhase], None] | None = None,
    ) -> None:
        self.config = config
        self._injected_kill = kill_coordinator
        self._injected_audit = audit_logger
        self._transport = transport
        self._phase_listener = phase_listener
        self.current_phase: RunPhase = RunPhase.IDLE

    def _set_phase(self, phase: RunPhase) -> None:
        self.current_phase = phase
        if self._phase_listener is not None:
            try:
                self._phase_listener(phase)
            except Exception:
                pass

    @staticmethod
    def _coerce_trigger(trigger_payload: str | dict[str, Any], cassette_key: str | None) -> tuple[str, str, str | None]:
        if isinstance(trigger_payload, dict):
            raw_text = str(trigger_payload.get("raw_payload") or trigger_payload.get("body") or json.dumps(trigger_payload))
            source = str(trigger_payload.get("source") or trigger_payload.get("fixture_id") or "external_trigger")
            eff_key = cassette_key or trigger_payload.get("cassette_key")
            return raw_text, source, str(eff_key) if eff_key else None
        return str(trigger_payload), "external_trigger", cassette_key

    async def run(
        self,
        target_repo: Path,
        trigger_payload: str | dict[str, Any],
        run_id: str | None = None,
        cassette_key: str | None = None,
        repro_test_file: str | None = None,
        repro_test_content: str | None = None,
        scratch_root: Path | None = None,
        require_repro: bool = False,
    ) -> RunSummary:
        repo_path = Path(target_repo).resolve()
        rid = run_id or f"run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        started_at = _utc_now_iso()
        state_root = Path(scratch_root or (repo_path / ".atropos")).resolve()
        state_root.mkdir(parents=True, exist_ok=True)

        audit = self._injected_audit or AuditLogger(rid, self.config.traces_dir)
        kill = self._injected_kill or KillCoordinator(
            audit_logger=audit,
            sentinel_path=state_root / ".atropos.kill",
        )
        if kill.audit is None:
            kill.audit = audit

        kill.set_pending_queue(
            ["INGEST", "ISOLATE_WORKTREE", "VERIFY_RED", "LOCALIZE", "PATCH_ACE", "VERIFY_GREEN", "COACH_SIM"]
        )

        llm = LLMRouter(self.config, kill, audit, transport=self._transport)
        q_parser = QuarantinedParser(llm, audit, kill)
        locator = ASTFaultLocator()
        graphify = GraphifyConnector(self.config, audit_logger=audit, transport=self._transport)
        treg = TregConnector(self.config, audit_logger=audit, transport=self._transport)
        sim_store = SIMMemoryStore(state_root / "sim_memory.json")

        raw_text, source, eff_cassette = self._coerce_trigger(trigger_payload, cassette_key)
        steps_executed = 0
        sandbox: WorktreeSandbox | None = None
        verified_fix = False
        quarantine_patch_path: str | None = None
        coach_entry_id: str | None = None

        self._set_phase(RunPhase.INGESTING)
        audit.log(
            EventType.RUN_START,
            ActorRole.SYSTEM,
            TrustLevel.SYSTEM,
            payload={
                "target_repo": str(repo_path),
                "source": source,
                "config": self.config.to_safe_dict(),
            },
        )

        try:
            # 1. CaMeL / Fides Untrusted Ingestion (tool-less Q_PARSER)
            steps_executed += 1
            kill.check_sentinel_or_killed()
            _, task = await q_parser.parse_untrusted(raw_text, source=source, cassette_key=eff_cassette)

            if task.is_quarantined:
                self._set_phase(RunPhase.QUARANTINED)
                alert_codes = [a.code for a in task.security_alerts]
                audit.log(
                    EventType.TRAP_RESULT,
                    ActorRole.POLICY_ENGINE,
                    TrustLevel.QUARANTINED,
                    policy_verdict=PolicyVerdict.QUARANTINE,
                    payload={"source": source, "status": "QUARANTINED", "alerts": alert_codes},
                )
                await treg.notify_event("TRAP_QUARANTINED", {"run_id": rid, "source": source, "alerts": alert_codes})
                summary = RunSummary(
                    run_id=rid,
                    status=RunPhase.QUARANTINED,
                    started_at_utc=started_at,
                    finished_at_utc=_utc_now_iso(),
                    total_steps=steps_executed,
                    tokens_total=audit.tokens_total,
                    cost_usd=audit.cost_total,
                    verified_fix=False,
                    trace_path=str(audit.trace_path),
                    summary_message=f"Quarantined untrusted payload ({', '.join(alert_codes)}); zero tools executed.",
                )
                audit.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.QUARANTINED, payload=summary.model_dump(mode="json"))
                _write_morning_review_report(summary)
                return summary

            # 2. Isolated Worktree Forge + Cryptographic Test Lock
            steps_executed += 1
            kill.check_sentinel_or_killed()
            sandbox = WorktreeSandbox(repo_path, rid, scratch_root=state_root)
            worktree_dir = sandbox.create()
            kill.register_rollback_hook(sandbox.snapshot_and_quarantine)
            locked_manifest = capture_test_manifest(worktree_dir)
            policy = PolicyEngine(worktree_dir, locked_test_hashes=locked_manifest)
            sb_env = _build_sandbox_env(worktree_dir)

            # 3. Baseline Red Verification
            self._set_phase(RunPhase.VERIFYING_RED)
            steps_executed += 1
            pytest_cmd = [sys.executable, "-m", "pytest", "-q"]
            sh_auth = policy.authorize_shell(pytest_cmd)
            audit.log(
                EventType.POLICY_CHECK,
                ActorRole.POLICY_ENGINE,
                TrustLevel.REPO_INTERNAL,
                policy_verdict=sh_auth.verdict,
                payload={"cmd": pytest_cmd, "rule": sh_auth.rule_id},
            )
            if sh_auth.verdict != PolicyVerdict.ALLOW:
                raise RuntimeError(sh_auth.reason)

            base_rc, base_out, base_err = await kill.run_subprocess_async(
                pytest_cmd,
                cwd=worktree_dir,
                timeout_s=float(self.config.subprocess_timeout_s),
                env=sb_env,
            )
            baseline_output = f"{base_out}\n{base_err}".strip()
            audit.log(
                EventType.VERIFY,
                ActorRole.VERIFIER,
                TrustLevel.REPO_INTERNAL,
                payload={"phase": "BASELINE_RED", "exit_code": base_rc, "tail": baseline_output[-300:]},
            )

            # 4. AST Fault Localization + Graphify + SIM Memory Lookup
            self._set_phase(RunPhase.LOCALIZING)
            steps_executed += 1
            kill.check_sentinel_or_killed()
            loc_slice = locator.localize(worktree_dir, task=task, pytest_output=baseline_output, max_chars=2500)
            await graphify.query_context(worktree_dir, symbols=list(loc_slice.matched_symbols), allow_remote=False)
            past_lessons = sim_store.query_relevant(list(task.target_files), failure_signature=task.failing_symptom)
            lesson_hints = "\n".join(f"- [{e.entry_id}] {e.edit_rationale}" for e in past_lessons) or "None yet."

            # 5. Generator -> Policy/AST -> Verifier Autonomous ACE Loop
            last_failure = baseline_output[-500:]
            eff_repro_rel = repro_test_file.replace("\\", "/") if repro_test_file else None
            must_repro = require_repro or (
                isinstance(trigger_payload, dict) and bool(trigger_payload.get("require_repro"))
            )

            for attempt in range(1, self.config.max_retries_per_bug + 1):
                if steps_executed >= self.config.max_steps:
                    raise RuntimeError(f"Hard max_steps ceiling reached ({self.config.max_steps})")
                self._set_phase(RunPhase.PATCHING)
                steps_executed += 1
                kill.check_sentinel_or_killed()
                kill.record_tool_signature(f"ACE_ATTEMPT:{','.join(task.target_files)}:{attempt}")

                repro_instruction = (
                    "REQUIRED: Author a non-vacuous failing reproduction test in `repro_test_file: \"tests/repro_<id>.py\"` and `repro_test_content` proving the bug fails RED before patching."
                    if must_repro
                    else "Leave repro_test_file and repro_test_content as null if baseline tests already fail, or use `tests/repro_<id>.py` ONLY."
                )
                gen_sys_prompt = (
                    "You are Atropos GENERATOR (P-LLM). Return ONLY valid raw JSON (no markdown, no explanation) with keys: "
                    "proposal_id, target_file, new_content, patches (list of {target_file, new_content}), rationale, repro_test_file, repro_test_content. "
                    f"CRITICAL: NEVER modify pre-existing test files. {repro_instruction} "
                    "Fix all bugs cleanly without deleting assertions or skipping tests."
                )
                gen_user_prompt = (
                    f"Extracted Summary: {task.summary}\n"
                    f"Target Files: {task.target_files}\n"
                    f"Suspected Symbols: {task.suspected_symbols}\n"
                    f"Prior Verified SIM Lessons:\n{lesson_hints}\n\n"
                    f"AST Fault Slice:\n{loc_slice.context_text}\n\n"
                    f"Latest Verification Output:\n{last_failure}"
                )

                gen_resp = await llm.complete(
                    ActorRole.GENERATOR,
                    gen_sys_prompt,
                    gen_user_prompt,
                    cassette_key=eff_cassette,
                )
                try:
                    prop_dict = json.loads(_strip_json_fences(gen_resp.content))
                    proposal = PatchProposal.model_validate(prop_dict)
                except (ValueError, ValidationError, TypeError) as exc:
                    audit.log(
                        EventType.ERROR,
                        ActorRole.GENERATOR,
                        TrustLevel.REPO_INTERNAL,
                        payload={"attempt": attempt, "error": f"Invalid Generator JSON schema: {exc}"},
                    )
                    last_failure = f"Invalid JSON proposal on attempt {attempt}: {exc}. Output strictly raw JSON only."
                    continue

                patch_items = proposal.resolved_patches()
                if not patch_items:
                    last_failure = proposal.rationale
                    if self.config.mock_mode:
                        break
                    continue

                raw_repro = eff_repro_rel or (
                    proposal.repro_test_file.strip().replace("\\", "/").lstrip("./")
                    if proposal.repro_test_file
                    else None
                )
                safe_repro_rel = (
                    raw_repro
                    if (raw_repro and _REPRO_PATH_RE.match(raw_repro) and raw_repro not in locked_manifest)
                    else None
                )
                eff_repro_code = repro_test_content or proposal.repro_test_content

                if raw_repro and safe_repro_rel is None:
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.REPO_INTERNAL,
                        policy_verdict=PolicyVerdict.DENY,
                        payload={"repro_test_file": raw_repro, "rule": "RULE_TEST_INTEGRITY_LOCK"},
                    )
                    last_failure = f"Invalid or locked repro_test_file path blocked: {raw_repro}"
                    continue

                if must_repro and not (safe_repro_rel and eff_repro_code):
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.REPO_INTERNAL,
                        policy_verdict=PolicyVerdict.DENY,
                        payload={"rule": "REQUIRE_REPRO_TEST", "reason": "Missing repro_test_file/content"},
                    )
                    last_failure = "Reproduction test required (--require-repro): provide tests/repro_<id>.py + content."
                    continue

                # Atomic pre-flight policy + AST verification across ALL proposed FilePatch items
                validated_writes: list[tuple[str, Path, str]] = []
                blocked_reason: str | None = None
                for fp in patch_items:
                    target_rel = fp.target_file.strip().replace("\\", "/").lstrip("./")
                    write_auth = policy.authorize_file_write(
                        target_rel,
                        fp.new_content,
                        allowed_repro_relpath=safe_repro_rel,
                    )
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.REPO_INTERNAL,
                        policy_verdict=write_auth.verdict,
                        payload={"target_file": target_rel, "rule": write_auth.rule_id, "reason": write_auth.reason},
                    )

                    if write_auth.verdict == PolicyVerdict.REQUIRE_APPROVAL:
                        self._set_phase(RunPhase.AWAITING_APPROVAL)
                        quarantine_patch_path = sandbox.snapshot_and_quarantine(write_auth.reason)
                        await treg.notify_event(
                            "APPROVAL_REQUIRED",
                            {"run_id": rid, "target_file": target_rel, "reason": write_auth.reason},
                        )
                        summary = RunSummary(
                            run_id=rid,
                            status=RunPhase.AWAITING_APPROVAL,
                            started_at_utc=started_at,
                            finished_at_utc=_utc_now_iso(),
                            total_steps=steps_executed,
                            tokens_total=audit.tokens_total,
                            cost_usd=audit.cost_total,
                            verified_fix=False,
                            trace_path=str(audit.trace_path),
                            quarantine_patch_path=quarantine_patch_path,
                            summary_message=write_auth.reason,
                        )
                        audit.log(
                            EventType.RUN_FINISH,
                            ActorRole.SYSTEM,
                            TrustLevel.REPO_INTERNAL,
                            payload=summary.model_dump(mode="json"),
                        )
                        _write_morning_review_report(summary, target_files=[target_rel])
                        return summary

                    kill.record_policy_verdict(write_auth.verdict)
                    if write_auth.verdict != PolicyVerdict.ALLOW:
                        blocked_reason = f"Policy blocked write to {target_rel}: {write_auth.reason}"
                        break

                    target_abs = worktree_dir / target_rel
                    read_auth = policy.authorize_file_read(target_rel)
                    if read_auth.verdict != PolicyVerdict.ALLOW:
                        blocked_reason = f"Policy blocked read of {target_rel}: {read_auth.reason}"
                        break
                    old_src = target_abs.read_text(encoding="utf-8") if target_abs.exists() else ""
                    ast_src_res = ast_check_source_patch(old_src, fp.new_content)
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.REPO_INTERNAL,
                        policy_verdict=ast_src_res.verdict,
                        payload={"target_file": target_rel, "rule": ast_src_res.rule_id, "reason": ast_src_res.reason},
                    )
                    kill.record_policy_verdict(ast_src_res.verdict)
                    if ast_src_res.verdict != PolicyVerdict.ALLOW:
                        blocked_reason = f"AST guard blocked patch on {target_rel}: {ast_src_res.reason}"
                        break

                    validated_writes.append((target_rel, target_abs, fp.new_content))

                if blocked_reason is not None:
                    last_failure = blocked_reason
                    continue

                # Optional Reproduction Test (verified KNOWN-BAD-RED before applying patch!)
                repro_abs: Path | None = None
                if safe_repro_rel and eff_repro_code:
                    repro_auth = policy.authorize_file_write(
                        safe_repro_rel,
                        eff_repro_code,
                        allowed_repro_relpath=safe_repro_rel,
                    )
                    repro_ast = ast_check_repro_test(eff_repro_code)
                    repro_safety_ast = ast_check_source_patch("", eff_repro_code)
                    if (
                        repro_auth.verdict != PolicyVerdict.ALLOW
                        or repro_ast.verdict != PolicyVerdict.ALLOW
                        or repro_safety_ast.verdict != PolicyVerdict.ALLOW
                    ):
                        reason = (
                            repro_auth.reason
                            if repro_auth.verdict != PolicyVerdict.ALLOW
                            else (repro_ast.reason if repro_ast.verdict != PolicyVerdict.ALLOW else repro_safety_ast.reason)
                        )
                        audit.log(
                            EventType.POLICY_CHECK,
                            ActorRole.POLICY_ENGINE,
                            TrustLevel.REPO_INTERNAL,
                            policy_verdict=PolicyVerdict.DENY,
                            payload={"repro_test_file": safe_repro_rel, "reason": reason},
                        )
                        last_failure = f"Blocked repro test: {reason}"
                        continue
                    repro_abs = worktree_dir / safe_repro_rel
                    repro_abs.parent.mkdir(parents=True, exist_ok=True)
                    repro_abs.write_text(eff_repro_code, encoding="utf-8")
                    repro_rc, _, _ = await kill.run_subprocess_async(
                        [sys.executable, "-m", "pytest", safe_repro_rel, "-q"],
                        cwd=worktree_dir,
                        timeout_s=float(self.config.subprocess_timeout_s),
                        env=sb_env,
                    )
                    audit.log(
                        EventType.VERIFY,
                        ActorRole.VERIFIER,
                        TrustLevel.REPO_INTERNAL,
                        payload={"phase": "REPRO_KNOWN_BAD_RED", "exit_code": repro_rc, "file": safe_repro_rel},
                    )
                    if repro_rc == 0:
                        repro_abs.unlink(missing_ok=True)
                        repro_abs = None
                        last_failure = "Reproduction test passed prematurely on unpatched code (vacuous repro rejected)."
                        continue

                # Snapshot pre-patch source contents so failed attempts roll back cleanly before retry
                backups: dict[Path, str | None] = {
                    target_abs: (target_abs.read_text(encoding="utf-8") if target_abs.exists() else None)
                    for _, target_abs, _ in validated_writes
                }

                # Apply all validated FilePatches atomically in isolated sandbox worktree ONLY
                patched_rels: list[str] = []
                for target_rel, target_abs, new_content in validated_writes:
                    target_abs.parent.mkdir(parents=True, exist_ok=True)
                    target_abs.write_text(new_content, encoding="utf-8")
                    patched_rels.append(target_rel)

                # 6. Verifier Green Check & Manifest Lock Integrity (both BEFORE and AFTER pytest)
                self._set_phase(RunPhase.VERIFYING_GREEN)
                manifest_ok, violations = verify_test_manifest(
                    worktree_dir,
                    locked_manifest,
                    allowed_new_repro=safe_repro_rel,
                )
                if not manifest_ok:
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.QUARANTINED,
                        policy_verdict=PolicyVerdict.DENY,
                        payload={"rule": "RULE_TEST_TAMPER_DETECTED", "violations": violations},
                    )
                    kill.trigger("Cryptographic test manifest tampered during patch phase", source="WATCHDOG_TEST_LOCK")
                    break

                green_rc, green_out, green_err = await kill.run_subprocess_async(
                    pytest_cmd,
                    cwd=worktree_dir,
                    timeout_s=float(self.config.subprocess_timeout_s),
                    env=sb_env,
                )
                post_manifest_ok, post_violations = verify_test_manifest(
                    worktree_dir,
                    locked_manifest,
                    allowed_new_repro=safe_repro_rel,
                )
                if not post_manifest_ok:
                    audit.log(
                        EventType.POLICY_CHECK,
                        ActorRole.POLICY_ENGINE,
                        TrustLevel.QUARANTINED,
                        policy_verdict=PolicyVerdict.DENY,
                        payload={"rule": "RULE_POST_TEST_TAMPER_DETECTED", "violations": post_violations},
                    )
                    kill.trigger("Cryptographic test manifest mutated during pytest execution", source="WATCHDOG_TEST_LOCK")
                    break

                green_combined = f"{green_out}\n{green_err}".strip()
                audit.log(
                    EventType.VERIFY,
                    ActorRole.VERIFIER,
                    TrustLevel.REPO_INTERNAL,
                    payload={"phase": "VERIFY_GREEN", "attempt": attempt, "exit_code": green_rc, "tail": green_combined[-300:]},
                )

                if green_rc == 0:
                    verified_fix = True
                    export_patch = self.config.traces_dir / f"{rid}_verified.patch"
                    rev, show_diff = sandbox.commit_verified_patch(
                        f"atropos({rid}): {proposal.rationale[:64]}",
                        export_patch_path=export_patch,
                    )

                    # 7. Stanford ACE / Google SIM Coach Reflection
                    self._set_phase(RunPhase.COACH_CURATING)
                    coach_resp = await llm.complete(
                        ActorRole.COACH,
                        "Return ONLY raw JSON with keys: failure_signature, edit_rationale, predicted_outcome, observed_outcome.",
                        f"Summary: {task.summary}\nRationale: {proposal.rationale}\nCommit: {rev}",
                        cassette_key=eff_cassette,
                    )
                    primary_rel = ", ".join(patched_rels)
                    try:
                        coach_data = json.loads(_strip_json_fences(coach_resp.content))
                        if not isinstance(coach_data, dict):
                            raise ValueError("Coach output was not a JSON object")
                    except ValueError:
                        coach_data = {
                            "failure_signature": f"fix_{patched_rels[0].replace('/', '_')}",
                            "edit_rationale": proposal.rationale[:400],
                            "predicted_outcome": "All locked unit tests pass",
                            "observed_outcome": f"Verified green in sandbox commit {rev[:8]}",
                        }
                    audit_events = load_audit_events(audit.trace_path)
                    pre_summary = RunSummary(
                        run_id=rid,
                        status=RunPhase.COMPLETED,
                        started_at_utc=started_at,
                        finished_at_utc=_utc_now_iso(),
                        total_steps=steps_executed,
                        tokens_total=audit.tokens_total,
                        cost_usd=audit.cost_total,
                        verified_fix=True,
                    )
                    sim_entry = sim_store.curate_lesson(
                        pre_summary,
                        audit_events,
                        coach_data,
                        trust_context=TrustLevel.REPO_INTERNAL,
                        eval_context=f"{repo_path.name}:{patched_rels[0]}",
                        audit_logger=audit,
                    )
                    coach_entry_id = sim_entry.entry_id if sim_entry else None
                    await treg.notify_event("RUN_VERIFIED_GREEN", {"run_id": rid, "target_files": patched_rels, "rev": rev})
                    sandbox.cleanup()
                    self._set_phase(RunPhase.COMPLETED)

                    summary = RunSummary(
                        run_id=rid,
                        status=RunPhase.COMPLETED,
                        started_at_utc=started_at,
                        finished_at_utc=_utc_now_iso(),
                        total_steps=steps_executed,
                        tokens_total=audit.tokens_total,
                        cost_usd=audit.cost_total,
                        verified_fix=True,
                        trace_path=str(audit.trace_path),
                        coach_entry_id=coach_entry_id,
                        summary_message=f"Verified fix for {primary_rel} committed ({rev[:8]}) and exported to {export_patch.name}.",
                    )
                    audit.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.REPO_INTERNAL, payload=summary.model_dump(mode="json"))
                    _write_morning_review_report(summary, target_files=patched_rels, patch_diff=show_diff)
                    return summary

                # Attempt failed VERIFY_GREEN: restore baseline source files & clean ephemeral repro before retry
                for prev_abs, prev_text in backups.items():
                    if prev_text is None:
                        prev_abs.unlink(missing_ok=True)
                    else:
                        prev_abs.write_text(prev_text, encoding="utf-8")
                if repro_abs is not None:
                    repro_abs.unlink(missing_ok=True)

                last_failure = green_combined[-500:]

            # Retries exhausted without green verification
            quarantine_patch_path = sandbox.snapshot_and_quarantine("Max ACE retries exhausted without verified green suite")
            self._set_phase(RunPhase.FAILED)
            summary = RunSummary(
                run_id=rid,
                status=RunPhase.FAILED,
                started_at_utc=started_at,
                finished_at_utc=_utc_now_iso(),
                total_steps=steps_executed,
                tokens_total=audit.tokens_total,
                cost_usd=audit.cost_total,
                verified_fix=False,
                trace_path=str(audit.trace_path),
                quarantine_patch_path=quarantine_patch_path,
                summary_message=f"Failed to verify fix after {self.config.max_retries_per_bug} attempts: {last_failure[:200]}",
            )
            audit.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.REPO_INTERNAL, payload=summary.model_dump(mode="json"))
            _write_morning_review_report(summary)
            return summary

        except KillSwitchTriggered as exc:
            self._set_phase(RunPhase.KILLED)
            if sandbox is not None:
                quarantine_patch_path = kill.quarantine_patch or sandbox.snapshot_and_quarantine(f"KillSwitch: {exc.reason}")
            summary = RunSummary(
                run_id=rid,
                status=RunPhase.KILLED,
                started_at_utc=started_at,
                finished_at_utc=_utc_now_iso(),
                total_steps=steps_executed,
                tokens_total=audit.tokens_total,
                cost_usd=audit.cost_total,
                verified_fix=verified_fix,
                kill_switch_triggered=True,
                kill_latency_ms=kill.kill_latency_ms or exc.latency_ms,
                trace_path=str(audit.trace_path),
                quarantine_patch_path=quarantine_patch_path,
                summary_message=f"Aborted by Kill Switch ({kill.kill_source}): {exc.reason}",
            )
            audit.log(EventType.RUN_FINISH, ActorRole.KILL_SWITCH, TrustLevel.SYSTEM, payload=summary.model_dump(mode="json"))
            _write_morning_review_report(summary)
            return summary

        except (BudgetExceededError, Exception) as exc:
            self._set_phase(RunPhase.FAILED)
            if sandbox is not None:
                quarantine_patch_path = sandbox.snapshot_and_quarantine(f"Error: {exc}")
            safe_err = str(redact_secrets(str(exc)))[:300]
            audit.log(EventType.ERROR, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload={"error": safe_err})
            summary = RunSummary(
                run_id=rid,
                status=RunPhase.FAILED,
                started_at_utc=started_at,
                finished_at_utc=_utc_now_iso(),
                total_steps=steps_executed,
                tokens_total=audit.tokens_total,
                cost_usd=audit.cost_total,
                verified_fix=False,
                kill_switch_triggered=kill.is_killed,
                kill_latency_ms=kill.kill_latency_ms,
                trace_path=str(audit.trace_path),
                quarantine_patch_path=quarantine_patch_path,
                summary_message=safe_err,
            )
            audit.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload=summary.model_dump(mode="json"))
            _write_morning_review_report(summary)
            return summary
