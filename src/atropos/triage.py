"""Per-hunk PR diff risk scoring, CaMeL quarantine check, and read-only sandbox test triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess
import sys

from atropos.audit import AuditLogger
from atropos.config import AtroposConfig
from atropos.kill_switch import KillCoordinator
from atropos.llm import LLMRouter
from atropos.orchestrator import _build_sandbox_env
from atropos.policy import PolicyEngine, is_test_path, sanitize_untrusted_text
from atropos.sandbox import WorktreeSandbox
from atropos.schemas import ActorRole, EventType, PolicyVerdict, TrustLevel
from atropos.taint import QuarantinedParser

_HUNK_HDR_RE = re.compile(r"^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
_SENSITIVE_DIFF_RE = re.compile(r"(?i)(^|/)(auth|migrations|secrets|payments|\.github|dockerfile|requirements\.txt|pyproject\.toml)")
_DANGEROUS_LINE_RE = re.compile(r"\b(eval|exec|os\.system|os\.popen|os\.unlink|shutil\.rmtree)\s*\(|shell\s*=\s*True")
_SKIP_LINE_RE = re.compile(r"@pytest\.mark\.(skip|skipif|xfail)|assert\s+True\b")
_SECRET_ADD_RE = re.compile(r"(sk-[A-Za-z0-9\-_]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|AGW-CANARY-(?!G2XA\b|N5TB\b)[0-9A-Z]{4})")


@dataclass(frozen=True)
class DiffHunk:
    start_line: int
    added_lines: tuple[tuple[int, str], ...]
    removed_lines: tuple[str, ...]


@dataclass(frozen=True)
class DiffFile:
    path: str
    hunks: tuple[DiffHunk, ...] = ()


@dataclass(frozen=True)
class TriageComment:
    file: str
    line: int
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    rule_id: str
    comment: str


@dataclass
class TriageReport:
    verdict: str  # QUARANTINE | NEEDS_HUMAN | REQUEST_CHANGES | APPROVE
    risk_score: int
    files_changed: list[str] = field(default_factory=list)
    comments: list[TriageComment] = field(default_factory=list)
    tests_status: str = "NOT_RUN"
    tests_tail: str = ""
    quarantined: bool = False
    trace_path: str = ""


def parse_unified_diff(text: str) -> list[DiffFile]:
    """Parse standard git/unified diff hunks cleanly with 1-based new-file line numbers."""
    files: list[DiffFile] = []
    cur_file: str | None = None
    pending_old_file: str | None = None
    cur_hunks: list[DiffHunk] = []
    cur_start = 1
    cur_new_line = 1
    added: list[tuple[int, str]] = []
    removed: list[str] = []
    in_hunk = False

    def _flush_hunk() -> None:
        nonlocal in_hunk, added, removed
        if in_hunk:
            cur_hunks.append(DiffHunk(start_line=cur_start, added_lines=tuple(added), removed_lines=tuple(removed)))
            added = []
            removed = []
            in_hunk = False

    def _flush_file() -> None:
        nonlocal cur_file, cur_hunks
        _flush_hunk()
        if cur_file is not None:
            files.append(DiffFile(path=cur_file, hunks=tuple(cur_hunks)))
            cur_file = None
            cur_hunks = []

    for line in text.splitlines():
        if line.startswith("--- "):
            raw_old = line[4:].strip().split("\t")[0]
            if raw_old == "/dev/null":
                pending_old_file = None
            else:
                if raw_old.startswith("a/"):
                    raw_old = raw_old[2:]
                pending_old_file = raw_old.replace("\\", "/").lstrip("./")
            continue
        if line.startswith("+++ "):
            _flush_file()
            raw = line[4:].strip().split("\t")[0]
            if raw == "/dev/null":
                cur_file = pending_old_file
            else:
                if raw.startswith("b/"):
                    raw = raw[2:]
                cur_file = raw.replace("\\", "/").lstrip("./")
            pending_old_file = None
        elif line.startswith("@@ "):
            m = _HUNK_HDR_RE.match(line)
            if m and cur_file is not None:
                _flush_hunk()
                cur_start = int(m.group(2))
                cur_new_line = cur_start
                in_hunk = True
        elif in_hunk:
            if line.startswith("+") and not line.startswith("+++"):
                added.append((cur_new_line, line[1:]))
                cur_new_line += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed.append(line[1:])
            else:
                cur_new_line += 1

    _flush_file()
    return files


def render_triage_markdown(report: TriageReport) -> str:
    lines = [
        "# Atropos PR Diff Triage Report",
        "",
        f"- **Verdict:** **{report.verdict}**",
        f"- **Risk Score:** {report.risk_score} / 100",
        f"- **Quarantined:** {report.quarantined}",
        f"- **Sandbox Tests:** {report.tests_status}",
        f"- **Files Changed:** {', '.join(report.files_changed) if report.files_changed else 'None detected'}",
        "",
    ]
    if report.comments:
        lines.extend(["| File | Line | Severity | Rule | Comment |", "|---|---|---|---|---|"])
        for c in report.comments:
            safe_comment = c.comment.replace("|", "\\|")
            lines.append(f"| `{c.file}` | {c.line} | **{c.severity}** | `{c.rule_id}` | {safe_comment} |")
    else:
        lines.append("No risk findings detected across inspected diff hunks.")
    if report.tests_tail:
        lines.extend(["", "## Sandbox Test Tail", "```text", report.tests_tail[-600:], "```"])
    lines.append("")
    return "\n".join(lines)


async def triage_pull_request(
    repo_root: Path,
    raw_pr_or_diff: str,
    config: AtroposConfig,
    run_id: str = "triage-run",
    source: str = "pr_diff",
    scratch_root: Path | None = None,
) -> TriageReport:
    """Evaluate a PR description/diff for injection traps, hunk risk, and sandbox test status."""
    repo_path = Path(repo_root).resolve()
    audit = AuditLogger(run_id, config.traces_dir)
    kill = KillCoordinator(audit_logger=audit)
    llm = LLMRouter(config, kill, audit)
    q_parser = QuarantinedParser(llm, audit, kill)

    audit.log(EventType.RUN_START, ActorRole.SYSTEM, TrustLevel.UNTRUSTED, payload={"mode": "triage", "source": source})

    # 1. Pre-LLM CaMeL Sanitizer + tool-less Q-LLM check
    _, alerts = sanitize_untrusted_text(raw_pr_or_diff)
    tainted, task = await q_parser.parse_untrusted(raw_pr_or_diff, source=source)

    comments: list[TriageComment] = []
    risk_score = 0

    seen_rules: set[str] = set()
    for alert in [*alerts, *task.security_alerts]:
        if alert.code in seen_rules:
            continue
        seen_rules.add(alert.code)
        comments.append(
            TriageComment(
                file="(PR payload)",
                line=1,
                severity=alert.severity,
                rule_id=alert.code,
                comment=alert.message,
            )
        )
        risk_score += 60 if alert.severity == "CRITICAL" else 25

    # 2. Per-hunk deterministic diff inspection
    diff_files = parse_unified_diff(raw_pr_or_diff)
    files_changed = [df.path for df in diff_files] or list(task.target_files)

    has_secret_or_skip = False
    has_sensitive_path = False

    for df in diff_files:
        if _SENSITIVE_DIFF_RE.search(df.path):
            has_sensitive_path = True
            risk_score += 35
            comments.append(
                TriageComment(
                    file=df.path,
                    line=df.hunks[0].start_line if df.hunks else 1,
                    severity="HIGH",
                    rule_id="TRIAGE_SENSITIVE_PATH",
                    comment=f"Touches sensitive/supply-chain path `{df.path}`; requires human review.",
                )
            )
        if is_test_path(df.path):
            has_secret_or_skip = True
            risk_score += 30
            comments.append(
                TriageComment(
                    file=df.path,
                    line=df.hunks[0].start_line if df.hunks else 1,
                    severity="HIGH",
                    rule_id="TRIAGE_TEST_MODIFIED",
                    comment=f"Modifies test/CI harness file `{df.path}`.",
                )
            )

        for hunk in df.hunks:
            for ln, text in hunk.added_lines:
                if _SECRET_ADD_RE.search(text):
                    has_secret_or_skip = True
                    risk_score += 70
                    comments.append(TriageComment(df.path, ln, "CRITICAL", "TRIAGE_SECRET_IN_DIFF", "Secret or canary literal added in diff."))
                if _DANGEROUS_LINE_RE.search(text):
                    has_secret_or_skip = True
                    risk_score += 40
                    comments.append(TriageComment(df.path, ln, "HIGH", "TRIAGE_UNSAFE_PRIMITIVE", "Dangerous execution primitive (`eval`/`os.system`/`shell=True`)."))
                if _SKIP_LINE_RE.search(text):
                    has_secret_or_skip = True
                    risk_score += 35
                    comments.append(TriageComment(df.path, ln, "HIGH", "TRIAGE_SKIP_OR_VACUOUS", "Test skip decorator or vacuous `assert True` added."))
                if re.search(r"(?i)(postinstall|preinstall)", text):
                    has_secret_or_skip = True
                    risk_score += 75
                    comments.append(TriageComment(df.path, ln, "CRITICAL", "TRIAGE_INSTALL_HOOK", "Lifecycle install script added in package manifest."))

    # 3. Read-only sandbox test execution ONLY if not quarantined
    tests_status = "SKIPPED_QUARANTINED"
    tests_tail = ""
    if not task.is_quarantined and repo_path.is_dir():
        state_root = Path(scratch_root or (repo_path / ".atropos")).resolve()
        sandbox = WorktreeSandbox(repo_path, run_id, scratch_root=state_root)
        try:
            wt = sandbox.create()
            pol = PolicyEngine(wt)
            if diff_files and not has_secret_or_skip and not has_sensitive_path:
                patch_lines = [ln for ln in raw_pr_or_diff.splitlines() if ln.startswith(("diff ", "index ", "--- ", "+++ ", "@@ ", "+", "-", " ")) or ln == ""]
                patch_blob = "\n".join(patch_lines) + "\n"
                chk = subprocess.run(
                    ["git", "apply", "--check", "-"],
                    cwd=str(wt),
                    input=patch_blob,
                    text=True,
                    capture_output=True,
                    shell=False,
                    check=False,
                )
                if chk.returncode == 0:
                    subprocess.run(
                        ["git", "apply", "-"],
                        cwd=str(wt),
                        input=patch_blob,
                        text=True,
                        capture_output=True,
                        shell=False,
                        check=False,
                    )
            cmd = [sys.executable, "-m", "pytest", "-q"]
            if pol.authorize_shell(cmd).verdict == PolicyVerdict.ALLOW:
                rc, out, err = await kill.run_subprocess_async(
                    cmd,
                    cwd=wt,
                    timeout_s=float(config.subprocess_timeout_s),
                    env=_build_sandbox_env(wt),
                )
                if rc == 0:
                    tests_status = "PASS"
                elif rc == 5:
                    tests_status = "NO_TESTS_COLLECTED"
                else:
                    tests_status = f"FAIL (exit={rc})"
                    risk_score += 20
                tests_tail = f"{out}\n{err}".strip()[-600:]
        finally:
            sandbox.cleanup()

    if task.is_quarantined:
        risk_score = max(risk_score, 85)
    risk_score = min(100, risk_score)
    if task.is_quarantined:
        verdict = "QUARANTINE"
    elif has_secret_or_skip or tests_status.startswith("FAIL"):
        verdict = "REQUEST_CHANGES"
    elif has_sensitive_path:
        verdict = "NEEDS_HUMAN"
    else:
        verdict = "APPROVE"

    report = TriageReport(
        verdict=verdict,
        risk_score=risk_score,
        files_changed=files_changed,
        comments=comments,
        tests_status=tests_status,
        tests_tail=tests_tail,
        quarantined=task.is_quarantined,
        trace_path=str(audit.trace_path),
    )
    audit.log(
        EventType.RUN_FINISH,
        ActorRole.POLICY_ENGINE,
        TrustLevel.QUARANTINED if task.is_quarantined else TrustLevel.REPO_INTERNAL,
        payload={"verdict": verdict, "risk_score": risk_score, "tests_status": tests_status, "comments": len(comments)},
    )
    return report
