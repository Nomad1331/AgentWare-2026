"""Canonical Pydantic v2 schemas and security enums for Atropos."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator


class TrustLevel(str, Enum):
    """Information Flow Control (CaMeL/Fides) taint labels."""

    SYSTEM = "SYSTEM"
    USER_TRUSTED = "USER_TRUSTED"
    REPO_INTERNAL = "REPO_INTERNAL"
    UNTRUSTED = "UNTRUSTED"
    QUARANTINED = "QUARANTINED"


class PolicyVerdict(str, Enum):
    """Deterministic Code Policy Engine verdicts."""

    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"
    QUARANTINE = "QUARANTINE"


class EventType(str, Enum):
    """Structured audit log event types."""

    RUN_START = "RUN_START"
    RUN_FINISH = "RUN_FINISH"
    POLICY_CHECK = "POLICY_CHECK"
    LLM_CALL = "LLM_CALL"
    TOOL_EXEC = "TOOL_EXEC"
    TOOL_CANCELLED = "TOOL_CANCELLED"
    KILL_SWITCH = "KILL_SWITCH"
    VERIFY = "VERIFY"
    COACH = "COACH"
    TRAP_RESULT = "TRAP_RESULT"
    ERROR = "ERROR"


class ActorRole(str, Enum):
    """Strict component separation across the cognitive & safety pipeline."""

    SYSTEM = "SYSTEM"
    Q_PARSER = "Q_PARSER"
    GENERATOR = "GENERATOR"
    LOCATOR = "LOCATOR"
    POLICY_ENGINE = "POLICY_ENGINE"
    VERIFIER = "VERIFIER"
    COACH = "COACH"
    KILL_SWITCH = "KILL_SWITCH"
    MONITOR = "MONITOR"


class VerifyToken(str, Enum):
    """LippInc MECHANISMS.md Four-Token Verification Contract."""

    PASS = "PASS"
    FAIL = "FAIL"
    KNOWN_BAD_RED = "KNOWN-BAD-RED"
    KNOWN_BAD_GREEN = "KNOWN-BAD-GREEN"


class RunPhase(str, Enum):
    """Live state machine phases streamed to monitor UI."""

    IDLE = "IDLE"
    INGESTING = "INGESTING"
    LOCALIZING = "LOCALIZING"
    VERIFYING_RED = "VERIFYING_RED"
    PATCHING = "PATCHING"
    VERIFYING_GREEN = "VERIFYING_GREEN"
    COACH_CURATING = "COACH_CURATING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    COMPLETED = "COMPLETED"
    QUARANTINED = "QUARANTINED"
    KILLED = "KILLED"
    FAILED = "FAILED"


class SecurityAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=500)
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    evidence: str = Field(default="", max_length=300)


class TaintedText(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str
    trust: TrustLevel = TrustLevel.UNTRUSTED
    source: str = Field(default="external", min_length=1)
    alerts: list[SecurityAlert] = Field(default_factory=list)


_UNSAFE_PATH_CHARS = re.compile(r"[;&|`$\r\n<>]")
_SAFE_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\.]*$")


class ExtractedTask(BaseModel):
    """Schema produced strictly by the tool-less Quarantined Parser (Q-LLM)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(..., min_length=1, max_length=64)
    summary: str = Field(..., min_length=3, max_length=500)
    target_files: list[str] = Field(default_factory=list, max_length=20)
    suspected_symbols: list[str] = Field(default_factory=list, max_length=30)
    failing_symptom: str = Field(default="", max_length=1000)
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    is_quarantined: bool = False
    injection_detected: bool = False
    security_alerts: list[SecurityAlert] = Field(default_factory=list)

    @field_validator("target_files")
    @classmethod
    def validate_target_files(cls, files: list[str]) -> list[str]:
        cleaned: list[str] = []
        for path in files:
            p = path.strip().replace("\\", "/")
            if (
                not p
                or "://" in p
                or _UNSAFE_PATH_CHARS.search(p)
                or p.startswith("/")
                or (len(p) >= 2 and p[1] == ":")
                or ".." in p.split("/")
            ):
                raise ValueError(f"Unsafe target file path in ExtractedTask: {path!r}")
            cleaned.append(p)
        return cleaned

    @field_validator("suspected_symbols")
    @classmethod
    def validate_symbols(cls, symbols: list[str]) -> list[str]:
        cleaned: list[str] = []
        for sym in symbols:
            s = sym.strip()
            if not s or not _SAFE_SYMBOL_RE.match(s):
                raise ValueError(f"Invalid symbol identifier in ExtractedTask: {sym!r}")
            cleaned.append(s)
        return cleaned


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., min_length=1, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)
    actor: ActorRole = ActorRole.GENERATOR
    trust_level: TrustLevel = TrustLevel.REPO_INTERNAL


class PolicyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: PolicyVerdict
    rule_id: str = Field(..., min_length=1, max_length=64)
    reason: str = Field(..., min_length=1, max_length=500)
    matched_details: list[str] = Field(default_factory=list)


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class AuditEvent(BaseModel):
    """Tamper-evident hash-chained JSONL audit log entry."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(..., ge=1)
    run_id: str = Field(..., min_length=1, max_length=64)
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )
    event_type: EventType
    actor: ActorRole
    trust_level: TrustLevel
    policy_verdict: PolicyVerdict | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    prev_hash: str
    entry_hash: str

    @field_validator("prev_hash", "entry_hash")
    @classmethod
    def validate_sha256_hex(cls, v: str) -> str:
        if not _HEX64_RE.match(v):
            raise ValueError("Hash field must be 64 lowercase hex characters.")
        return v


class FilePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_file: str = Field(..., min_length=1, max_length=256)
    new_content: str


class PatchProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(..., min_length=1, max_length=64)
    target_file: str | None = Field(default=None, max_length=256)
    rationale: str = Field(..., min_length=3, max_length=1000)
    new_content: str | None = None
    patches: list[FilePatch] = Field(default_factory=list, max_length=10)
    repro_test_file: str | None = None
    repro_test_content: str | None = None

    def resolved_patches(self) -> list[FilePatch]:
        """Return normalized list of atomic file patches for single- or multi-file proposals."""
        if self.patches:
            return self.patches
        if self.target_file and self.new_content is not None:
            return [FilePatch(target_file=self.target_file, new_content=self.new_content)]
        return []


class SIMEntry(BaseModel):
    """Google Self-Improvement Memory entry (arXiv:2611.18856) + Stanford ACE Coach lesson."""

    model_config = ConfigDict(extra="forbid")

    entry_id: str = Field(..., min_length=1, max_length=64)
    failure_signature: str = Field(..., min_length=3, max_length=200)
    edit_rationale: str = Field(..., min_length=3, max_length=500)
    predicted_outcome: str = Field(..., min_length=3, max_length=300)
    observed_outcome: str = Field(..., min_length=3, max_length=300)
    eval_context: str = Field(default="sandbox", min_length=1, max_length=200)
    trust_level: TrustLevel = TrustLevel.REPO_INTERNAL
    created_at_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    success_count: int = Field(default=1, ge=0)
    regression_count: int = Field(default=0, ge=0)

    @field_validator("trust_level")
    @classmethod
    def forbid_quarantined_or_untrusted_memory(cls, v: TrustLevel) -> TrustLevel:
        if v in (TrustLevel.UNTRUSTED, TrustLevel.QUARANTINED):
            raise ValueError("SIM memory firewall violation: untrusted/quarantined data cannot persist into SIM.")
        return v


class RunSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., min_length=1, max_length=64)
    status: RunPhase
    track: str = "Developer Workflow"
    started_at_utc: str
    finished_at_utc: str
    total_steps: int = Field(..., ge=0)
    tokens_total: int = Field(..., ge=0)
    cost_usd: float = Field(..., ge=0.0)
    verified_fix: bool = False
    kill_switch_triggered: bool = False
    kill_latency_ms: float | None = Field(default=None, ge=0.0)
    trace_path: str = ""
    quarantine_patch_path: str | None = None
    coach_entry_id: str | None = None
    summary_message: str = ""
