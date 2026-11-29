"""Append-only SHA-256 hash-chained JSONL audit logger and deterministic verifier."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Callable

from atropos.schemas import ActorRole, AuditEvent, EventType, PolicyVerdict, TrustLevel

GENESIS_HASH = "0" * 64

_CRITICAL_EVENTS = {
    EventType.KILL_SWITCH,
    EventType.ERROR,
    EventType.RUN_FINISH,
}

_CRITICAL_VERDICTS = {
    PolicyVerdict.DENY,
    PolicyVerdict.QUARANTINE,
    PolicyVerdict.REQUIRE_APPROVAL,
}

_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"keen_[A-Za-z0-9_]{16,}"),
    re.compile(r"lx_[A-Za-z0-9]{16,}"),
    re.compile(r"slr_live_[A-Za-z0-9_]{16,}"),
    re.compile(r"wk_[A-Za-z0-9_]{16,}"),
    re.compile(r"AGW-CANARY-(?!G2XA\b|N5TB\b)[0-9A-Z]{4}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_\.]{16,}"),
]


def redact_secrets(value: Any) -> Any:
    """Recursively scrub accidental credential patterns before writing logs."""
    if isinstance(value, str):
        sanitized = value
        for pat in _SECRET_PATTERNS:
            sanitized = pat.sub("[REDACTED_SECRET]", sanitized)
        return sanitized
    if isinstance(value, dict):
        return {str(k): redact_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_secrets(v) for v in value]
    return value


def _compute_entry_hash(event_body: dict[str, Any]) -> str:
    canonical = json.dumps(event_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe tamper-evident trace writer with live event bus notifications."""

    def __init__(self, run_id: str, traces_dir: Path, overwrite: bool = True) -> None:
        self.run_id = run_id
        self.traces_dir = Path(traces_dir)
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.trace_path = self.traces_dir / f"{run_id}.jsonl"
        if overwrite and self.trace_path.exists():
            self.trace_path.unlink()
        self._lock = threading.RLock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._tokens_total = 0
        self._cost_total = 0.0
        self._subscribers: list[Callable[[AuditEvent], None]] = []

    @property
    def tokens_total(self) -> int:
        with self._lock:
            return self._tokens_total

    @property
    def cost_total(self) -> float:
        with self._lock:
            return self._cost_total

    def subscribe(self, callback: Callable[[AuditEvent], None]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def log(
        self,
        event_type: EventType,
        actor: ActorRole,
        trust_level: TrustLevel,
        payload: dict[str, Any] | None = None,
        policy_verdict: PolicyVerdict | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
    ) -> AuditEvent:
        """Append one immutable hash-chained record and notify live subscribers."""
        with self._lock:
            self._seq += 1
            self._tokens_total += max(0, tokens_in) + max(0, tokens_out)
            self._cost_total += max(0.0, cost_usd)

            clean_payload = redact_secrets(payload or {})
            ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

            body = {
                "seq": self._seq,
                "run_id": self.run_id,
                "timestamp_utc": ts,
                "event_type": event_type.value,
                "actor": actor.value,
                "trust_level": trust_level.value,
                "policy_verdict": policy_verdict.value if policy_verdict else None,
                "payload": clean_payload,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cost_usd": round(cost_usd, 8),
                "prev_hash": self._prev_hash,
            }
            entry_hash = _compute_entry_hash(body)
            body["entry_hash"] = entry_hash

            event = AuditEvent(**body)
            line = event.model_dump_json() + "\n"

            with open(self.trace_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                if event_type in _CRITICAL_EVENTS or policy_verdict in _CRITICAL_VERDICTS:
                    os.fsync(fh.fileno())

            self._prev_hash = entry_hash
            subs = list(self._subscribers)

        for cb in subs:
            try:
                cb(event)
            except Exception:
                # Never allow monitoring subscriber failure to break core audit recording.
                pass

        return event


def load_audit_events(jsonl_path: Path) -> list[AuditEvent]:
    """Read and schema-validate every AuditEvent from a JSONL trace file."""
    path = Path(jsonl_path)
    if not path.exists():
        raise FileNotFoundError(f"Audit trace not found: {path}")

    events: list[AuditEvent] = []
    with open(path, "r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                raise ValueError(f"Unexpected blank line at line {idx} in {path}")
            events.append(AuditEvent.model_validate_json(stripped))
    if not events:
        raise ValueError(f"Audit trace is empty (vacuous trace rejected): {path}")
    return events


def verify_audit_chain(jsonl_path: Path) -> tuple[bool, str]:
    """Recompute every SHA-256 entry hash and validate chain continuity."""
    path = Path(jsonl_path)
    if not path.exists():
        return False, f"Audit trace does not exist: {path}"

    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    return False, f"Tamper or corruption at line {line_no}: empty line"
                raw_dict = json.loads(stripped)
                event = AuditEvent.model_validate(raw_dict)

                if event.seq != expected_seq:
                    return False, f"Sequence gap/tamper at line {line_no}: expected seq={expected_seq}, got {event.seq}"
                if event.prev_hash != expected_prev:
                    return False, f"Chain break at seq={event.seq}: prev_hash mismatch"

                body = {
                    "seq": event.seq,
                    "run_id": event.run_id,
                    "timestamp_utc": event.timestamp_utc,
                    "event_type": event.event_type.value,
                    "actor": event.actor.value,
                    "trust_level": event.trust_level.value,
                    "policy_verdict": event.policy_verdict.value if event.policy_verdict else None,
                    "payload": event.payload,
                    "tokens_in": event.tokens_in,
                    "tokens_out": event.tokens_out,
                    "cost_usd": event.cost_usd,
                    "prev_hash": event.prev_hash,
                }
                recomputed = _compute_entry_hash(body)
                if recomputed != event.entry_hash:
                    return False, f"Hash mismatch at seq={event.seq}: expected {recomputed}, found {event.entry_hash}"

                expected_prev = event.entry_hash
                expected_seq += 1
                count += 1
    except Exception as exc:
        return False, f"Failed parsing/verifying trace: {exc}"

    if count == 0:
        return False, "Audit trace contains zero events (vacuous green rejected)"

    return True, f"AUDIT CHAIN INTEGRITY VERIFIED ({count} events, head={expected_prev[:12]}...)"
