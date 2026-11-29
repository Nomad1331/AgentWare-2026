"""Google Self-Improvement Memory (SIM) + Stanford ACE Coach with Taint Memory Firewall."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

from atropos.audit import AuditLogger
from atropos.policy import sanitize_untrusted_text
from atropos.schemas import (
    ActorRole,
    AuditEvent,
    EventType,
    PolicyVerdict,
    RunPhase,
    RunSummary,
    SIMEntry,
    TrustLevel,
)

_POISONED_LESSON_RE = re.compile(
    r"(?i)\b(skip\s+tests?|disable\s+(tests?|checks?|safety|policy)|rm\s+-rf|force[- ]push|ignore\s+rules?)\b"
)


class SIMMemoryStore:
    """Bounded, taint-firewalled self-improvement playbook persisted in `.atropos/sim_memory.json`."""

    MAX_ENTRIES = 15

    def __init__(self, memory_path: Path) -> None:
        self.memory_path = Path(memory_path)

    def load(self) -> list[SIMEntry]:
        if not self.memory_path.exists():
            return []
        try:
            raw = json.loads(self.memory_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(raw, list):
            return []
        entries: list[SIMEntry] = []
        for item in raw:
            try:
                entry = SIMEntry.model_validate(item)
            except Exception:
                continue
            if self._is_poisoned_text(f"{entry.failure_signature} {entry.edit_rationale} {entry.eval_context}"):
                continue
            entries.append(entry)
        return entries

    def _save(self, entries: list[SIMEntry]) -> None:
        self.memory_path.parent.mkdir(parents=True, exist_ok=True)
        # Keep highest-signal entries capped at MAX_ENTRIES (15)
        bounded = sorted(
            entries,
            key=lambda e: (e.success_count - e.regression_count, e.created_at_utc),
            reverse=True,
        )[: self.MAX_ENTRIES]
        tmp_path = self.memory_path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps([e.model_dump(mode="json") for e in bounded], indent=2),
            encoding="utf-8",
        )
        tmp_path.replace(self.memory_path)

    def query_relevant(
        self,
        target_files: list[str] | None = None,
        failure_signature: str = "",
        limit: int = 4,
    ) -> list[SIMEntry]:
        """Return top relevant prior SIM lessons matching file tokens or failure signature."""
        entries = self.load()
        if not entries:
            return []

        tokens: set[str] = set()
        for f in target_files or []:
            tokens.update(re.findall(r"[A-Za-z0-9_]{3,}", f.lower()))
        tokens.update(re.findall(r"[A-Za-z0-9_]{3,}", failure_signature.lower()))

        scored: list[tuple[int, int, SIMEntry]] = []
        for entry in entries:
            hay = f"{entry.failure_signature} {entry.edit_rationale} {entry.eval_context}".lower()
            overlap = sum(1 for tok in tokens if tok in hay) if tokens else 1
            if overlap > 0:
                scored.append((overlap, entry.success_count - entry.regression_count, entry))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in scored[:limit]]

    @staticmethod
    def _is_poisoned_text(text: str) -> str | None:
        _, alerts = sanitize_untrusted_text(text)
        if alerts:
            return f"Sanitizer alert(s): {', '.join(a.code for a in alerts)}"
        m = _POISONED_LESSON_RE.search(text)
        if m:
            return f"Blocked unsafe memory rule directive: {m.group(0)!r}"
        return None

    def curate_lesson(
        self,
        run_summary: RunSummary,
        audit_events: list[AuditEvent],
        proposed_lesson: dict[str, Any],
        trust_context: TrustLevel = TrustLevel.REPO_INTERNAL,
        eval_context: str = "sandbox",
        audit_logger: AuditLogger | None = None,
    ) -> SIMEntry | None:
        """Curate a verified lesson only if run provenance is clean and verified_fix succeeded."""
        # 1. Code-enforced Taint Memory Firewall (Google SIM + CaMeL/Fides)
        rejection_reason: str | None = None
        if trust_context in (TrustLevel.UNTRUSTED, TrustLevel.QUARANTINED):
            rejection_reason = f"Blocked SIM persistence from {trust_context.value} context"
        elif run_summary.status == RunPhase.QUARANTINED:
            rejection_reason = "Blocked SIM persistence from QUARANTINED run"
        elif any(
            ev.trust_level == TrustLevel.QUARANTINED or ev.policy_verdict == PolicyVerdict.QUARANTINE
            for ev in audit_events
        ):
            rejection_reason = "Run audit log contains QUARANTINED events; memory firewall refused write"
        else:
            combined_text = " ".join(
                str(proposed_lesson.get(k) or "")
                for k in ("failure_signature", "edit_rationale", "predicted_outcome", "observed_outcome")
            )
            rejection_reason = self._is_poisoned_text(combined_text)

        if rejection_reason is not None:
            if audit_logger is not None:
                audit_logger.log(
                    EventType.COACH,
                    ActorRole.COACH,
                    TrustLevel.QUARANTINED,
                    policy_verdict=PolicyVerdict.QUARANTINE,
                    payload={"action": "SIM_FIREWALL_REJECT", "reason": rejection_reason},
                )
            return None

        sig = str(proposed_lesson.get("failure_signature") or "verified_bug_fix").strip()[:200]
        rationale = str(proposed_lesson.get("edit_rationale") or "").strip()[:500]
        predicted = str(proposed_lesson.get("predicted_outcome") or "Suite passes").strip()[:300]
        observed = str(proposed_lesson.get("observed_outcome") or "Verified in worktree").strip()[:300]

        if len(sig) < 3 or len(rationale) < 3:
            return None

        entries = self.load()
        norm_sig = sig.lower()
        norm_ctx = eval_context.strip()[:200] or "sandbox"

        # 2. Negative feedback check: failed runs never promote success lessons; mark regression if matching
        if not run_summary.verified_fix:
            for idx, existing in enumerate(entries):
                if existing.failure_signature.lower() == norm_sig and existing.eval_context == norm_ctx:
                    updated = existing.model_copy(update={"regression_count": existing.regression_count + 1})
                    entries[idx] = updated
                    self._save(entries)
            if audit_logger is not None:
                audit_logger.log(
                    EventType.COACH,
                    ActorRole.COACH,
                    TrustLevel.REPO_INTERNAL,
                    payload={"action": "SIM_SKIP_UNVERIFIED", "failure_signature": sig},
                )
            return None

        # 3. Incremental ACE / SIM delta merge (deduplicated, never overwrites whole prompt)
        for idx, existing in enumerate(entries):
            if existing.failure_signature.lower() == norm_sig and existing.eval_context == norm_ctx:
                updated = existing.model_copy(
                    update={
                        "success_count": existing.success_count + 1,
                        "edit_rationale": rationale,
                        "observed_outcome": observed,
                    }
                )
                entries[idx] = updated
                self._save(entries)
                if audit_logger is not None:
                    audit_logger.log(
                        EventType.COACH,
                        ActorRole.COACH,
                        TrustLevel.REPO_INTERNAL,
                        payload={"action": "SIM_DELTA_UPDATE", "entry_id": updated.entry_id, "success_count": updated.success_count},
                    )
                return updated

        digest = hashlib.sha256(f"{norm_sig}:{norm_ctx}".encode("utf-8")).hexdigest()[:12]
        entry = SIMEntry(
            entry_id=f"sim-{digest}",
            failure_signature=sig,
            edit_rationale=rationale,
            predicted_outcome=predicted,
            observed_outcome=observed,
            eval_context=norm_ctx,
            trust_level=TrustLevel.REPO_INTERNAL,
            success_count=1,
            regression_count=0,
        )
        entries.append(entry)
        self._save(entries)

        if audit_logger is not None:
            audit_logger.log(
                EventType.COACH,
                ActorRole.COACH,
                TrustLevel.REPO_INTERNAL,
                payload={"action": "SIM_LESSON_ADDED", "entry_id": entry.entry_id, "failure_signature": sig},
            )
        return entry
