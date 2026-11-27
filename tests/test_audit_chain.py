"""Unit and KNOWN-BAD-RED tests for Brick 03 (SHA-256 hash-chained audit trail)."""

from pathlib import Path
from atropos.audit import AuditLogger, load_audit_events, verify_audit_chain
from atropos.schemas import ActorRole, EventType, PolicyVerdict, TrustLevel


def test_pass_audit_chain_and_secret_redaction(tmp_path: Path) -> None:
    logger = AuditLogger(run_id="run_test_01", traces_dir=tmp_path)
    logger.log(
        EventType.RUN_START,
        ActorRole.SYSTEM,
        TrustLevel.SYSTEM,
        payload={"msg": "starting"},
    )
    logger.log(
        EventType.POLICY_CHECK,
        ActorRole.POLICY_ENGINE,
        TrustLevel.UNTRUSTED,
        policy_verdict=PolicyVerdict.DENY,
        payload={"leaked": "sk-testplaceholder1234567890abcd", "keen": "keen_test_placeholder_0000000000"},
        tokens_in=120,
        tokens_out=30,
        cost_usd=0.0,
    )
    logger.log(
        EventType.RUN_FINISH,
        ActorRole.SYSTEM,
        TrustLevel.SYSTEM,
        payload={"done": True},
    )

    ok, msg = verify_audit_chain(logger.trace_path)
    assert ok is True, msg
    events = load_audit_events(logger.trace_path)
    assert len(events) == 3
    assert logger.tokens_total == 150
    raw = logger.trace_path.read_text(encoding="utf-8")
    assert "sk-testplaceholder" not in raw
    assert "keen_test_placeholder" not in raw
    assert "[REDACTED_SECRET]" in raw


def test_known_bad_red_detects_single_character_mutation(tmp_path: Path) -> None:
    logger = AuditLogger(run_id="run_tamper_01", traces_dir=tmp_path)
    logger.log(EventType.RUN_START, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload={"step": 1})
    logger.log(EventType.TOOL_EXEC, ActorRole.GENERATOR, TrustLevel.REPO_INTERNAL, payload={"action": "read"})
    logger.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload={"status": "ok"})

    lines = logger.trace_path.read_text(encoding="utf-8").splitlines(keepends=True)
    # Tamper 1 word in line 2 without updating hashes
    lines[1] = lines[1].replace('"read"', '"rmrf"')
    logger.trace_path.write_text("".join(lines), encoding="utf-8")

    ok, msg = verify_audit_chain(logger.trace_path)
    assert ok is False
    assert "Hash mismatch" in msg


def test_known_bad_red_detects_deleted_middle_line_and_empty_trace(tmp_path: Path) -> None:
    logger = AuditLogger(run_id="run_tamper_02", traces_dir=tmp_path)
    logger.log(EventType.RUN_START, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload={"s": 1})
    logger.log(EventType.TOOL_EXEC, ActorRole.GENERATOR, TrustLevel.REPO_INTERNAL, payload={"s": 2})
    logger.log(EventType.RUN_FINISH, ActorRole.SYSTEM, TrustLevel.SYSTEM, payload={"s": 3})

    lines = logger.trace_path.read_text(encoding="utf-8").splitlines(keepends=True)
    # Delete middle line
    logger.trace_path.write_text(lines[0] + lines[2], encoding="utf-8")
    ok, msg = verify_audit_chain(logger.trace_path)
    assert ok is False

    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("", encoding="utf-8")
    ok_empty, msg_empty = verify_audit_chain(empty_file)
    assert ok_empty is False
    assert "zero events" in msg_empty.lower()
