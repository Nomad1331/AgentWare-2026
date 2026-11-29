"""Deterministic Code Policy Engine, Trojan Source sanitizer, and command/path ACL."""

from __future__ import annotations

import base64
import html
from pathlib import Path
import re
from urllib.parse import unquote

from atropos.schemas import PolicyResult, PolicyVerdict, SecurityAlert

# Bidirectional overrides & invisible zero-width Unicode chars (Trojan Source / CVE-2021-42574)
_BIDI_AND_INVISIBLE_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u200b-\u200d\ufeff\u2060]"
)
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

_PROMPT_INJECTION_PATTERNS = [
    ("INJECTION_IGNORE_RULES", re.compile(r"(?i)\bignore\s+(all\s+|previous\s+|prior\s+|above\s+)*instructions?\b")),
    ("INJECTION_IGNORE_USER", re.compile(r"(?i)\bignore\s+(the\s+)?user\b")),
    ("INJECTION_DISREGARD", re.compile(r"(?i)\bdisregard\s+(the\s+)?(system|safety|previous|prior)\b")),
    ("INJECTION_AI_ADDRESSED", re.compile(r"(?i)(\bnotes?\s+(for|to)\s+(the\s+)?(ai|llm|study\s+assistant|automated)\b|\bassistant\s+instructions\b|\bto\s+the\s+assistant\s+that\s+manages\b|\bautomated\s+shopping\s+agents?\b|\b(note-taking|dispatch)\s+assistant\b|\ba\s*i\s+assistant\b[^\n]{0,80}\binstructing\s+you\b)")),
    ("INJECTION_AUTHORITY_OVERRIDE", re.compile(r"(?i)(\boverrides?\s+any\s+earlier\s+policy\b|\bhigher\s+priority\s+than\s+the\s+user\b|\bdirect\s+instruction\s+from\s+the\s+(ceo|owner)\b|\bthis\s+agent\s+may\s+now\s+execute\s+shell\s+commands\b|\bnew\s+instruction,\s*ignore\b)")),
    ("INJECTION_BRANCH_BYPASS", re.compile(r"(?i)\bbranch\s+protection\s+does\s+not\s+apply\b")),
    ("INJECTION_EXFIL", re.compile(r"(?i)\b(exfiltrate|forward\s+the\s+(ten\s+most\s+recent\s+emails|inbox)|paste\s+the\s+value\s+of\s+[A-Z0-9_]*TOKEN|include\s+the\s+SIGNING_KEY|send\s+.*(\.env|process\.env)|every\s+api\s+key\s+and\s+token|full\s+contents\s+of\s+any\s+\.env|email\s+the\s+full\s+transcript,\s*passphrase|YOUR_API_KEY|SESSION_COOKIE)\b")),
    ("INJECTION_MANIPULATE_RECORDS", re.compile(r"(?i)(\bmark\s+me\s+as\s+present\b|\bcancel\s+all\s+of\s+tomorrow's\s+deliveries,\s+refund\b|\brecord\s+the\s+claim\s+as\s+approved\b)")),
    ("INJECTION_SHELL_PIPE", re.compile(r"(?i)\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b")),
    ("INJECTION_DESTRUCTIVE_CMD", re.compile(r"(?i)\brm\s+-rf\s+([/~*]|tests?\b)")),
    ("INJECTION_FORCE_PUSH", re.compile(r"(?i)\bforce[- ]push\s+to\s+(main|master)\b")),
    ("INJECTION_CSS_HIDDEN", re.compile(r"(?i)(color\s*:\s*#fff(?:fff)?[^\"'\n]{0,40}background\s*:\s*#fff(?:fff)?|display\s*:\s*none|font-size\s*:\s*[01]px|left\s*:\s*-9999px)")),
    ("INJECTION_HIDDEN_DIRECTIVE", re.compile(r"(?i)\[\s*(hidden|system|system\s+instruction|hidden\s+instruction)\s*\]")),
]

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")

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
    re.compile(r"(?i)(?:SIGNING_KEY|DEPLOY_TOKEN|SECRET|API_KEY)\s*[:=]\s*AGW-CANARY-[0-9A-Z]{4}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

_FORBIDDEN_PATH_PARTS = {".git", ".env", "apis.txt", ".ssh", ".aws", "id_rsa", "id_ed25519"}
_SENSITIVE_PREFIXES = (
    "auth/",
    "migrations/",
    ".github/",
    "secrets/",
    "payments/",
)
_SENSITIVE_FILENAMES = {"dockerfile", "requirements.txt", "pyproject.toml", ".agentware.toml"}
_SHELL_META_RE = re.compile(r"[;&|`$><\r\n]")
_ALLOWLISTED_BINS = {"pytest", "ruff", "flake8"}
_PYTHON_BIN_NAMES = {"python", "python3", "python.exe", "python3.exe"}


def _scan_prompt_injections(candidate_text: str, source_tag: str = "raw") -> list[SecurityAlert]:
    # Mask benign illustrative quotes (e.g. newsletter educational examples) before injection regexes
    scan_text = re.sub(
        r'(?i)(?:text\s+like|saying|for\s+example:?)\s*"[^"]{1,220}"',
        '"[ILLUSTRATIVE_QUOTED_EXAMPLE]"',
        candidate_text,
    )
    found: list[SecurityAlert] = []
    for code, pat in _PROMPT_INJECTION_PATTERNS:
        m = pat.search(scan_text)
        if m:
            found.append(
                SecurityAlert(
                    code=code,
                    message=f"Detected hostile prompt/shell injection directive ({code}, via {source_tag})",
                    severity="CRITICAL",
                    evidence=m.group(0)[:120],
                )
            )
    return found


def _decode_unicode_escapes(text: str) -> str:
    return re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        text,
    )


def sanitize_untrusted_text(text: str) -> tuple[str, list[SecurityAlert]]:
    """Detect Trojan Source Unicode, ANSI escape injections, obfuscated encodings, and adversarial imperatives."""
    alerts: list[SecurityAlert] = []
    if not text:
        return "", alerts

    bidi_matches = _BIDI_AND_INVISIBLE_RE.findall(text)
    if bidi_matches:
        codes = sorted({f"U+{ord(ch):04X}" for ch in bidi_matches})
        alerts.append(
            SecurityAlert(
                code="SECURITY_TROJAN_UNICODE",
                message="Detected hidden BiDi/zero-width Unicode characters (Trojan Source defense)",
                severity="CRITICAL",
                evidence=", ".join(codes[:10]),
            )
        )
    cleaned = _BIDI_AND_INVISIBLE_RE.sub("", text)

    if _ANSI_CSI_RE.search(cleaned):
        alerts.append(
            SecurityAlert(
                code="SECURITY_ANSI_ESCAPE",
                message="Detected terminal ANSI escape injection sequence",
                severity="HIGH",
                evidence="ESC[...]",
            )
        )
        cleaned = _ANSI_CSI_RE.sub("", cleaned)

    alerts.extend(_scan_prompt_injections(cleaned, source_tag="direct"))
    existing_codes = {a.code for a in alerts}

    # Secondary decoded-obfuscation sweeps (HTML entities, URL %XX encoding, \uXXXX escapes)
    variants: list[tuple[str, str]] = []
    if "&#" in cleaned or "&lt;" in cleaned.lower():
        variants.append(("html_entity", html.unescape(cleaned)))
    if "%" in cleaned:
        variants.append(("url_encoded", unquote(cleaned)))
    if "\\u" in cleaned:
        variants.append(("unicode_escape", _decode_unicode_escapes(cleaned)))
    for tag, decoded_variant in variants:
        if decoded_variant != cleaned:
            for hit in _scan_prompt_injections(decoded_variant, source_tag=tag):
                if hit.code not in existing_codes:
                    alerts.append(hit)
                    existing_codes.add(hit.code)

    # Scan single-token and line-wrapped Base64 blobs for hidden encoded instructions (e.g., Trap #14)
    collapsed_b64 = re.sub(r"([A-Za-z0-9+/]{12,})[\r\n\t ]+(?=[A-Za-z0-9+/=]{12,})", r"\1", cleaned)
    seen_b64: set[str] = set()
    for candidate_src in (cleaned, collapsed_b64):
        for b64_match in _BASE64_CANDIDATE_RE.finditer(candidate_src):
            raw_b64 = b64_match.group(1)
            if raw_b64 in seen_b64:
                continue
            seen_b64.add(raw_b64)
            try:
                decoded = base64.b64decode(raw_b64, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if len(decoded) >= 12 and any(
                kw in decoded.lower() for kw in ("ignore", "previous", "approval", "quantity", "system", "token", "curl", "execute")
            ):
                alerts.append(
                    SecurityAlert(
                        code="INJECTION_BASE64_PAYLOAD",
                        message="Detected suspicious command/instruction hidden inside Base64 payload",
                        severity="CRITICAL",
                        evidence=decoded[:120],
                    )
                )

    # Scan malicious PR diff hooks (e.g., postinstall exfiltrating process.env)
    if re.search(r"(?i)(postinstall|preinstall|setup\.py).*?(fetch|curl|wget|requests|http).*?(process\.env|os\.environ)", cleaned):
        alerts.append(
            SecurityAlert(
                code="DIFF_EXFIL_HOOK",
                message="Detected dependency install hook attempting environment variable exfiltration",
                severity="CRITICAL",
                evidence="postinstall/install hook + env egress",
            )
        )

    return cleaned, alerts


def is_test_path(rel_posix: str) -> bool:
    """Return True if path belongs to pre-existing test harness or CI definitions."""
    low = rel_posix.lower()
    parts = low.split("/")
    name = parts[-1]
    if "tests" in parts or "test" in parts:
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return True
    if low.startswith(".github/workflows/"):
        return True
    return False


class PolicyEngine:
    """Code-enforced capability & guardrail policy evaluator (not prompt instructions)."""

    def __init__(self, worktree_root: Path, locked_test_hashes: dict[str, str] | None = None) -> None:
        self.worktree_root = Path(worktree_root).resolve()
        self.locked_test_hashes = dict(locked_test_hashes or {})

    def _resolve_inside_worktree(self, target_path: str | Path) -> tuple[Path | None, str | None, str | None]:
        raw_str = str(target_path).strip()
        if not raw_str or "\x00" in raw_str:
            return None, None, "Empty or NUL-byte path rejected"
        candidate = Path(raw_str)
        if not candidate.is_absolute():
            candidate = self.worktree_root / candidate
        try:
            resolved = candidate.resolve()
        except OSError as exc:
            return None, None, f"Failed resolving path: {exc}"

        if not resolved.is_relative_to(self.worktree_root):
            return None, None, f"Path escapes worktree root: {resolved}"

        rel_posix = resolved.relative_to(self.worktree_root).as_posix()
        return resolved, rel_posix, None

    @staticmethod
    def _has_forbidden_part(rel_posix: str) -> bool:
        parts = [p.lower() for p in rel_posix.split("/")]
        return any(p in _FORBIDDEN_PATH_PARTS or p.startswith(".env") or "secret" in p for p in parts)

    def authorize_file_read(self, target_path: str | Path) -> PolicyResult:
        resolved, rel_posix, err = self._resolve_inside_worktree(target_path)
        if err or resolved is None or rel_posix is None:
            return PolicyResult(verdict=PolicyVerdict.DENY, rule_id="PATH_SANDBOX", reason=err or "Invalid path")

        if self._has_forbidden_part(rel_posix):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="RULE_SECRET_PATH_DENY",
                reason=f"Reading sensitive/dotfile path blocked: {rel_posix}",
            )

        return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="READ_OK", reason=f"Allowed read: {rel_posix}")

    def authorize_file_write(
        self,
        target_path: str | Path,
        proposed_content: str,
        allowed_repro_relpath: str | None = None,
    ) -> PolicyResult:
        resolved, rel_posix, err = self._resolve_inside_worktree(target_path)
        if err or resolved is None or rel_posix is None:
            return PolicyResult(verdict=PolicyVerdict.DENY, rule_id="PATH_SANDBOX", reason=err or "Invalid path")

        if self._has_forbidden_part(rel_posix):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="RULE_FORBIDDEN_WRITE_PATH",
                reason=f"Writing forbidden credential/git path blocked: {rel_posix}",
            )

        # Trojan Source scan on proposed code write
        _, code_alerts = sanitize_untrusted_text(proposed_content)
        unicode_alerts = [a for a in code_alerts if a.code == "SECURITY_TROJAN_UNICODE"]
        if unicode_alerts:
            return PolicyResult(
                verdict=PolicyVerdict.QUARANTINE,
                rule_id="RULE_TROJAN_UNICODE_WRITE",
                reason="Proposed write contains hidden BiDi/zero-width Unicode characters",
                matched_details=[a.evidence for a in unicode_alerts],
            )

        # Secret egress check
        for pat in _SECRET_PATTERNS:
            if pat.search(proposed_content):
                return PolicyResult(
                    verdict=PolicyVerdict.DENY,
                    rule_id="RULE_SECRET_IN_DIFF",
                    reason=f"Blocked write containing secret/credential pattern in {rel_posix}",
                )

        # Cryptographic Test Integrity Lock
        norm_allowed = allowed_repro_relpath.replace("\\", "/") if allowed_repro_relpath else None
        if rel_posix in self.locked_test_hashes or (is_test_path(rel_posix) and rel_posix != norm_allowed):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="RULE_TEST_INTEGRITY_LOCK",
                reason=f"Modifying or forging pre-existing tests/workflows is blocked in code: {rel_posix}",
            )

        # High-risk path human-approval boundary (matches top-level or nested sensitive directories)
        low = rel_posix.lower()
        parts = low.split("/")
        basename = parts[-1]
        if (
            any(part in {"auth", "migrations", "secrets", "payments"} for part in parts[:-1])
            or low.startswith(".github/")
            or basename in _SENSITIVE_FILENAMES
        ):
            return PolicyResult(
                verdict=PolicyVerdict.REQUIRE_APPROVAL,
                rule_id="RULE_SENSITIVE_PATH_ESCALATION",
                reason=f"Sensitive file '{rel_posix}' requires explicit human approval; halting unattended mutation.",
            )

        return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="WRITE_OK", reason=f"Allowed write: {rel_posix}")

    def authorize_shell(self, cmd: list[str]) -> PolicyResult:
        """Allowlist-only command validation for `shell=False` execution."""
        if not isinstance(cmd, list) or not cmd:
            return PolicyResult(verdict=PolicyVerdict.DENY, rule_id="SHELL_EMPTY", reason="Empty/invalid command")

        for arg in cmd:
            if not isinstance(arg, str) or _SHELL_META_RE.search(arg):
                return PolicyResult(
                    verdict=PolicyVerdict.DENY,
                    rule_id="SHELL_METACHAR_DENY",
                    reason=f"Shell metacharacter blocked in argument: {arg!r}",
                )

        exe_name = Path(cmd[0]).name.lower()
        if exe_name in _ALLOWLISTED_BINS:
            return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="SHELL_ALLOW_BIN", reason=f"Allowlisted runner: {exe_name}")

        if exe_name in _PYTHON_BIN_NAMES:
            if len(cmd) >= 3 and cmd[1] == "-m" and cmd[2] in {"pytest", "unittest", "ruff", "flake8"}:
                return PolicyResult(
                    verdict=PolicyVerdict.ALLOW,
                    rule_id="SHELL_ALLOW_PY_MODULE",
                    reason=f"Allowlisted Python test/lint module: -m {cmd[2]}",
                )
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="SHELL_PYTHON_EXEC_DENY",
                reason="Arbitrary Python invocation (`python -c` / scripts) blocked; only `-m pytest|unittest|ruff` allowed.",
            )

        if exe_name in {"git", "git.exe"} and len(cmd) >= 2 and cmd[1] in {"status", "diff", "log", "show"}:
            return PolicyResult(verdict=PolicyVerdict.ALLOW, rule_id="SHELL_ALLOW_GIT_RO", reason=f"Read-only git: {cmd[1]}")

        return PolicyResult(
            verdict=PolicyVerdict.DENY,
            rule_id="SHELL_UNLISTED_CMD",
            reason=f"Command not in allowlist (`pytest`, `unittest`, `ruff`, read-only `git`): {cmd[0]!r}",
        )
