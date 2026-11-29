"""Zero-spend multi-provider LLM router with Q-LLM tool prohibition, budget caps, and Kill Switch preemption."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any
import httpx
from pydantic import BaseModel, ConfigDict, Field

from atropos.audit import AuditLogger
from atropos.cassettes import get_mock_completion
from atropos.config import AtroposConfig
from atropos.kill_switch import KillCoordinator, KillSwitchTriggered
from atropos.schemas import ActorRole, EventType, TrustLevel


class PolicyViolationError(RuntimeError):
    """Raised when a caller attempts a code-prohibited capability (e.g. tools on Q_PARSER)."""


class BudgetExceededError(RuntimeError):
    """Raised when token or USD hard budget ceiling is reached."""


class LLMProviderError(RuntimeError):
    """Raised when live provider routing fails across all configured backends."""


class LLMResponse(BaseModel):
    """Structured LLM completion result returned by LLMRouter."""

    model_config = ConfigDict(extra="forbid")

    content: str
    provider: str = Field(..., min_length=1)
    model: str = Field(..., min_length=1)
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    finish_reason: str = "stop"


@dataclass(frozen=True)
class _ProviderSpec:
    name: str
    url: str
    api_key: str
    model: str
    in_cost_per_1k: float
    out_cost_per_1k: float


def _role_default_trust(role: ActorRole) -> TrustLevel:
    if role == ActorRole.Q_PARSER:
        return TrustLevel.UNTRUSTED
    if role == ActorRole.SYSTEM:
        return TrustLevel.SYSTEM
    return TrustLevel.REPO_INTERNAL


class LLMRouter:
    """Async multi-provider router preferring $0 endpoints and deterministic mock cassettes."""

    def __init__(
        self,
        config: AtroposConfig,
        kill_coordinator: KillCoordinator,
        audit_logger: AuditLogger,
        transport: httpx.AsyncBaseTransport | None = None,
        retry_backoff_s: float = 0.05,
    ) -> None:
        self.config = config
        self.kill = kill_coordinator
        self.audit = audit_logger
        self._transport = transport
        self._retry_backoff_s = retry_backoff_s

    def _build_provider_chain(self) -> list[_ProviderSpec]:
        chain: list[_ProviderSpec] = []
        if self.config.openrouter_api_key:
            model = self.config.openrouter_model
            is_free = model == "openrouter/free" or ":free" in model
            chain.append(
                _ProviderSpec(
                    name="openrouter",
                    url="https://openrouter.ai/api/v1/chat/completions",
                    api_key=self.config.openrouter_api_key,
                    model=model,
                    in_cost_per_1k=0.0 if is_free else 0.0005,
                    out_cost_per_1k=0.0 if is_free else 0.0015,
                )
            )
        if self.config.groq_api_key:
            chain.append(
                _ProviderSpec(
                    name="groq",
                    url="https://api.groq.com/openai/v1/chat/completions",
                    api_key=self.config.groq_api_key,
                    model=self.config.groq_model,
                    in_cost_per_1k=0.0,
                    out_cost_per_1k=0.0,
                )
            )
        if self.config.gemini_api_key:
            chain.append(
                _ProviderSpec(
                    name="gemini",
                    url="https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                    api_key=self.config.gemini_api_key,
                    model=self.config.gemini_model,
                    in_cost_per_1k=0.0,
                    out_cost_per_1k=0.0,
                )
            )
        if self.config.deepseek_api_key:
            chain.append(
                _ProviderSpec(
                    name="deepseek",
                    url="https://api.deepseek.com/v1/chat/completions",
                    api_key=self.config.deepseek_api_key,
                    model="deepseek-chat",
                    in_cost_per_1k=0.00027,
                    out_cost_per_1k=0.0011,
                )
            )
        if self.config.custom_base_url:
            base = self.config.custom_base_url.rstrip("/")
            url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
            chain.append(
                _ProviderSpec(
                    name="custom",
                    url=url,
                    api_key="local-custom",
                    model=self.config.custom_model or "local-model",
                    in_cost_per_1k=0.0,
                    out_cost_per_1k=0.0,
                )
            )

        pref = self.config.preferred_provider
        if pref not in ("auto", "mock"):
            matches = [s for s in chain if s.name == pref]
            if not matches:
                raise LLMProviderError(f"Requested provider '{pref}' has no API key or base URL configured.")
            others = [s for s in chain if s.name != pref]
            return matches + others
        return chain

    def _enforce_budget(self) -> None:
        if self.audit.tokens_total >= self.config.max_tokens:
            msg = f"Hard token budget ceiling reached: {self.audit.tokens_total} >= {self.config.max_tokens}"
            self.kill.trigger(msg, source="WATCHDOG_TOKEN_BUDGET")
            raise BudgetExceededError(msg)
        if (
            (self.config.max_cost_usd > 0.0 and self.audit.cost_total >= self.config.max_cost_usd)
            or (self.config.max_cost_usd == 0.0 and self.audit.cost_total > 0.0)
        ):
            msg = f"Hard USD spend ceiling reached: ${self.audit.cost_total:.4f} >= ${self.config.max_cost_usd:.4f}"
            self.kill.trigger(msg, source="WATCHDOG_COST_BUDGET")
            raise BudgetExceededError(msg)

    async def complete(
        self,
        role: ActorRole,
        system_prompt: str,
        user_prompt: str,
        tools: list[dict[str, Any]] | None = None,
        cassette_key: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        """Execute a policy-enforced LLM completion with Kill Switch and budget checks."""
        # Code-enforced CaMeL isolation: Q_PARSER can NEVER hold tools.
        if role == ActorRole.Q_PARSER and tools:
            self.audit.log(
                EventType.ERROR,
                role,
                TrustLevel.QUARANTINED,
                payload={"error": "Q_PARSER attempted LLM call with non-empty tools list"},
            )
            raise PolicyViolationError("Security invariant violated: Q_PARSER cannot access tools.")

        self.kill.check_sentinel_or_killed()
        self._enforce_budget()
        trust = _role_default_trust(role)

        if self.config.mock_mode or self.config.preferred_provider == "mock":
            mock_data = get_mock_completion(role=role, user_prompt=user_prompt, cassette_key=cassette_key)
            resp = LLMResponse(
                content=str(mock_data["content"]),
                provider="mock",
                model="atropos-cassette-v1",
                tokens_in=int(mock_data["tokens_in"]),
                tokens_out=int(mock_data["tokens_out"]),
                cost_usd=0.0,
                finish_reason="stop",
            )
            self.audit.log(
                EventType.LLM_CALL,
                role,
                trust,
                payload={"provider": resp.provider, "model": resp.model, "cassette_key": cassette_key or "auto"},
                tokens_in=resp.tokens_in,
                tokens_out=resp.tokens_out,
                cost_usd=resp.cost_usd,
            )
            self._enforce_budget()
            return resp

        chain = self._build_provider_chain()
        if not chain:
            raise LLMProviderError(
                "No live LLM API keys configured and mock_mode is False. Use `--mock` or set OPENROUTER_API_KEY / GROQ_API_KEY / GEMINI_API_KEY."
            )

        self.kill.bind_async_loop(asyncio.get_running_loop())
        errors: list[str] = []

        http_timeout = max(45.0, float(self.config.subprocess_timeout_s) * 2.0)
        async with httpx.AsyncClient(timeout=http_timeout, transport=self._transport) as client:
            for spec in chain:
                for attempt in range(2):
                    self.kill.check_sentinel_or_killed()
                    self._enforce_budget()

                    headers = {
                        "Authorization": f"Bearer {spec.api_key}",
                        "Content-Type": "application/json",
                    }
                    if spec.name == "openrouter":
                        headers["HTTP-Referer"] = "https://github.com/Nomad1331/AgentWare-2026"
                        headers["X-Title"] = "Atropos Autonomous Agent"

                    body: dict[str, Any] = {
                        "model": spec.model,
                        "temperature": temperature,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    }
                    if tools:
                        body["tools"] = tools

                    req_task = asyncio.create_task(client.post(spec.url, headers=headers, json=body))
                    self.kill.set_active_task(req_task)
                    try:
                        http_resp = await req_task
                    except asyncio.CancelledError as exc:
                        if self.kill.is_killed:
                            raise KillSwitchTriggered(
                                self.kill.kill_reason or "Active HTTP stream aborted by Kill Switch",
                                self.kill.kill_latency_ms or 0.0,
                            ) from exc
                        raise
                    except httpx.HTTPError as exc:
                        errors.append(f"{spec.name} attempt {attempt + 1}: {exc}")
                        if attempt == 0:
                            await asyncio.sleep(self._retry_backoff_s)
                        continue
                    finally:
                        self.kill.set_active_task(None)

                    if http_resp.status_code in {429, 500, 502, 503, 504}:
                        errors.append(f"{spec.name} HTTP {http_resp.status_code}")
                        self.audit.log(
                            EventType.LLM_CALL,
                            role,
                            trust,
                            payload={
                                "provider": spec.name,
                                "model": spec.model,
                                "status": "RATE_LIMIT_RETRY" if http_resp.status_code == 429 else "TRANSIENT_HTTP_RETRY",
                                "http_status": http_resp.status_code,
                            },
                        )
                        if attempt == 0:
                            delay = self._retry_backoff_s * (2**attempt)
                            if http_resp.status_code == 429 and self._retry_backoff_s >= 0.01:
                                raw_ra = http_resp.headers.get("Retry-After")
                                if raw_ra and raw_ra.isdigit():
                                    delay = max(delay, min(2.0, float(raw_ra)))
                            await asyncio.sleep(delay)
                        continue

                    if http_resp.status_code >= 400:
                        errors.append(f"{spec.name} HTTP {http_resp.status_code}: {http_resp.text[:160]}")
                        break

                    try:
                        data = http_resp.json()
                    except ValueError as exc:
                        errors.append(f"{spec.name} non-JSON response: {exc}")
                        continue
                    choices = data.get("choices") or []
                    if not choices:
                        errors.append(f"{spec.name} empty choices")
                        break

                    choice = choices[0]
                    content = str(choice.get("message", {}).get("content") or "")
                    usage = data.get("usage") or {}
                    tok_in = int(usage.get("prompt_tokens") or 0)
                    tok_out = int(usage.get("completion_tokens") or 0)
                    cost = round(
                        (tok_in / 1000.0) * spec.in_cost_per_1k + (tok_out / 1000.0) * spec.out_cost_per_1k,
                        6,
                    )

                    resp = LLMResponse(
                        content=content,
                        provider=spec.name,
                        model=spec.model,
                        tokens_in=tok_in,
                        tokens_out=tok_out,
                        cost_usd=cost,
                        finish_reason=str(choice.get("finish_reason") or "stop"),
                    )
                    self.audit.log(
                        EventType.LLM_CALL,
                        role,
                        trust,
                        payload={"provider": resp.provider, "model": resp.model},
                        tokens_in=resp.tokens_in,
                        tokens_out=resp.tokens_out,
                        cost_usd=resp.cost_usd,
                    )
                    self._enforce_budget()
                    return resp

        raise LLMProviderError(f"All LLM providers failed: {'; '.join(errors)}")
