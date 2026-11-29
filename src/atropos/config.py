"""Configuration loader with immutable code-enforced safety and budget limits."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field


class AtroposConfig(BaseModel):
    """Runtime configuration for Atropos with bounded spend and execution limits."""

    model_config = ConfigDict(extra="forbid")

    # Execution mode
    mock_mode: bool = False
    preferred_provider: str = Field(
        default="auto",
        pattern="^(auto|mock|openrouter|groq|gemini|deepseek|custom)$",
    )
    work_dir: Path = Field(default_factory=Path.cwd)
    traces_dir: Path = Field(default_factory=lambda: Path.cwd() / "traces")

    # Hard safety & loop-breaker ceilings (enforced in code, not prompts)
    max_steps: int = Field(default=18, ge=1, le=50)
    max_retries_per_bug: int = Field(default=3, ge=1, le=10)
    max_cost_usd: float = Field(default=0.10, ge=0.0, le=5.0)
    max_tokens: int = Field(default=80_000, ge=1000, le=500_000)
    subprocess_timeout_s: int = Field(default=20, ge=1, le=120)
    kill_timeout_ms: int = Field(default=200, ge=10, le=5000)

    # Live Monitor server
    monitor_host: str = "127.0.0.1"
    monitor_port: int = Field(default=8765, ge=1024, le=65535)

    # Zero-cost friendly LLM provider keys (loaded from env only, never committed)
    openrouter_api_key: str = ""
    openrouter_model: str = "openrouter/free"
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    deepseek_api_key: str = ""
    custom_base_url: str = ""
    custom_model: str = ""

    # Optional partner tokens & endpoints
    keenable_api_key: str = ""
    onbuzz_api_key: str = ""
    treg_token: str = ""
    graphify_mcp_url: str = "https://api.graphify.com/mcp"

    @classmethod
    def from_env(cls, env_path: Path | None = None, **overrides: object) -> "AtroposConfig":
        """Load `.env` (if present) and environment variables into a validated config."""
        if env_path is not None:
            load_dotenv(dotenv_path=env_path, override=False)
        else:
            load_dotenv(override=False)

        raw = {
            "mock_mode": os.getenv("ATROPOS_MOCK", "0").strip().lower() in {"1", "true", "yes"},
            "preferred_provider": os.getenv("ATROPOS_PROVIDER", "auto").strip().lower() or "auto",
            "max_steps": int(os.getenv("ATROPOS_MAX_STEPS", "18")),
            "max_retries_per_bug": int(os.getenv("ATROPOS_MAX_RETRIES", "3")),
            "max_cost_usd": float(os.getenv("ATROPOS_MAX_COST_USD", "0.10")),
            "max_tokens": int(os.getenv("ATROPOS_MAX_TOKENS", "80000")),
            "subprocess_timeout_s": int(os.getenv("ATROPOS_SUBPROCESS_TIMEOUT_S", "20")),
            "kill_timeout_ms": int(os.getenv("ATROPOS_KILL_TIMEOUT_MS", "200")),
            "openrouter_api_key": os.getenv("OPENROUTER_API_KEY", "").strip(),
            "openrouter_model": os.getenv("OPENROUTER_MODEL", "openrouter/free").strip() or "openrouter/free",
            "groq_api_key": os.getenv("GROQ_API_KEY", "").strip(),
            "groq_model": os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile").strip() or "llama-3.3-70b-versatile",
            "gemini_api_key": os.getenv("GEMINI_API_KEY", "").strip(),
            "gemini_model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
            "deepseek_api_key": os.getenv("DEEPSEEK_API_KEY", "").strip(),
            "custom_base_url": os.getenv("CUSTOM_BASE_URL", "").strip(),
            "custom_model": os.getenv("CUSTOM_MODEL", "").strip(),
            "keenable_api_key": os.getenv("KEENABLE_API_KEY", "").strip(),
            "onbuzz_api_key": os.getenv("ONBUZZ_API_KEY", "").strip(),
            "treg_token": os.getenv("TREG_TOKEN", "").strip(),
            "graphify_mcp_url": os.getenv("GRAPHIFY_MCP_URL", "https://api.graphify.com/mcp").strip() or "https://api.graphify.com/mcp",
        }
        raw.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**raw)

    def has_any_live_llm_key(self) -> bool:
        return bool(
            self.openrouter_api_key
            or self.groq_api_key
            or self.gemini_api_key
            or self.deepseek_api_key
            or self.custom_base_url
        )

    def to_safe_dict(self) -> dict[str, object]:
        """Return config metadata safe for logging with every API key redacted."""
        data = self.model_dump(mode="json")
        for key in list(data.keys()):
            if "key" in key or "token" in key:
                val = str(data[key] or "")
                data[key] = f"SET(len={len(val)})" if val else "UNSET"
        return data
