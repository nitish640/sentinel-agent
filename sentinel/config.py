"""Configuration from environment only. Secrets are never hard-coded or logged.

``Config.validate()`` fails fast with a readable message instead of a
traceback deep inside the server (bad port, unknown provider, ...).
"""
from __future__ import annotations
import os
from dataclasses import dataclass
from urllib.parse import urlparse

PROVIDERS = ("none", "openrouter", "ollama")
LOG_LEVELS = ("debug", "info", "warning", "error")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ValueError(f"{name} must be a boolean (1/0, true/false), got {raw!r}")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None


@dataclass(frozen=True)
class Config:
    data_dir: str = "data"
    db_path: str = "data/sentinel.db"
    host: str = "127.0.0.1"
    port: int = 8000
    provider: str = "none"          # none | openrouter | ollama
    model: str = ""
    openrouter_api_key: str = ""    # env only
    ollama_host: str = "http://127.0.0.1:11434"
    api_token: str = ""             # env only; if set, HTTP API requires it
    browser_enabled: bool = False
    voice_enabled: bool = False
    log_level: str = "info"
    # HTTP requests/minute per client IP; 0 disables limiting.
    http_rate_limit_per_min: int = 600
    approval_ttl_seconds: int = 900
    # Optional JSONL mirror of the audit hash-chain; "" = in-memory only.
    audit_path: str = ""

    @classmethod
    def from_env(cls) -> "Config":
        config = cls(
            data_dir=os.getenv("SENTINEL_DATA_DIR", "data"),
            db_path=os.getenv("SENTINEL_DB_PATH", "data/sentinel.db"),
            host=os.getenv("SENTINEL_HOST", "127.0.0.1"),
            port=_env_int("SENTINEL_PORT", 8000),
            provider=os.getenv("SENTINEL_MODEL_PROVIDER", "none").strip().lower(),
            model=os.getenv("SENTINEL_MODEL", ""),
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
            ollama_host=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"),
            api_token=os.getenv("SENTINEL_API_TOKEN", ""),
            browser_enabled=_env_bool("SENTINEL_BROWSER_ENABLED"),
            voice_enabled=_env_bool("SENTINEL_VOICE_ENABLED"),
            log_level=os.getenv("SENTINEL_LOG_LEVEL", "info").strip().lower(),
            http_rate_limit_per_min=_env_int("SENTINEL_HTTP_RATE_LIMIT_PER_MIN", 600),
            approval_ttl_seconds=_env_int("SENTINEL_APPROVAL_TTL_SECONDS", 900),
            audit_path=os.getenv("SENTINEL_AUDIT_PATH", ""),
        )
        config.validate()
        return config

    def validate(self) -> "Config":
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(self.port, bool) or not isinstance(self.port, int) \
                or not 1 <= self.port <= 65535:
            raise ValueError(f"port must be an integer 1-65535, got {self.port!r}")
        if self.provider not in PROVIDERS:
            raise ValueError(
                f"provider must be one of {PROVIDERS}, got {self.provider!r}")
        if self.provider == "openrouter" and not self.openrouter_api_key:
            raise ValueError(
                "provider=openrouter requires OPENROUTER_API_KEY in environment")
        parsed = urlparse(self.ollama_host or "")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(
                f"ollama_host must be an http(s) URL, got {self.ollama_host!r}")
        if self.log_level not in LOG_LEVELS:
            raise ValueError(
                f"log_level must be one of {LOG_LEVELS}, got {self.log_level!r}")
        if self.http_rate_limit_per_min < 0:
            raise ValueError("http_rate_limit_per_min must be >= 0 (0 disables)")
        if not 30 <= self.approval_ttl_seconds <= 86400:
            raise ValueError("approval_ttl_seconds must be 30-86400")
        if not self.db_path:
            raise ValueError("db_path must be non-empty (use :memory: for ephemeral)")
        return self

    def warnings(self) -> list[str]:
        """Non-fatal risky-configuration notes (shown by `sentinel config`)."""
        out = []
        if self.host not in ("127.0.0.1", "localhost", "::1") and not self.api_token:
            out.append("binding a non-localhost host without SENTINEL_API_TOKEN: "
                       "anyone who can reach the port controls the agent")
        if self.browser_enabled:
            out.append("browser tool enabled: keep API token set on a VPS")
        return out

    def redacted(self) -> dict:
        d = self.__dict__.copy()
        for k in ("openrouter_api_key", "api_token"):
            d[k] = "***set***" if d[k] else ""
        return d
