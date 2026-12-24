"""Configuration from environment only. Secrets are never hard-coded or logged."""
from __future__ import annotations
import os
from dataclasses import dataclass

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

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            data_dir=os.getenv("SENTINEL_DATA_DIR", "data"),
            db_path=os.getenv("SENTINEL_DB_PATH", "data/sentinel.db"),
            host=os.getenv("SENTINEL_HOST", "127.0.0.1"),
            port=int(os.getenv("SENTINEL_PORT", "8000")),
            provider=os.getenv("SENTINEL_MODEL_PROVIDER", "none").lower(),
            model=os.getenv("SENTINEL_MODEL", ""),
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
            ollama_host=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"),
            api_token=os.getenv("SENTINEL_API_TOKEN", ""),
            browser_enabled=os.getenv("SENTINEL_BROWSER_ENABLED", "0") == "1",
            voice_enabled=os.getenv("SENTINEL_VOICE_ENABLED", "0") == "1",
        )

    def redacted(self) -> dict:
        d = self.__dict__.copy()
        for k in ("openrouter_api_key", "api_token"):
            d[k] = "***set***" if d[k] else ""
        return d
