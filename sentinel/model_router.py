"""Model router: OpenRouter or local Ollama. Keys come from env only and are
never logged, stored in memory, or returned."""
from __future__ import annotations
import json, urllib.request, urllib.error
from .config import Config

class ModelRouter:
    def __init__(self, config: Config):
        self.config = config

    def available(self) -> bool:
        if self.config.provider == "openrouter":
            return bool(self.config.openrouter_api_key)
        return self.config.provider == "ollama"

    def chat(self, messages: list[dict], timeout: int = 60) -> str:
        c = self.config
        if c.provider == "openrouter":
            if not c.openrouter_api_key:
                raise RuntimeError("OPENROUTER_API_KEY not set in environment")
            req = urllib.request.Request(
                "https://openrouter.ai/api/v1/chat/completions",
                data=json.dumps({"model": c.model or "openrouter/free", "messages": messages}).encode(),
                headers={"Authorization": f"Bearer {c.openrouter_api_key}",
                         "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())["choices"][0]["message"]["content"]
        if c.provider == "ollama":
            req = urllib.request.Request(
                c.ollama_host.rstrip("/") + "/api/chat",
                data=json.dumps({"model": c.model or "llama3.1", "messages": messages,
                                 "stream": False}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())["message"]["content"]
        raise RuntimeError("no model provider configured; set SENTINEL_MODEL_PROVIDER=openrouter|ollama")
