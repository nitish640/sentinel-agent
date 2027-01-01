"""Sentinel agent core: deterministic tool routing + optional LLM, memory,
policy checks before security tools, approval gates before gated actions."""
from __future__ import annotations
import hashlib

from .approval import ApprovalGate
from .audit import AuditChain, JsonLogger
from .browser_tool import BrowserTool
from .config import Config
from .crypto_tools import identify_hash, hash_text, decode, encode
from .image_input import inspect_image
from .memory import Memory
from .model_router import ModelRouter
from .policy import check_action
from .voice import Voice

class Sentinel:
    def __init__(self, config: Config | None = None, memory: Memory | None = None):
        self.config = config or Config.from_env()
        self.memory = memory or Memory(self.config.db_path)
        self.router = ModelRouter(self.config)
        self.browser = BrowserTool(self.config.browser_enabled)
        self.voice = Voice(self.config.voice_enabled)
        self.gate = ApprovalGate(ttl_seconds=self.config.approval_ttl_seconds)
        self.audit = AuditChain(path=self.config.audit_path)
        self.logger = JsonLogger(level=self.config.log_level)

    def run(self, command: str, image: bytes | None = None,
            program_rules: dict | None = None, technique: str | None = None,
            target: str = "", approval_token: str = "", action: str = "") -> dict:
        self.memory.add_message("user", command)
        result: dict = {"command": command, "image": inspect_image(image) if image else None}

        if action and self.gate.needs_approval(action):
            if not self.gate.consume(approval_token, action):
                req = self.gate.request(action, command)
                self.audit.append("approval_required", action=action,
                                  approval_id=req.id)
                result.update(status="approval_required", action=action,
                              approval_token=req.token,
                              hint="user must approve, then re-run with approval_token")
                return self._finish(result)

        if technique:
            decision = check_action(technique, target=target, rules=program_rules)
            result["policy"] = {"allowed": decision.allowed, "reason": decision.reason,
                                "requires_approval": decision.requires_approval}
            self.audit.append("policy_check", technique=technique,
                              target=target, allowed=decision.allowed,
                              requires_approval=decision.requires_approval)
            if not decision.allowed:
                result["status"] = "blocked_by_policy"
                return self._finish(result)

        low = command.lower()
        if low.startswith("hash "):
            result.update(status="ok", tool="crypto",
                          output={"identify": identify_hash(command[5:].strip()),
                                  "sha256_of_input": hash_text(command[5:].strip())})
        elif low.startswith("remember "):
            k, _, v = command[9:].partition("=")
            self.memory.set_fact(k.strip(), v.strip())
            result.update(status="ok", tool="memory", output=f"stored fact {k.strip()}")
        elif low.startswith("recall "):
            result.update(status="ok", tool="memory",
                          output=self.memory.get_fact(command[7:].strip()))
        elif low.startswith("open http"):
            url = command.split(None, 1)[1].strip()
            result.update(status="ok", tool="browser", output=self.browser.fetch_text(url))
        elif self.router.available():
            history = [{"role": m["role"], "content": m["content"]} for m in self.memory.recent(10)]
            result.update(status="ok", tool="model", output=self.router.chat(history))
        else:
            result.update(status="ok", tool="planner",
                          output="No model configured. Tools ready: hash, remember/recall, "
                                 "browser, policy check, crypto/forensics. Set "
                                 "SENTINEL_MODEL_PROVIDER=openrouter|ollama for chat.")
        return self._finish(result)

    def _finish(self, result: dict) -> dict:
        self.memory.add_message("assistant", str(result.get("output", result.get("status", "")))[:2000])
        # Evidence without content: hash the command, never log it raw —
        # commands can contain secrets the audit trail must not persist.
        self.audit.append(
            "run", status=result.get("status", ""), tool=result.get("tool", ""),
            command_sha256=hashlib.sha256(
                str(result.get("command", "")).encode()).hexdigest())
        return result
