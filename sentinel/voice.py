"""Voice input/output interfaces. Optional deps, lazy import; text always works."""
from __future__ import annotations

class Voice:
    def __init__(self, enabled: bool = False):
        self.enabled = enabled

    def transcribe(self, audio_path: str) -> dict:
        if not self.enabled:
            return {"status": "disabled", "hint": "set SENTINEL_VOICE_ENABLED=1"}
        try:
            from faster_whisper import WhisperModel
        except ImportError:
            return {"status": "unavailable", "hint": "pip install faster-whisper"}
        model = WhisperModel("base")
        segments, _ = model.transcribe(audio_path)
        return {"status": "ok", "text": " ".join(s.text for s in segments).strip()}

    def speak(self, text: str) -> dict:
        if not self.enabled:
            return {"status": "disabled", "text": text}
        try:
            import pyttsx3
        except ImportError:
            return {"status": "unavailable", "hint": "pip install pyttsx3", "text": text}
        engine = pyttsx3.init(); engine.say(text); engine.runAndWait()
        return {"status": "ok", "text": text}
