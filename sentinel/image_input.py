"""Image input: validate + inspect images before sending to a vision model."""
from __future__ import annotations
import struct
from pathlib import Path

def inspect_image(data: bytes) -> dict:
    if data.startswith(b"\x89PNG") and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return {"format": "png", "width": w, "height": h, "size": len(data)}
    if data.startswith(b"\xff\xd8"):
        return {"format": "jpeg", "size": len(data)}
    if data.startswith(b"GIF8") and len(data) >= 10:
        w, h = struct.unpack("<HH", data[6:10])
        return {"format": "gif", "width": w, "height": h, "size": len(data)}
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return {"format": "webp", "size": len(data)}
    raise ValueError("unsupported or invalid image")

def inspect_image_file(path: str) -> dict:
    return inspect_image(Path(path).read_bytes())
