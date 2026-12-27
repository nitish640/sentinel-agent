"""Crypto / encoding helpers. Decryption only with a key the user supplies;
no password cracking of other people's credentials."""
from __future__ import annotations
import base64, codecs, hashlib, hmac, json, math, urllib.parse
from collections import Counter

def identify_hash(s: str) -> str:
    s = s.strip()
    if s.startswith("$2"): return "bcrypt"
    if s.startswith("$argon2"): return "argon2"
    if all(c in "0123456789abcdefABCDEF" for c in s):
        return {32: "MD5", 40: "SHA1", 56: "SHA224", 64: "SHA256",
                96: "SHA384", 128: "SHA512"}.get(len(s), "unknown hex")
    return "not a hex hash"

def hash_text(text: str, algo: str = "sha256") -> str:
    return hashlib.new(algo, text.encode()).hexdigest()

def hmac_text(text: str, key: str, algo: str = "sha256") -> str:
    return hmac.new(key.encode(), text.encode(), algo).hexdigest()

def encode(text: str, scheme: str) -> str:
    b = text.encode()
    out = {"base64": base64.b64encode(b).decode(), "base32": base64.b32encode(b).decode(),
           "hex": b.hex(), "url": urllib.parse.quote(text), "rot13": codecs.encode(text, "rot13")}
    if scheme not in out: raise ValueError(f"unknown scheme {scheme}")
    return out[scheme]

def decode(text: str, scheme: str) -> str:
    if scheme == "base64": return base64.b64decode(text, validate=True).decode(errors="replace")
    if scheme == "base32": return base64.b32decode(text).decode(errors="replace")
    if scheme == "hex": return bytes.fromhex(text).decode(errors="replace")
    if scheme == "url": return urllib.parse.unquote(text)
    if scheme == "rot13": return codecs.decode(text, "rot13")
    raise ValueError(f"unknown scheme {scheme}")

def xor_crypt(data: bytes, key: bytes) -> bytes:
    if not key: raise ValueError("key required")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def jwt_decode(token: str) -> dict:
    """Decode header/payload WITHOUT verification; result is untrusted."""
    parts = token.strip().split(".")
    if len(parts) != 3: raise ValueError("not a JWT")
    def part(p):
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    return {"header": part(parts[0]), "payload": part(parts[1]),
            "verified": False, "warning": "signature not verified"}

def entropy(data: bytes) -> float:
    if not data: return 0.0
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in Counter(data).values())
