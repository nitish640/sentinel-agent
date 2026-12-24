"""Reverse-engineering inspection for samples the user owns / is authorised
to analyse. Static, read-only: never executes the sample."""
from __future__ import annotations
import hashlib, io, re, struct, zipfile
from pathlib import Path
from .crypto_tools import entropy

MAX_SAMPLE = 20_000_000
MAGIC = [(b"\x7fELF","ELF executable"),(b"MZ","PE executable (Windows)"),
 (b"PK\x03\x04","ZIP / APK / Office"),(b"\x89PNG","PNG image"),(b"\xff\xd8\xff","JPEG image"),
 (b"%PDF","PDF"),(b"\x1f\x8b","gzip"),(b"dex\n","Android DEX"),(b"\xca\xfe\xba\xbe","Java class / Mach-O fat"),
 (b"\xfe\xed\xfa\xce","Mach-O"),(b"\xcf\xfa\xed\xfe","Mach-O 64"),(b"#!","script (shebang)")]

def hex_view(data: bytes, offset: int = 0, length: int = 512) -> str:
    chunk = data[offset:offset+length]; lines = []
    for i in range(0, len(chunk), 16):
        part = chunk[i:i+16]
        hexs = " ".join(f"{b:02x}" for b in part).ljust(47)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
        lines.append(f"{offset+i:08x}  {hexs}  |{text}|")
    return "\n".join(lines)

def extract_strings(data: bytes, min_len: int = 4, limit: int = 300) -> dict:
    ascii_s = [s.decode() for s in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    utf16 = [s.decode("utf-16-le", "replace") for s in
             re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)]
    return {"ascii": ascii_s[:limit], "utf16le": utf16[:limit],
            "ascii_total": len(ascii_s), "utf16le_total": len(utf16)}

def _pe(data: bytes) -> dict:
    out = {"format": "PE"}
    if len(data) < 0x40: return {**out, "error": "truncated DOS header"}
    e_lfanew = struct.unpack_from("<I", data, 0x3c)[0]
    out["pe_offset"] = e_lfanew
    if data[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
        return {**out, "error": "no PE signature (DOS executable?)"}
    coff = e_lfanew + 4
    machine, nsec, tstamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff)
    out.update(machine=hex(machine), sections_count=nsec, timestamp=tstamp,
               characteristics=hex(chars))
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0] if opt+2 <= len(data) else 0
    out["optional_magic"] = {0x10b: "PE32", 0x20b: "PE32+"}.get(magic, hex(magic))
    dd_base = opt + (112 if magic == 0x20b else 96)
    sections = []; sec_off = opt + opt_size
    for i in range(min(nsec, 96)):
        off = sec_off + i*40
        if off+40 > len(data): break
        name = data[off:off+8].split(b"\x00")[0].decode(errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off+8)
        raw = data[raw_ptr:raw_ptr+raw_size] if raw_ptr < len(data) else b""
        sections.append({"name": name, "virtual_size": vsize, "virtual_address": hex(vaddr),
                         "raw_size": raw_size, "entropy": round(entropy(raw),3) if raw else 0})
    out["sections"] = sections
    def rva2off(rva):
        for s in sections:
            va = int(s["virtual_address"],16)
            if va <= rva < va + max(s["virtual_size"], s["raw_size"]):
                # raw_ptr recovered from section table order
                idx = sections.index(s)
                raw_ptr = struct.unpack_from("<I", data, sec_off+idx*40+20)[0]
                return raw_ptr + (rva-va)
        return rva if rva < len(data) else None
    imports = []
    try:
        imp_rva, _ = struct.unpack_from("<II", data, dd_base+8)
        off = rva2off(imp_rva) if imp_rva else None
        while off and off+20 <= len(data):
            oft, _, _, name_rva, _ = struct.unpack_from("<IIIII", data, off)
            if not any((oft, name_rva)): break
            noff = rva2off(name_rva)
            if noff is not None:
                imports.append(data[noff:data.find(b"\x00", noff)].decode(errors="replace"))
            off += 20
            if len(imports) > 100: break
    except Exception as e:
        out["import_error"] = str(e)
    out["imports"] = imports
    return out

def _elf(data: bytes) -> dict:
    out = {"format": "ELF"}
    if len(data) < 64: return {**out, "error": "truncated"}
    cls, endian = data[4], data[5]
    out["class"] = {1:"32-bit",2:"64-bit"}.get(cls, cls)
    out["endianness"] = {1:"little",2:"big"}.get(endian, endian)
    fmt = "<" if endian == 1 else ">"
    etype, machine = struct.unpack_from(fmt+"HH", data, 16)
    out["type"] = {1:"relocatable",2:"executable",3:"shared object/PIE",4:"core"}.get(etype, etype)
    out["machine"] = hex(machine)
    if cls == 2:
        entry, phoff, shoff = struct.unpack_from(fmt+"QQQ", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(fmt+"HHHHHH", data, 52)
    else:
        entry, phoff, shoff = struct.unpack_from(fmt+"III", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(fmt+"HHHHHH", data, 40)
    out.update(entry=hex(entry), program_headers=phnum, sections_count=shnum)
    sections = []
    try:
        def sh(i):
            off = shoff + i*shentsize
            if cls == 2:
                name, typ, flags, addr, offset, size = struct.unpack_from(fmt+"IIQQQQ", data, off)
            else:
                name, typ, flags, addr, offset, size = struct.unpack_from(fmt+"IIIIII", data, off)
            return name, typ, offset, size
        _, _, str_off, str_size = sh(shstrndx) if shstrndx < shnum else (0,0,0,0)
        strtab = data[str_off:str_off+str_size]
        for i in range(min(shnum, 128)):
            name_off, typ, offset, size = sh(i)
            end = strtab.find(b"\x00", name_off)
            name = strtab[name_off:end].decode(errors="replace") if 0 <= name_off < len(strtab) else ""
            raw = data[offset:offset+size] if typ != 8 else b""  # not NOBITS
            sections.append({"name": name, "type": typ, "size": size,
                             "entropy": round(entropy(raw),3) if raw else 0})
    except Exception as e:
        out["section_error"] = str(e)
    out["sections"] = sections
    return out

def _zip(data: bytes, name: str) -> dict:
    out = {"format": "ZIP"}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        return {**out, "error": str(e)}
    infos = zf.infolist()
    names = [i.filename for i in infos]
    out["entries"] = [{"name": i.filename, "size": i.file_size,
                       "compressed": i.compress_size} for i in infos[:200]]
    out["entries_total"] = len(infos)
    if "AndroidManifest.xml" in names or name.lower().endswith(".apk"):
        out["format"] = "APK (Android)"
        out["dex_files"] = [n for n in names if re.match(r"classes\d*\.dex$", n)]
        out["native_libs"] = [n for n in names if n.startswith("lib/") and n.endswith(".so")][:50]
        out["certificates"] = [n for n in names if n.startswith("META-INF/")][:20]
        out["has_resources_arsc"] = "resources.arsc" in names
        try:
            manifest = zf.read("AndroidManifest.xml")
            out["manifest_strings"] = extract_strings(manifest, 3, 80)
        except Exception:
            pass
    return out

def analyze_bytes(data: bytes, name: str = "sample") -> dict:
    if len(data) > MAX_SAMPLE: raise ValueError("sample too large (20 MB max)")
    kind = next((n for m, n in MAGIC if data.startswith(m)), "unknown")
    report = {"name": name, "size": len(data), "type": kind,
              "sha256": hashlib.sha256(data).hexdigest(),
              "md5": hashlib.md5(data).hexdigest(),
              "entropy": round(entropy(data),3),
              "strings": extract_strings(data),
              "hex_preview": hex_view(data, 0, 512),
              "note": "Static inspection only; sample was not executed. "
                      "Analyse only samples you own or are authorised to test."}
    if data.startswith(b"MZ"): report["detail"] = _pe(data)
    elif data.startswith(b"\x7fELF"): report["detail"] = _elf(data)
    elif data.startswith(b"PK\x03\x04"): report["detail"] = _zip(data, name)
    elif data.startswith(b"dex\n"):
        report["detail"] = {"format":"DEX","version":data[4:8].decode(errors="replace")}
    return report

def analyze_file(path: str) -> dict:
    p = Path(path)
    if p.stat().st_size > MAX_SAMPLE: raise ValueError("sample too large (20 MB max)")
    return analyze_bytes(p.read_bytes(), p.name)
