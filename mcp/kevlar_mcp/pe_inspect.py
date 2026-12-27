"""Pure-Python PE64 static header, section, import, and export inspector."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x020B


def _rva_to_off(data: bytes, sections: list[dict[str, Any]], rva: int) -> int | None:
    if rva < 0:
        return None
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + span:
            off = sec["raw_pointer"] + (rva - va)
            if 0 <= off < len(data):
                return off
    if rva < len(data):
        return rva
    return None


def _read_cstr(data: bytes, off: int, max_len: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("ascii", errors="replace")


def inspect_pe64(path: str | Path) -> dict[str, Any]:
    """Inspect a PE64 driver image without executing it."""
    p = Path(path)
    data = p.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return {"ok": False, "path": str(p), "error": "not_mz"}

    e_lfanew = struct.unpack_from("<i", data, 0x3C)[0]
    if e_lfanew < 0 or e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {"ok": False, "path": str(p), "error": "invalid_pe"}

    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    opt_off = e_lfanew + 24
    if opt_off + 2 > len(data) or opt_off + opt_size > len(data):
        return {"ok": False, "path": str(p), "error": "truncated_optional_header"}

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != PE32_PLUS_MAGIC or opt_size < 0x70:
        return {"ok": False, "path": str(p), "error": "not_pe32_plus", "magic": hex(magic)}

    ep_rva = struct.unpack_from("<I", data, opt_off + 0x10)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 0x18)[0]
    image_size = struct.unpack_from("<I", data, opt_off + 0x38)[0]
    subsystem = struct.unpack_from("<H", data, opt_off + 0x44)[0]
    num_dirs = struct.unpack_from("<I", data, opt_off + 0x6C)[0]

    def get_dir(index: int) -> tuple[int, int]:
        if index >= num_dirs:
            return (0, 0)
        doff = opt_off + 0x70 + index * 8
        if doff + 8 > opt_off + opt_size:
            return (0, 0)
        return struct.unpack_from("<II", data, doff)

    sec_table_off = opt_off + opt_size
    if num_sections > 128 or sec_table_off + num_sections * 40 > len(data):
        return {"ok": False, "path": str(p), "error": "invalid_section_table"}

    sections: list[dict[str, Any]] = []
    for i in range(num_sections):
        soff = sec_table_off + i * 40
        raw_name = data[soff : soff + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, soff + 8)
        chars = struct.unpack_from("<I", data, soff + 36)[0]
        perms = (
            ("R" if chars & IMAGE_SCN_MEM_READ else "-")
            + ("W" if chars & IMAGE_SCN_MEM_WRITE else "-")
            + ("X" if chars & IMAGE_SCN_MEM_EXECUTE else "-")
        )
        sections.append(
            {
                "name": raw_name,
                "virtual_address": va,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "raw_pointer": raw_ptr,
                "characteristics": hex(chars),
                "perms": perms,
            }
        )

    export_rva, export_size = get_dir(0)
    export_count = 0
    if export_rva and export_size:
        eoff = _rva_to_off(data, sections, export_rva)
        if eoff is not None and eoff + 40 <= len(data):
            _, _, _, _, _, _, num_funcs, num_names = struct.unpack_from("<IIHHIIII", data, eoff)
            export_count = max(num_funcs, num_names)

    imports: dict[str, list[str]] = {}
    imp_rva, imp_size = get_dir(1)
    if imp_rva and imp_size:
        ioff = _rva_to_off(data, sections, imp_rva)
        if ioff is not None:
            for idx in range(256):
                desc = ioff + idx * 20
                if desc + 20 > len(data):
                    break
                orig_first, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc)
                if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                    break
                noff = _rva_to_off(data, sections, name_rva)
                dll_name = _read_cstr(data, noff) if noff is not None else "<invalid>"
                thunk_rva = orig_first or first_thunk
                toff = _rva_to_off(data, sections, thunk_rva)
                funcs: list[str] = []
                if toff is not None:
                    for t in range(4096):
                        entry_off = toff + t * 8
                        if entry_off + 8 > len(data):
                            break
                        val = struct.unpack_from("<Q", data, entry_off)[0]
                        if val == 0:
                            break
                        if val & (1 << 63):
                            funcs.append(f"ordinal:{val & 0xFFFF}")
                        else:
                            hint_off = _rva_to_off(data, sections, int(val & 0xFFFFFFFF))
                            if hint_off is not None and hint_off + 2 < len(data):
                                funcs.append(_read_cstr(data, hint_off + 2))
                imports[dll_name] = funcs

    rwx_sections = [s["name"] for s in sections if s["perms"] == "RWX"]
    return {
        "ok": True,
        "path": str(p),
        "file_size": len(data),
        "is_amd64": machine == IMAGE_FILE_MACHINE_AMD64,
        "machine": hex(machine),
        "timestamp": timestamp,
        "characteristics": hex(characteristics),
        "entry_point_rva": hex(ep_rva),
        "image_base": hex(image_base),
        "size_of_image": hex(image_size),
        "subsystem": subsystem,
        "section_count": len(sections),
        "rwx_sections": rwx_sections,
        "sections": [
            {
                "name": s["name"],
                "va": hex(s["virtual_address"]),
                "vsize": hex(s["virtual_size"]),
                "raw_size": hex(s["raw_size"]),
                "perms": s["perms"],
            }
            for s in sections
        ],
        "import_dll_count": len(imports),
        "import_count": sum(len(v) for v in imports.values()),
        "imports": imports,
        "export_count": export_count,
    }
