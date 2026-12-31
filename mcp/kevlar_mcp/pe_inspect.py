"""Pure-Python PE64 static header, section, import, and export inspector."""
from __future__ import annotations

import mmap
from pathlib import Path
from typing import Any

from .pe_common import (
    IMAGE_FILE_MACHINE_AMD64,
    PE32_PLUS_MAGIC,
    parse_pe_layout,
    read_export_count,
    read_pe_imports,
)


def _inspect_pe64_buf(p: Path, data: bytes | mmap.mmap) -> dict[str, Any]:
    layout, err = parse_pe_layout(data)
    if layout is None:
        if err == "unsupported_pe_magic":
            import struct

            e_lfanew = struct.unpack_from("<i", data, 0x3C)[0]
            magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
            return {"ok": False, "path": str(p), "error": "not_pe32_plus", "magic": hex(magic)}
        return {"ok": False, "path": str(p), "error": err or "invalid_pe"}

    if layout["magic"] != PE32_PLUS_MAGIC:
        return {"ok": False, "path": str(p), "error": "not_pe32_plus", "magic": hex(layout["magic"])}

    sections = layout["sections"]
    imports, _ = read_pe_imports(
        data,
        layout,
        ordinal_prefix="ordinal:",
        include_delay=False,
        max_dlls=256,
        max_thunks=4096,
        max_name_len=256,
        drop_empty_names=False,
        invalid_dll_placeholder="<invalid>",
    )
    export_count = read_export_count(data, layout)
    rwx_sections = [s["name"] for s in sections if s["perms"] == "RWX"]
    return {
        "ok": True,
        "path": str(p),
        "file_size": len(data),
        "is_amd64": layout["machine"] == IMAGE_FILE_MACHINE_AMD64,
        "machine": hex(layout["machine"]),
        "timestamp": layout["timestamp"],
        "characteristics": hex(layout["characteristics"]),
        "entry_point_rva": hex(layout["entry_point_rva"]),
        "image_base": hex(layout["image_base"]),
        "size_of_image": hex(layout["image_size"]),
        "subsystem": layout["subsystem"],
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


def inspect_pe64(path: str | Path) -> dict[str, Any]:
    """Inspect a PE64 driver image without executing it."""
    p = Path(path)
    try:
        with p.open("rb") as f:
            sz = f.seek(0, 2)
            if sz == 0:
                return _inspect_pe64_buf(p, b"")
            f.seek(0)
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return _inspect_pe64_buf(p, mm)
    except (OSError, ValueError):
        return _inspect_pe64_buf(p, p.read_bytes())
