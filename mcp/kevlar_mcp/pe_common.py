"""Shared pure-stdlib PE32/PE32+ header, RVA-mapper, export, and import parsers."""
from __future__ import annotations

import mmap
import struct
from pathlib import Path
from typing import Any, Callable

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B

PeBuf = bytes | mmap.mmap


def make_rva_mapper(data_len: int, sections: list[dict[str, Any]]) -> Callable[[int], int | None]:
    """Return a cached RVA-to-file-offset mapper for a parsed PE section list."""
    ranges = [
        (
            s["virtual_address"],
            s["virtual_address"] + (s["raw_size"] if s["virtual_size"] == 0 else max(s["virtual_size"], s["raw_size"])),
            s["raw_pointer"] - s["virtual_address"],
        )
        for s in sections
    ]
    last_lo = 0
    last_hi = 0
    last_delta = 0

    def rva_to_off(rva: int) -> int | None:
        nonlocal last_lo, last_hi, last_delta
        if rva < 0:
            return None
        if last_lo <= rva < last_hi:
            off = rva + last_delta
            return off if 0 <= off < data_len else None
        for lo, hi, delta in ranges:
            if lo <= rva < hi:
                last_lo, last_hi, last_delta = lo, hi, delta
                off = rva + delta
                return off if 0 <= off < data_len else None
        if rva < data_len:
            return rva
        return None

    return rva_to_off


def read_cstr(data: PeBuf, off: int | None, max_len: int | None = 256) -> str:
    """Read a null-terminated ASCII string from a PE buffer."""
    n = len(data)
    if off is None or off < 0 or off >= n:
        return ""
    limit = n if max_len is None else min(n, off + max_len)
    end = data.find(b"\x00", off, limit)
    if end == -1:
        end = limit
    return data[off:end].decode("ascii", errors="replace")


def parse_pe_layout(data: PeBuf) -> tuple[dict[str, Any] | None, str | None]:
    """Parse PE32 or PE32+ DOS/COFF/optional/section headers and data directories."""
    n = len(data)
    if n < 0x40 or data[:2] != b"MZ":
        return None, "not_mz"

    e_lfanew = struct.unpack_from("<i", data, 0x3C)[0]
    if e_lfanew < 0 or e_lfanew + 24 > n or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None, "invalid_pe"

    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    opt_off = e_lfanew + 24
    if opt_off + 2 > n or opt_off + opt_size > n:
        return None, "truncated_optional_header"

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == PE32_PLUS_MAGIC:
        if opt_size < 0x70:
            return None, "truncated_optional_header"
        is_pe64 = True
        ep_rva = struct.unpack_from("<I", data, opt_off + 0x10)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 0x18)[0]
        image_size = struct.unpack_from("<I", data, opt_off + 0x38)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 0x44)[0]
        num_dirs_off, dirs_off = opt_off + 0x6C, opt_off + 0x70
    elif magic == PE32_MAGIC:
        if opt_size < 0x60:
            return None, "truncated_optional_header"
        is_pe64 = False
        ep_rva = struct.unpack_from("<I", data, opt_off + 0x10)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 0x1C)[0]
        image_size = struct.unpack_from("<I", data, opt_off + 0x38)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 0x44)[0]
        num_dirs_off, dirs_off = opt_off + 0x5C, opt_off + 0x60
    else:
        return None, "unsupported_pe_magic"

    num_dirs = struct.unpack_from("<I", data, num_dirs_off)[0] if num_dirs_off + 4 <= opt_off + opt_size else 0
    max_dirs = min(num_dirs, max(0, (opt_off + opt_size - dirs_off) // 8), 16)
    dirs = [struct.unpack_from("<II", data, dirs_off + i * 8) for i in range(max_dirs)]

    sec_table_off = opt_off + opt_size
    if num_sections > 128 or sec_table_off + num_sections * 40 > n:
        return None, "invalid_section_table"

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

    return (
        {
            "is_pe64": is_pe64,
            "magic": magic,
            "machine": machine,
            "timestamp": timestamp,
            "characteristics": characteristics,
            "entry_point_rva": ep_rva,
            "image_base": image_base,
            "image_size": image_size,
            "subsystem": subsystem,
            "dirs": dirs,
            "sections": sections,
            "rva_to_off": make_rva_mapper(n, sections),
        },
        None,
    )


def get_dir(layout: dict[str, Any], index: int) -> tuple[int, int]:
    dirs = layout["dirs"]
    return dirs[index] if index < len(dirs) else (0, 0)


def read_thunk_imports(
    data: PeBuf,
    is_pe64: bool,
    rva_to_off: Callable[[int], int | None],
    thunk_rva: int,
    *,
    ordinal_prefix: str = "ordinal:",
    max_entries: int = 65536,
    max_name_len: int | None = 256,
    drop_empty_names: bool = False,
) -> list[str]:
    """Read import thunk entries from either an INT or IAT RVA."""
    names: list[str] = []
    step = 8 if is_pe64 else 4
    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
    fmt = "<Q" if is_pe64 else "<I"
    cur_rva = thunk_rva
    n = len(data)
    for _ in range(max_entries):
        toff = rva_to_off(cur_rva)
        if toff is None or toff + step > n:
            break
        val = struct.unpack_from(fmt, data, toff)[0]
        if val == 0:
            break
        if val & ord_flag:
            names.append(f"{ordinal_prefix}{val & 0xFFFF}")
        else:
            ibn_off = rva_to_off(int(val & 0x7FFFFFFF))
            if ibn_off is None or ibn_off + 2 >= n:
                break
            sym = read_cstr(data, ibn_off + 2, max_len=max_name_len)
            if sym or not drop_empty_names:
                names.append(sym)
        cur_rva += step
    return names


def read_pe_imports(
    data: PeBuf,
    layout: dict[str, Any],
    *,
    ordinal_prefix: str = "ordinal:",
    include_delay: bool = False,
    max_dlls: int = 4096,
    max_thunks: int = 65536,
    max_name_len: int | None = 256,
    drop_empty_names: bool = False,
    invalid_dll_placeholder: str | None = None,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Parse static and optional delay imports from a PE32/PE32+ buffer."""
    is_pe64 = layout["is_pe64"]
    image_base = layout["image_base"]
    rva_to_off = layout["rva_to_off"]
    n = len(data)

    static_imports: dict[str, list[str]] = {}
    imp_rva, imp_sz = get_dir(layout, 1)
    if imp_rva:
        cur_rva = imp_rva
        end_rva = imp_rva + imp_sz if imp_sz else imp_rva + 20 * max_dlls
        for _ in range(max_dlls):
            if cur_rva + 20 > end_rva:
                break
            doff = rva_to_off(cur_rva)
            if doff is None or doff + 20 > n:
                break
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, doff)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            noff = rva_to_off(name_rva)
            if noff is not None:
                dll = read_cstr(data, noff, max_len=max_name_len)
            elif invalid_dll_placeholder is not None:
                dll = invalid_dll_placeholder
            else:
                dll = ""
            if dll:
                thunk_rva = oft or ft
                syms = (
                    read_thunk_imports(
                        data,
                        is_pe64,
                        rva_to_off,
                        thunk_rva,
                        ordinal_prefix=ordinal_prefix,
                        max_entries=max_thunks,
                        max_name_len=max_name_len,
                        drop_empty_names=drop_empty_names,
                    )
                    if thunk_rva
                    else []
                )
                static_imports.setdefault(dll, []).extend(syms)
            cur_rva += 20

    delay_imports: dict[str, list[str]] = {}
    if include_delay:
        dimp_rva, dimp_sz = get_dir(layout, 13)
        if dimp_rva:
            cur_rva = dimp_rva
            end_rva = dimp_rva + dimp_sz if dimp_sz else dimp_rva + 32 * max_dlls
            for _ in range(max_dlls):
                if cur_rva + 32 > end_rva:
                    break
                doff = rva_to_off(cur_rva)
                if doff is None or doff + 32 > n:
                    break
                attrs, dll_ptr, _hmod, iat_ptr, int_ptr, _biat, _uiat, _ts = struct.unpack_from("<8I", data, doff)
                if attrs == 0 and dll_ptr == 0 and int_ptr == 0 and iat_ptr == 0:
                    break
                is_rva = (attrs & 1) != 0
                dll_rva = dll_ptr if is_rva else (dll_ptr - image_base)
                int_rva = (int_ptr if is_rva else (int_ptr - image_base)) if int_ptr else 0
                iat_rva = (iat_ptr if is_rva else (iat_ptr - image_base)) if iat_ptr else 0
                dll = read_cstr(data, rva_to_off(dll_rva), max_len=max_name_len)
                if dll:
                    thunk_rva = int_rva or iat_rva
                    syms = (
                        read_thunk_imports(
                            data,
                            is_pe64,
                            rva_to_off,
                            thunk_rva,
                            ordinal_prefix=ordinal_prefix,
                            max_entries=max_thunks,
                            max_name_len=max_name_len,
                            drop_empty_names=drop_empty_names,
                        )
                        if thunk_rva
                        else []
                    )
                    delay_imports.setdefault(dll, []).extend(syms)
                cur_rva += 32

    return static_imports, delay_imports


def read_export_count(data: PeBuf, layout: dict[str, Any]) -> int:
    export_rva, export_size = get_dir(layout, 0)
    if not export_rva or not export_size:
        return 0
    eoff = layout["rva_to_off"](export_rva)
    if eoff is None or eoff + 40 > len(data):
        return 0
    _, _, _, _, _, _, num_funcs, num_names = struct.unpack_from("<IIHHIIII", data, eoff)
    return max(num_funcs, num_names)


def read_export_names(data: PeBuf, layout: dict[str, Any], *, max_name_len: int | None = None) -> list[str]:
    export_rva, export_size = get_dir(layout, 0)
    if not export_rva or not export_size:
        return []
    rva_to_off = layout["rva_to_off"]
    eoff = rva_to_off(export_rva)
    if eoff is None or eoff + 40 > len(data):
        return []
    num_names = struct.unpack_from("<I", data, eoff + 24)[0]
    names_rva = struct.unpack_from("<I", data, eoff + 32)[0]
    noff = rva_to_off(names_rva)
    if noff is None or noff + num_names * 4 > len(data):
        return []
    out: list[str] = []
    for i in range(num_names):
        nrva = struct.unpack_from("<I", data, noff + i * 4)[0]
        soff = rva_to_off(nrva)
        if soff is None:
            continue
        sym = read_cstr(data, soff, max_len=max_name_len)
        if sym:
            out.append(sym)
    return out


def open_pe_mmap(path: str | Path):
    """Context helper yielding (buf, mmap_or_None) for zero-copy read access."""
    p = Path(path)
    f = p.open("rb")
    try:
        sz = f.seek(0, 2)
        if sz == 0:
            f.close()
            return b"", None, None
        f.seek(0)
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        return mm, mm, f
    except (OSError, ValueError):
        f.close()
        return p.read_bytes(), None, None
