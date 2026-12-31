#!/usr/bin/env python3
"""Offline PE64 driver import-gap auditor against KEVLAR provider registrations."""
from __future__ import annotations

import argparse
import functools
import json
import os
import pathlib
import re
import struct
import sys
from typing import Any

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

DEFAULT_SYSTEM_MODULES = (
    ("ntoskrnl.exe", "ntoskrnl.exe"),
    ("FLTMGR.SYS", r"drivers\FLTMGR.SYS"),
    ("hal.dll", "hal.dll"),
    ("cng.sys", r"drivers\cng.sys"),
    ("ci.dll", "ci.dll"),
    ("fwpkclnt.sys", r"drivers\fwpkclnt.sys"),
    ("ndis.sys", r"drivers\ndis.sys"),
    ("netio.sys", r"drivers\netio.sys"),
    ("ksecdd.sys", r"drivers\ksecdd.sys"),
    ("tbs.sys", r"drivers\tbs.sys"),
)

_PROVIDER_RE = re.compile(
    r'(?:Add(?:Func|Data)Impl(?:Raw)?|RegisterFltExport|RegisterWdfExport|RegisterWithPrefixes|Register\w+Export)\s*\(\s*"([^"]+)"'
)
_ASCII_API_RE = re.compile(
    rb"\b((?:Zw|Nt|Ke|Ex|Mm|Io|Ob|Ps|Rtl|Flt|Hal|Se|Cm|Ci|FsRtl|Cc|Po|Wm|Wmi|Etw|"
    rb"Tbs|BCrypt|NCrypt|Fwps|Fwpm|Ndis|Netio|Lpc|Alpc|Dbg|Kd|Tm|Vsl|Whea|Pcw|Kse|"
    rb"Iof|Obf|Wsk|Tdi)[A-Z][A-Za-z0-9_]{3,50})\x00"
)
_UTF16_API_RE = re.compile(rb"(?:[A-Za-z0-9_]\x00){5,50}\x00\x00")


_SAFE_VALUE_RE = re.compile(r"kSafeValueFuncs\s*(?:\[\])?\s*=\s*\{(.*?)\};", re.S)
_QUOTED_RE = re.compile(r'"([^"]+)"')
_SKIP_DIRS = {"build", "x64", "debug", "release", "vcpkg_installed", ".git", "__pycache__", ".mcp_runs"}


def collect_kevlar_providers(kevlar_src: pathlib.Path) -> set[str]:
    """Scan KEVLAR C++ headers/sources for registered function and data provider names."""
    names: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(kevlar_src):
        dirnames[:] = [d for d in dirnames if d.lower() not in _SKIP_DIRS]
        for fname in filenames:
            low = fname.lower()
            if not (low.endswith(".cpp") or low.endswith(".h")):
                continue
            path = pathlib.Path(dirpath) / fname
            text = path.read_text(encoding="utf-8", errors="ignore")
            for match in _PROVIDER_RE.finditer(text):
                raw = match.group(1)
                names.add(raw)
                if "!" in raw:
                    names.add(raw.split("!", 1)[1])
            if fname == "provider.cpp":
                safe_m = _SAFE_VALUE_RE.search(text)
                if safe_m:
                    names.update(_QUOTED_RE.findall(safe_m.group(1)))
    return names


def _parse_pe_layout(data: bytes) -> tuple[bool, int, list[tuple[int, int]], Any] | None:
    """Parse minimal PE32/PE32+ header layout (data directories + RVA-to-file-offset mapper)."""
    n = len(data)
    if n < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<i", data, 0x3C)[0]
    if e_lfanew < 0 or e_lfanew + 24 > n or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    _, num_secs, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    if opt_off + opt_sz > n or opt_sz < 0x60:
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x020B:
        is_pe64 = True
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        num_dirs_off, dirs_off = opt_off + 108, opt_off + 112
    elif magic == 0x010B:
        is_pe64 = False
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        num_dirs_off, dirs_off = opt_off + 92, opt_off + 96
    else:
        return None
    num_dirs = struct.unpack_from("<I", data, num_dirs_off)[0] if num_dirs_off + 4 <= opt_off + opt_sz else 0
    max_dirs = min(num_dirs, max(0, (opt_off + opt_sz - dirs_off) // 8), 16)
    dirs = [struct.unpack_from("<II", data, dirs_off + i * 8) for i in range(max_dirs)]
    sec_off = opt_off + opt_sz
    secs: list[tuple[int, int, int]] = []
    for i in range(num_secs):
        so = sec_off + i * 40
        if so + 40 > n:
            break
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, so + 8)
        span = rsize if vsize == 0 else max(vsize, rsize)
        secs.append((va, va + span, rptr - va))

    def rva2off(rva: int) -> int | None:
        if rva < 0:
            return None
        for lo, hi, delta in secs:
            if lo <= rva < hi:
                off = rva + delta
                return off if 0 <= off < n else None
        return rva if rva < n else None

    return is_pe64, image_base, dirs, rva2off


def _read_cstr_at(data: bytes, off: int | None) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    if end == -1:
        end = len(data)
    return data[off:end].decode("ascii", errors="ignore")


def _read_thunk_imports(data: bytes, is_pe64: bool, rva2off: Any, thunk_rva: int) -> list[str]:
    names: list[str] = []
    step = 8 if is_pe64 else 4
    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
    fmt = "<Q" if is_pe64 else "<I"
    cur_rva = thunk_rva
    seen_limit = 65536
    for _ in range(seen_limit):
        toff = rva2off(cur_rva)
        if toff is None or toff + step > len(data):
            break
        val = struct.unpack_from(fmt, data, toff)[0]
        if val == 0:
            break
        if val & ord_flag:
            names.append(f"#{val & 0xFFFF}")
        else:
            ibn_off = rva2off(val & 0x7FFFFFFF)
            if ibn_off is None or ibn_off + 2 >= len(data):
                break
            sym = _read_cstr_at(data, ibn_off + 2)
            if sym:
                names.append(sym)
        cur_rva += step
    return names


def _read_pe_imports_pure(data: bytes) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Pure-stdlib PE32/PE32+ static & delay import parser matching pefile output."""
    layout = _parse_pe_layout(data)
    if layout is None:
        return {}, {}
    is_pe64, image_base, dirs, rva2off = layout
    static_imports: dict[str, list[str]] = {}
    delay_imports: dict[str, list[str]] = {}

    if len(dirs) > 1 and dirs[1][0]:
        imp_rva, imp_sz = dirs[1]
        cur_rva = imp_rva
        end_rva = imp_rva + imp_sz if imp_sz else imp_rva + 20 * 4096
        while cur_rva + 20 <= end_rva:
            doff = rva2off(cur_rva)
            if doff is None or doff + 20 > len(data):
                break
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, doff)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll = _read_cstr_at(data, rva2off(name_rva))
            if dll:
                thunk_rva = oft or ft
                syms = _read_thunk_imports(data, is_pe64, rva2off, thunk_rva) if thunk_rva else []
                static_imports.setdefault(dll, []).extend(syms)
            cur_rva += 20

    if len(dirs) > 13 and dirs[13][0]:
        dimp_rva, dimp_sz = dirs[13]
        cur_rva = dimp_rva
        end_rva = dimp_rva + dimp_sz if dimp_sz else dimp_rva + 32 * 4096
        while cur_rva + 32 <= end_rva:
            doff = rva2off(cur_rva)
            if doff is None or doff + 32 > len(data):
                break
            attrs, dll_ptr, _hmod, iat_ptr, int_ptr, _biat, _uiat, _ts = struct.unpack_from("<8I", data, doff)
            if attrs == 0 and dll_ptr == 0 and int_ptr == 0 and iat_ptr == 0:
                break
            is_rva = (attrs & 1) != 0
            dll_rva = dll_ptr if is_rva else (dll_ptr - image_base)
            int_rva = (int_ptr if is_rva else (int_ptr - image_base)) if int_ptr else 0
            iat_rva = (iat_ptr if is_rva else (iat_ptr - image_base)) if iat_ptr else 0
            dll = _read_cstr_at(data, rva2off(dll_rva))
            if dll:
                thunk_rva = int_rva or iat_rva
                syms = _read_thunk_imports(data, is_pe64, rva2off, thunk_rva) if thunk_rva else []
                delay_imports.setdefault(dll, []).extend(syms)
            cur_rva += 32

    return static_imports, delay_imports


def _read_pe64_export_names(path: pathlib.Path) -> list[str]:
    """Fast minimal PE64 export-name reader; falls back to pefile on unusual images."""
    try:
        data = path.read_bytes()
        layout = _parse_pe_layout(data)
        if layout is None:
            return []
        is_pe64, _image_base, dirs, rva2off = layout
        if not is_pe64:
            raise ValueError("not pe32+")
        if not dirs or not dirs[0][0] or not dirs[0][1]:
            return []
        eoff = rva2off(dirs[0][0])
        if eoff is None or eoff + 40 > len(data):
            return []
        num_names = struct.unpack_from("<I", data, eoff + 24)[0]
        names_rva = struct.unpack_from("<I", data, eoff + 32)[0]
        noff = rva2off(names_rva)
        if noff is None or noff + num_names * 4 > len(data):
            return []
        out: list[str] = []
        for i in range(num_names):
            nrva = struct.unpack_from("<I", data, noff + i * 4)[0]
            soff = rva2off(nrva)
            if soff is None:
                continue
            sym = _read_cstr_at(data, soff)
            if sym:
                out.append(sym)
        return out
    except Exception:
        if pefile is None:
            return []
        pe = pefile.PE(str(path), fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                return [
                    sym.name.decode("ascii", errors="ignore")
                    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols
                    if sym.name
                ]
        finally:
            pe.close()
        return []


@functools.lru_cache(maxsize=4)
def _load_system_exports_cached(root_str: str) -> tuple[tuple[str, str], ...]:
    root = pathlib.Path(root_str)
    exports: dict[str, str] = {}
    for mod_name, rel_path in DEFAULT_SYSTEM_MODULES:
        candidate = root / rel_path
        if not candidate.is_file():
            continue
        for name in _read_pe64_export_names(candidate):
            if name:
                exports.setdefault(name, mod_name)
    return tuple(exports.items())


def load_system_exports(sys32_dir: pathlib.Path | None = None) -> dict[str, str]:
    """Build export_name -> module_name map from host System32 kernel binaries."""
    root = sys32_dir
    if root is None:
        win_dir = os.environ.get("SystemRoot", r"C:\Windows")
        root = pathlib.Path(win_dir) / "System32"
    return dict(_load_system_exports_cached(str(root)))


def _extract_imports(pe: pefile.PE, attr_name: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    entries = getattr(pe, attr_name, None)
    if not entries:
        return result
    for entry in entries:
        dll = entry.dll.decode("ascii", errors="ignore")
        names = result.setdefault(dll, [])
        for imp in entry.imports:
            if imp.name:
                names.append(imp.name.decode("ascii", errors="ignore"))
            elif imp.ordinal is not None:
                names.append(f"#{imp.ordinal}")
    return result


def audit_driver(
    driver_path: pathlib.Path,
    kevlar_src: pathlib.Path,
    scan_strings: bool = True,
    sys32_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Audit static imports, delay imports, and optional export strings against KEVLAR."""
    providers = collect_kevlar_providers(kevlar_src)
    raw = driver_path.read_bytes()
    try:
        static_imports, delay_imports = _read_pe_imports_pure(raw)
    except Exception:
        if pefile is None:
            raise
        pe = pefile.PE(data=raw, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                ]
            )
            static_imports = _extract_imports(pe, "DIRECTORY_ENTRY_IMPORT")
            delay_imports = _extract_imports(pe, "DIRECTORY_ENTRY_DELAY_IMPORT")
        finally:
            pe.close()

    def _missing_from(import_map: dict[str, list[str]]) -> list[str]:
        gaps: list[str] = []
        for dll, names in sorted(import_map.items()):
            dll_low = dll.lower()
            for name in names:
                if name.startswith("#"):
                    continue
                if name not in providers and f"{dll_low}!{name}" not in providers:
                    gaps.append(f"{dll}!{name}")
        return sorted(set(gaps))

    static_total = sum(len(v) for v in static_imports.values())
    delay_total = sum(len(v) for v in delay_imports.values())
    static_missing = _missing_from(static_imports)
    delay_missing = _missing_from(delay_imports)

    string_hits_total = 0
    string_missing: list[str] = []
    if scan_strings:
        sys_exports = load_system_exports(sys32_dir)
        sys_ascii = {k.encode("ascii", errors="ignore"): k for k in sys_exports}
        sys_utf16 = {k.encode("utf-16le"): k for k in sys_exports}
        found: set[str] = set()
        for m in _ASCII_API_RE.finditer(raw):
            sym = sys_ascii.get(m.group(1))
            if sym is not None:
                found.add(sym)
        for m in _UTF16_API_RE.finditer(raw):
            sym = sys_utf16.get(m.group(0)[:-2])
            if sym is not None:
                found.add(sym)
        string_hits_total = len(found)
        for sym in sorted(found):
            mod = sys_exports[sym]
            if sym not in providers and f"{mod.lower()}!{sym}" not in providers:
                string_missing.append(f"{mod}!{sym}")

    return {
        "driver_path": str(driver_path),
        "kevlar_provider_count": len(providers),
        "static_import_count": static_total,
        "static_missing": static_missing,
        "delay_import_count": delay_total,
        "delay_missing": delay_missing,
        "string_export_matches": string_hits_total,
        "string_missing": string_missing,
    }


def main(argv: list[str] | None = None) -> int:
    default_kevlar_src = pathlib.Path(__file__).resolve().parents[1] / "KEVLAR"
    parser = argparse.ArgumentParser(description="Audit PE64 driver imports against KEVLAR providers.")
    parser.add_argument("driver", type=pathlib.Path, help="Path to target .sys binary.")
    parser.add_argument("--kevlar-src", type=pathlib.Path, default=default_kevlar_src, help="Path to KEVLAR source dir.")
    parser.add_argument("--no-strings", action="store_true", help="Skip ASCII/UTF-16LE export string scan.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    if not args.driver.is_file():
        print(f"Error: driver not found: {args.driver}", file=sys.stderr)
        return 1
    if not args.kevlar_src.is_dir():
        print(f"Error: KEVLAR source dir not found: {args.kevlar_src}", file=sys.stderr)
        return 1

    report = audit_driver(args.driver, args.kevlar_src, scan_strings=not args.no_strings)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Driver: {report['driver_path']}")
    print(f"KEVLAR providers indexed: {report['kevlar_provider_count']}")
    print(f"Static imports: {report['static_import_count']} total, {len(report['static_missing'])} missing")
    for item in report["static_missing"]:
        print(f"  [STATIC-MISS] {item}")
    print(f"Delay imports: {report['delay_import_count']} total, {len(report['delay_missing'])} missing")
    for item in report["delay_missing"]:
        print(f"  [DELAY-MISS]  {item}")
    if not args.no_strings:
        print(f"String export matches: {report['string_export_matches']} total, {len(report['string_missing'])} missing")
        for item in report["string_missing"]:
            print(f"  [STRING-MISS] {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
