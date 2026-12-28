#!/usr/bin/env python3
"""Offline PE64 driver import-gap auditor against KEVLAR provider registrations."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
from typing import Any

import pefile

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


def collect_kevlar_providers(kevlar_src: pathlib.Path) -> set[str]:
    """Scan KEVLAR C++ headers/sources for registered function and data provider names."""
    names: set[str] = set()
    for path in kevlar_src.rglob("*"):
        if path.suffix.lower() not in (".cpp", ".h"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in _PROVIDER_RE.finditer(text):
            raw = match.group(1)
            names.add(raw)
            if "!" in raw:
                names.add(raw.split("!", 1)[1])
        if path.name == "provider.cpp":
            safe_m = re.search(r"kSafeValueFuncs\[\]\s*=\s*\{(.*?)\};", text, re.S)
            if safe_m:
                names.update(re.findall(r'"([^"]+)"', safe_m.group(1)))
    return names


def load_system_exports(sys32_dir: pathlib.Path | None = None) -> dict[str, str]:
    """Build export_name -> module_name map from host System32 kernel binaries."""
    root = sys32_dir
    if root is None:
        win_dir = os.environ.get("SystemRoot", r"C:\Windows")
        root = pathlib.Path(win_dir) / "System32"
    exports: dict[str, str] = {}
    for mod_name, rel_path in DEFAULT_SYSTEM_MODULES:
        candidate = root / rel_path
        if not candidate.is_file():
            continue
        pe = pefile.PE(str(candidate), fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym.name:
                        exports.setdefault(sym.name.decode("ascii", errors="ignore"), mod_name)
        finally:
            pe.close()
    return exports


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
    pe = pefile.PE(data=raw, fast_load=False)
    try:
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
        found: set[str] = set()
        for m in _ASCII_API_RE.finditer(raw):
            sym = m.group(1).decode("ascii", errors="ignore")
            if sym in sys_exports:
                found.add(sym)
        for m in _UTF16_API_RE.finditer(raw):
            try:
                sym = m.group(0)[:-2].decode("utf-16le")
            except UnicodeDecodeError:
                continue
            if sym in sys_exports:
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
