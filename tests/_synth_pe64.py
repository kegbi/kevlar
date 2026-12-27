#!/usr/bin/env python3
"""Minimal position-independent x64 PE64 .sys builder for KEVLAR integration tests."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import unittest
from pathlib import Path

KEVLAR_ROOT = Path(__file__).resolve().parents[1]

RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = 0, 1, 2, 3, 4, 5, 6, 7
R8, R9, R10, R11, R12, R13, R14, R15 = 8, 9, 10, 11, 12, 13, 14, 15


def find_kevlar_exe() -> Path | None:
    env_exe = os.environ.get("KEVLAR_EXE")
    if env_exe:
        cand = Path(env_exe)
        if cand.is_file():
            return cand
    candidates = (
        KEVLAR_ROOT / "x64" / "Release" / "KEVLAR.exe",
        KEVLAR_ROOT / "build" / "Release" / "KEVLAR.exe",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class Asm64:
    """Position-independent x64 machine-code emitter for synthetic .sys images."""

    def __init__(self, base_rva: int = 0x1000) -> None:
        self.base_rva = base_rva
        self.buf = bytearray()
        self._fixups: list[tuple[int, str, str]] = []
        self.labels: dict[str, int] = {}

    @property
    def rva(self) -> int:
        return self.base_rva + len(self.buf)

    def label(self, name: str) -> int:
        cur = self.rva
        self.labels[name] = cur
        return cur

    def emit(self, raw: bytes | bytearray) -> None:
        self.buf.extend(raw)

    def push_reg(self, reg: int) -> None:
        self.emit(bytes([0x41, 0x50 + (reg - 8)]) if reg >= 8 else bytes([0x50 + reg]))

    def pop_reg(self, reg: int) -> None:
        self.emit(bytes([0x41, 0x58 + (reg - 8)]) if reg >= 8 else bytes([0x58 + reg]))

    def sub_rsp(self, imm: int) -> None:
        self.emit(bytes([0x48, 0x83, 0xEC, imm]) if imm < 0x80 else b"\x48\x81\xEC" + struct.pack("<I", imm))

    def add_rsp(self, imm: int) -> None:
        self.emit(bytes([0x48, 0x83, 0xC4, imm]) if imm < 0x80 else b"\x48\x81\xC4" + struct.pack("<I", imm))

    def ret(self) -> None:
        self.emit(b"\xC3")

    def xor_reg_reg(self, reg: int) -> None:
        rex = 0x48 | (0x05 if reg >= 8 else 0x00)
        r = reg & 7
        self.emit(bytes([rex, 0x31, 0xC0 | (r << 3) | r]))

    def mov_reg_imm64(self, reg: int, val: int) -> None:
        rex = 0x48 | (0x01 if reg >= 8 else 0x00)
        self.emit(bytes([rex, 0xB8 + (reg & 7)]) + struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    def mov_reg_reg(self, dst: int, src: int) -> None:
        rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if dst >= 8 else 0)
        self.emit(bytes([rex, 0x89, 0xC0 | ((src & 7) << 3) | (dst & 7)]))

    def lea_reg_rva(self, reg: int, target_rva: int) -> None:
        rex = 0x48 | (0x04 if reg >= 8 else 0)
        disp = target_rva - (self.rva + 7)
        self.emit(bytes([rex, 0x8D, ((reg & 7) << 3) | 0x05]) + struct.pack("<i", disp))

    def lea_reg_label(self, reg: int, label_name: str) -> None:
        rex = 0x48 | (0x04 if reg >= 8 else 0)
        self.emit(bytes([rex, 0x8D, ((reg & 7) << 3) | 0x05]))
        self._fixups.append((len(self.buf), label_name, "rel32"))
        self.emit(b"\x00\x00\x00\x00")

    def mov_rva64_rax(self, target_rva: int) -> None:
        self.emit(b"\x48\x89\x05" + struct.pack("<i", target_rva - (self.rva + 7)))

    def mov_rax_rva64(self, target_rva: int) -> None:
        self.emit(b"\x48\x8B\x05" + struct.pack("<i", target_rva - (self.rva + 7)))

    def mov_rsp_off_reg(self, disp: int, src: int) -> None:
        rex = 0x48 | (0x04 if src >= 8 else 0)
        if disp < 0x80:
            self.emit(bytes([rex, 0x89, 0x44 | ((src & 7) << 3), 0x24, disp]))
        else:
            self.emit(bytes([rex, 0x89, 0x84 | ((src & 7) << 3), 0x24]) + struct.pack("<I", disp))

    def call_iat(self, iat_slot_rva: int) -> None:
        self.emit(b"\xFF\x15" + struct.pack("<i", iat_slot_rva - (self.rva + 6)))

    def call_rax(self) -> None:
        self.emit(b"\xFF\xD0")

    def cmp_rax_reg(self, other: int) -> None:
        rex = 0x48 | (0x04 if other >= 8 else 0)
        self.emit(bytes([rex, 0x39, 0xC0 | ((other & 7) << 3)]))

    def cmp_eax_imm32(self, imm: int) -> None:
        self.emit(b"\x3D" + struct.pack("<I", imm & 0xFFFFFFFF))

    def test_rax_rax(self) -> None:
        self.emit(b"\x48\x85\xC0")

    def test_al_al(self) -> None:
        self.emit(b"\x84\xC0")

    def jmp_label(self, label_name: str) -> None:
        self.emit(b"\xE9")
        self._fixups.append((len(self.buf), label_name, "rel32"))
        self.emit(b"\x00\x00\x00\x00")

    def jcc_label(self, opcode2: int, label_name: str) -> None:
        self.emit(bytes([0x0F, opcode2]))
        self._fixups.append((len(self.buf), label_name, "rel32"))
        self.emit(b"\x00\x00\x00\x00")

    def jz(self, label_name: str) -> None:
        self.jcc_label(0x84, label_name)

    def jnz(self, label_name: str) -> None:
        self.jcc_label(0x85, label_name)

    def jb(self, label_name: str) -> None:
        self.jcc_label(0x82, label_name)

    def jae(self, label_name: str) -> None:
        self.jcc_label(0x83, label_name)

    def ja(self, label_name: str) -> None:
        self.jcc_label(0x87, label_name)

    def fail_if_zero(self, step: int, epilog_label: str) -> None:
        ok = f"_ok_nz_{step}_{len(self.buf)}"
        self.test_rax_rax()
        self.jnz(ok)
        self.mov_reg_imm64(RAX, 0xC0000F00 + step)
        self.jmp_label(epilog_label)
        self.label(ok)

    def fail_if_nonzero_eax(self, step: int, epilog_label: str) -> None:
        ok = f"_ok_ez_{step}_{len(self.buf)}"
        self.emit(b"\x85\xC0")
        self.jz(ok)
        self.mov_reg_imm64(RAX, 0xC0000F00 + step)
        self.jmp_label(epilog_label)
        self.label(ok)

    def finalize(self) -> bytes:
        for off, name, kind in self._fixups:
            target_rva = self.labels[name]
            if kind == "rel32":
                struct.pack_into("<i", self.buf, off, target_rva - (self.base_rva + off + 4))
        return bytes(self.buf)


def build_synthetic_sys(
    imports: list[str],
    code_builder,
    data_blob: bytes = b"",
    unwind_builder=None,
) -> bytes:
    """Build a valid PE32+ x64 native .sys binary with .text, .rdata/.idata, .data, and .pdata."""
    rdata = bytearray(0x1000)
    assert len(imports) <= 63, f"build_synthetic_sys supports up to 63 imports (got {len(imports)})"
    dll_name_off, ilt_off, iat_off, hint_off = 0x030, 0x050, 0x250, 0x450
    rdata[dll_name_off : dll_name_off + 13] = b"ntoskrnl.exe\x00"
    iat_rvas: dict[str, int] = {}

    cur_hint = hint_off
    for idx, fn in enumerate(imports):
        fn_bytes = fn.encode("ascii") + b"\x00"
        struct.pack_into("<H", rdata, cur_hint, 0)
        rdata[cur_hint + 2 : cur_hint + 2 + len(fn_bytes)] = fn_bytes
        hint_rva = 0x2000 + cur_hint
        struct.pack_into("<Q", rdata, ilt_off + idx * 8, hint_rva)
        struct.pack_into("<Q", rdata, iat_off + idx * 8, hint_rva)
        iat_rvas[fn] = 0x2000 + iat_off + idx * 8
        cur_hint += 2 + len(fn_bytes)
        if cur_hint & 1:
            cur_hint += 1

    struct.pack_into("<IIIII", rdata, 0, 0x2000 + ilt_off, 0, 0, 0x2000 + dll_name_off, 0x2000 + iat_off)

    asm = Asm64(base_rva=0x1000)
    entry_rva = code_builder(asm, iat_rvas) or 0x1000
    text_bytes = asm.finalize()
    assert len(text_bytes) <= 0x1000

    pdata = bytearray(0x1000)
    pdata_size = 0
    if unwind_builder is not None:
        unwind_off = 0xC00
        assert cur_hint <= unwind_off, f"import hints overflowed into unwind_off ({cur_hint:#x})"
        unw_bytes, pdata_entries = unwind_builder(asm, iat_rvas, 0x2000 + unwind_off)
        rdata[unwind_off : unwind_off + len(unw_bytes)] = unw_bytes
        for p_idx, (begin_rva, end_rva, unw_rva) in enumerate(pdata_entries):
            struct.pack_into("<III", pdata, p_idx * 12, begin_rva, end_rva, unw_rva)
        pdata_size = len(pdata_entries) * 12

    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, pe_off + 4, 0x8664, 4, 0, 0, 0, 0xF0, 0x0022)

    opt = pe_off + 24
    struct.pack_into("<HBBIIIII", headers, opt + 0, 0x020B, 14, 0, 0x1000, 0x3000, 0, entry_rva, 0x1000)
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII",
        headers,
        opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, 0x5000, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16,
    )

    dd = opt + 112
    struct.pack_into("<II", headers, dd + 1 * 8, 0x2000, 40)
    if pdata_size > 0:
        struct.pack_into("<II", headers, dd + 3 * 8, 0x4000, pdata_size)
    struct.pack_into("<II", headers, dd + 12 * 8, 0x2000 + iat_off, (len(imports) + 1) * 8)

    sec_off = opt + 0xF0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x0400, 0x60000020),
        (b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x1400, 0x40000040),
        (b".data\x00\x00\x00", 0x1000, 0x3000, 0x1000, 0x2400, 0xC0000040),
        (b".pdata\x00\x00", 0x1000, 0x4000, 0x1000, 0x3400, 0x40000040),
    ]
    for idx, (name, vsize, rva, rsize, rptr, chars) in enumerate(secs):
        off = sec_off + idx * 40
        headers[off : off + 8] = name
        struct.pack_into("<IIIIIIHHI", headers, off + 8, vsize, rva, rsize, rptr, 0, 0, 0, 0, chars)

    return bytes(headers) + text_bytes.ljust(0x1000, b"\xCC") + bytes(rdata) + data_blob.ljust(0x1000, b"\x00") + bytes(pdata)


class KevlarTestBase(unittest.TestCase):
    kevlar_exe: Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.kevlar_exe = find_kevlar_exe()
        if cls.kevlar_exe is None:
            raise unittest.SkipTest("KEVLAR.exe Release binary is not built")

    def run_kevlar(
        self,
        work_dir: Path,
        sys_bytes: bytes,
        extra_args: list[str] | None = None,
        driver_name: str = "synth_test.sys",
        timeout_sec: int = 30,
    ) -> tuple[subprocess.CompletedProcess[str], dict]:
        assert self.kevlar_exe is not None
        drv_path = work_dir / driver_name
        drv_path.write_bytes(sys_bytes)
        out_dir = work_dir / "out"
        out_dir.mkdir(exist_ok=True)
        summary_path = work_dir / "summary.json"

        cmd = [
            str(self.kevlar_exe),
            str(drv_path),
            "--offline",
            "--max-seconds",
            "15",
            "--out-dir",
            str(out_dir),
            "--summary-json",
            str(summary_path),
        ]
        if extra_args:
            cmd.extend(extra_args)

        cp = subprocess.run(
            cmd,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        self.assertTrue(
            summary_path.is_file(),
            f"KEVLAR did not write summary.json (rc={cp.returncode}):\n{cp.stdout}\n{cp.stderr}",
        )
        return cp, json.loads(summary_path.read_text(encoding="utf-8"))
