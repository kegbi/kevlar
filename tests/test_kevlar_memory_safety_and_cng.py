#!/usr/bin/env python3
"""Iteration 2 regression tests: offline-by-default symbols, safe guest marshaling,
sandbox isolation (handles/VFS/VReg/CRT), and isolated CNG BCrypt* wrappers."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX,
        RBX,
        RCX,
        RDX,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
        find_kevlar_exe,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
        find_kevlar_exe,
    )

DATA_RVA = 0x3000
DRV_BASE = 0xFFFFF80100000000


def _u16(s: str) -> bytes:
    return (s + "\0").encode("utf-16-le")


def _test_eax(a: Asm64) -> None:
    a.emit(b"\x85\xC0")


def _js(a: Asm64, lbl: str) -> None:
    a.jcc_label(0x88, lbl)


def _jns(a: Asm64, lbl: str) -> None:
    a.jcc_label(0x89, lbl)


def _mov_rsp_imm32(a: Asm64, disp: int, val: int) -> None:
    if disp < 0x80:
        a.emit(b"\xC7\x44\x24" + bytes([disp]) + struct.pack("<I", val & 0xFFFFFFFF))
    else:
        a.emit(b"\xC7\x84\x24" + struct.pack("<I", disp) + struct.pack("<I", val & 0xFFFFFFFF))


def _mov_rsp_imm64(a: Asm64, disp: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rsp_off_reg(disp, RAX)


def _mov_reg_rva(a: Asm64, dst: int, target_rva: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0)
    a.emit(bytes([rex, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", target_rva - (a.rva + 7)))


def _make_us(buf_va: int, text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return struct.pack("<HHIQ", len(raw), len(raw) + 2, 0, buf_va)


def _make_oa(us_va: int, attrs: int = 0x240) -> bytes:
    return struct.pack("<IIQQIIQQ", 48, 0, 0, us_va, attrs, 0, 0, 0)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarMemorySafetyAndCng(KevlarTestBase):
    def test_offline_by_default_and_download_symbols_flag(self) -> None:
        exe = find_kevlar_exe()
        self.assertIsNotNone(exe, "KEVLAR.exe not built")
        help_res = subprocess.run([str(exe), "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--download-symbols", help_res.stdout)

        def build_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys([], build_code)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            sys_path = Path(tmp) / "noop.sys"
            sys_path.write_bytes(sys_bytes)
            summary_path = Path(tmp) / "summary.json"
            proc = subprocess.run(
                [
                    str(exe),
                    str(sys_path),
                    "--batch",
                    "--max-seconds",
                    "10",
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(summary_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            log_text = (out_dir / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("offline=1", log_text)
            self.assertNotIn("offline=0", log_text)

    def test_ucptr_rejects_raw_host_va_and_null_safety(self) -> None:
        imports = [
            "ExInitializePushLock",
            "ExReleasePushLockExclusiveEx",
            "IoIsSystemThread",
            "IoCreateDevice",
            "IoAttachDeviceToDeviceStackSafe",
            "RtlRandom",
            "RtlTimeToTimeFields",
            "RtlTimeFieldsToTime",
            "ZwQueryFullAttributesFile",
        ]
        data_blob = bytearray(0x100)
        struct.pack_into("<I", data_blob, 0x00, 0x12345678)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.push_reg(R12)
            a.sub_rsp(0x50)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # NULL safety checks
            a.xor_reg_reg(RCX)
            a.call_iat(iat["ExInitializePushLock"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExReleasePushLockExclusiveEx"])

            a.xor_reg_reg(RCX)
            a.call_iat(iat["IoIsSystemThread"])
            a.test_rax_rax()
            a.jnz("fail_1")

            # RtlRandom(NULL) -> 0
            a.xor_reg_reg(RCX)
            a.call_iat(iat["RtlRandom"])
            a.test_rax_rax()
            a.jnz("fail_2")

            # RtlRandom(&guest_seed) mutates guest seed
            a.lea_reg_rva(RCX, d + 0x00)
            a.call_iat(iat["RtlRandom"])
            a.emit(b"\x8B\x0D" + struct.pack("<i", (d + 0x00) - (a.rva + 6)))
            a.emit(b"\x81\xF9" + struct.pack("<I", 0x12345678))
            a.jz("fail_3")

            # RtlTime* / ZwQueryFullAttributesFile NULL safety
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["RtlTimeToTimeFields"])
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["RtlTimeFieldsToTime"])
            a.test_al_al()
            a.jnz("fail_4")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwQueryFullAttributesFile"])
            _test_eax(a)
            _jns(a, "fail_5")

            # Create 2 devices and call IoAttachDeviceToDeviceStackSafe with unmapped low VA (0x400000)
            for dev_off in (0x10, 0x18):
                a.mov_reg_reg(RCX, R12)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.mov_reg_imm64(R9, 0x22)
                _mov_rsp_imm32(a, 0x20, 0)
                _mov_rsp_imm32(a, 0x28, 0)
                a.lea_reg_rva(RAX, d + dev_off)
                a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat["IoCreateDevice"])
                _test_eax(a)
                _js(a, "fail_6")

            _mov_reg_rva(a, RCX, d + 0x10)
            _mov_reg_rva(a, RDX, d + 0x18)
            a.mov_reg_imm64(R8, 0x400000)
            a.call_iat(iat["IoAttachDeviceToDeviceStackSafe"])
            a.cmp_eax_imm32(0xC0000005)
            a.jz("ok")
            a.jmp_label("fail_7")

            a.label("fail_1")
            a.mov_reg_imm64(RAX, 0xC0001001)
            a.jmp_label("done")
            a.label("fail_2")
            a.mov_reg_imm64(RAX, 0xC0001002)
            a.jmp_label("done")
            a.label("fail_3")
            a.mov_reg_imm64(RAX, 0xC0001003)
            a.jmp_label("done")
            a.label("fail_4")
            a.mov_reg_imm64(RAX, 0xC0001004)
            a.jmp_label("done")
            a.label("fail_5")
            a.mov_reg_imm64(RAX, 0xC0001005)
            a.jmp_label("done")
            a.label("fail_6")
            a.mov_reg_imm64(RAX, 0xC0001006)
            a.jmp_label("done")
            a.label("fail_7")
            a.mov_reg_imm64(RAX, 0xC0001007)
            a.jmp_label("done")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("done")
            a.add_rsp(0x50)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_crt_string_safe_bounds_and_c_specific_handler(self) -> None:
        imports = ["strcpy_s", "wcscpy_s", "strcat_s", "strncpy_s", "__C_specific_handler"]
        data_blob = bytearray(0x200)
        data_blob[0x00:0x0C] = b"hello world\0"
        wide_src = _u16("hello world")
        data_blob[0x40 : 0x40 + len(wide_src)] = wide_src
        data_blob[0x80:0x84] = b"abc\0"

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.sub_rsp(0x38)

            # strcpy_s overflow -> ERANGE (34)
            a.lea_reg_rva(RCX, d + 0x100)
            a.mov_reg_imm64(RDX, 4)
            a.lea_reg_rva(R8, d + 0x00)
            a.call_iat(iat["strcpy_s"])
            a.cmp_eax_imm32(34)
            a.jnz("fail")

            # strcpy_s null src -> EINVAL (22)
            a.lea_reg_rva(RCX, d + 0x100)
            a.mov_reg_imm64(RDX, 4)
            a.xor_reg_reg(R8)
            a.call_iat(iat["strcpy_s"])
            a.cmp_eax_imm32(22)
            a.jnz("fail")

            # wcscpy_s overflow -> ERANGE (34)
            a.lea_reg_rva(RCX, d + 0x120)
            a.mov_reg_imm64(RDX, 4)
            a.lea_reg_rva(R8, d + 0x40)
            a.call_iat(iat["wcscpy_s"])
            a.cmp_eax_imm32(34)
            a.jnz("fail")

            # strcat_s overflow -> ERANGE (34)
            a.lea_reg_rva(RCX, d + 0x80)
            a.mov_reg_imm64(RDX, 5)
            a.lea_reg_rva(R8, d + 0x00)
            a.call_iat(iat["strcat_s"])
            a.cmp_eax_imm32(34)
            a.jnz("fail")

            # strncpy_s ok -> 0
            a.lea_reg_rva(RCX, d + 0x140)
            a.mov_reg_imm64(RDX, 16)
            a.lea_reg_rva(R8, d + 0x00)
            a.mov_reg_imm64(R9, 5)
            a.call_iat(iat["strncpy_s"])
            a.test_rax_rax()
            a.jnz("fail")

            # __C_specific_handler with bogus pointer -> ExceptionContinueSearch (1)
            a.mov_reg_imm64(RCX, 0x41414141)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["__C_specific_handler"])
            a.cmp_eax_imm32(1)
            a.jnz("fail")

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0002001)
            a.label("done")
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_owned_host_handles_reject_forged(self) -> None:
        imports = ["ZwClose", "ZwSetEvent", "ZwResetEvent", "ZwWaitForSingleObject", "ZwCreateEvent"]
        data_blob = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.push_reg(R12)
            a.sub_rsp(0x40)

            a.mov_reg_imm64(RCX, 0x1234)
            a.call_iat(iat["ZwClose"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            a.mov_reg_imm64(RCX, 0x1234)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwSetEvent"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            a.mov_reg_imm64(RCX, 0x1234)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwResetEvent"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            a.mov_reg_imm64(RCX, 0x1234)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            # Legitimate event lifecycle
            a.lea_reg_rva(RCX, d + 0x00)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_imm32(a, 0x20, 0)
            a.call_iat(iat["ZwCreateEvent"])
            _test_eax(a)
            _js(a, "fail")

            _mov_reg_rva(a, R12, d + 0x00)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwSetEvent"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwResetEvent"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            _test_eax(a)
            _js(a, "fail")

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0003001)
            a.label("done")
            a.add_rsp(0x40)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_vfs_vreg_traversal_and_ads_rejection(self) -> None:
        imports = ["ZwCreateFile", "ZwCreateKey"]
        d = DATA_RVA
        data_blob = bytearray(0x500)
        trav_file = _u16(r"\??\C:\foo\..\..\escape.txt")
        ads_file = _u16(r"\??\C:\ok.txt:stream")
        trav_reg = _u16(r"\Registry\Machine\Software\..\..\escape")
        data_blob[0x200 : 0x200 + len(trav_file)] = trav_file
        data_blob[0x280 : 0x280 + len(ads_file)] = ads_file
        data_blob[0x300 : 0x300 + len(trav_reg)] = trav_reg
        data_blob[0x040:0x050] = _make_us(DRV_BASE + d + 0x200, r"\??\C:\foo\..\..\escape.txt")
        data_blob[0x050:0x060] = _make_us(DRV_BASE + d + 0x280, r"\??\C:\ok.txt:stream")
        data_blob[0x060:0x070] = _make_us(DRV_BASE + d + 0x300, r"\Registry\Machine\Software\..\..\escape")
        data_blob[0x080:0x0B0] = _make_oa(DRV_BASE + d + 0x040)
        data_blob[0x0B0:0x0E0] = _make_oa(DRV_BASE + d + 0x050)
        data_blob[0x0E0:0x110] = _make_oa(DRV_BASE + d + 0x060)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x68)

            for oa_off in (0x080, 0x0B0):
                a.lea_reg_rva(RCX, d + 0x00)
                a.mov_reg_imm64(RDX, 0xC0100080)
                a.lea_reg_rva(R8, d + oa_off)
                a.lea_reg_rva(R9, d + 0x10)
                _mov_rsp_imm64(a, 0x20, 0)
                _mov_rsp_imm32(a, 0x28, 0x80)
                _mov_rsp_imm32(a, 0x30, 7)
                _mov_rsp_imm32(a, 0x38, 3)  # FILE_OPEN_IF
                _mov_rsp_imm32(a, 0x40, 0x20)
                _mov_rsp_imm64(a, 0x48, 0)
                _mov_rsp_imm32(a, 0x50, 0)
                a.call_iat(iat["ZwCreateFile"])
                _test_eax(a)
                _jns(a, "fail")

            a.lea_reg_rva(RCX, d + 0x00)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, d + 0x0E0)
            a.xor_reg_reg(R9)
            _mov_rsp_imm64(a, 0x20, 0)
            _mov_rsp_imm32(a, 0x28, 0)
            _mov_rsp_imm64(a, 0x30, 0)
            a.call_iat(iat["ZwCreateKey"])
            _test_eax(a)
            _jns(a, "fail")

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0004001)
            a.label("done")
            a.add_rsp(0x68)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertFalse((tmp_path / "escape.txt").exists())

    def test_cng_opaque_handles_and_sha256_hash(self) -> None:
        imports = [
            "BCryptOpenAlgorithmProvider",
            "BCryptCloseAlgorithmProvider",
            "BCryptCreateHash",
            "BCryptHashData",
            "BCryptFinishHash",
            "BCryptDestroyHash",
            "BCryptHash",
        ]
        d = DATA_RVA
        data_blob = bytearray(0x200)
        sha_str = _u16("SHA256")
        data_blob[0x40 : 0x40 + len(sha_str)] = sha_str
        data_blob[0x80:0x83] = b"abc"
        expected = hashlib.sha256(b"abc").digest()

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x48)

            a.lea_reg_rva(RCX, d + 0x00)
            a.lea_reg_rva(RDX, d + 0x40)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptOpenAlgorithmProvider"])
            _test_eax(a)
            _js(a, "fail")

            _mov_reg_rva(a, R12, d + 0x00)
            a.mov_reg_imm64(RAX, 0xBC000001)
            a.emit(b"\x49\x39\xC4")  # cmp r12, rax
            a.jb("fail")

            # Forged handle rejected
            a.mov_reg_imm64(RCX, 0xBC999999)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["BCryptCloseAlgorithmProvider"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            # Wrong kind handle rejected
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, d + 0x80)
            a.mov_reg_imm64(R8, 3)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptHashData"])
            a.cmp_eax_imm32(0xC0000008)
            a.jnz("fail")

            # Undersized non-null pbHashObject -> STATUS_BUFFER_TOO_SMALL (0xC0000023)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, d + 0x08)
            a.lea_reg_rva(R8, d + 0x180)
            a.mov_reg_imm64(R9, 4)
            _mov_rsp_imm64(a, 0x20, 0)
            _mov_rsp_imm32(a, 0x28, 0)
            _mov_rsp_imm32(a, 0x30, 0)
            a.call_iat(iat["BCryptCreateHash"])
            a.cmp_eax_imm32(0xC0000023)
            a.jnz("fail")

            # Valid CreateHash + HashData + FinishHash + DestroyHash
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, d + 0x08)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_imm64(a, 0x20, 0)
            _mov_rsp_imm32(a, 0x28, 0)
            _mov_rsp_imm32(a, 0x30, 0)
            a.call_iat(iat["BCryptCreateHash"])
            _test_eax(a)
            _js(a, "fail")

            _mov_reg_rva(a, R13, d + 0x08)
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, d + 0x80)
            a.mov_reg_imm64(R8, 3)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptHashData"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, d + 0x100)
            a.mov_reg_imm64(R8, 32)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptFinishHash"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["BCryptDestroyHash"])
            _test_eax(a)
            _js(a, "fail")

            # One-shot BCryptHash("abc")
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, d + 0x80)
            _mov_rsp_imm32(a, 0x20, 3)
            a.lea_reg_rva(RAX, d + 0x140)
            a.mov_rsp_off_reg(0x28, RAX)
            _mov_rsp_imm32(a, 0x30, 32)
            a.call_iat(iat["BCryptHash"])
            _test_eax(a)
            _js(a, "fail")

            exp_q0 = struct.unpack_from("<Q", expected, 0)[0]
            _mov_reg_rva(a, RAX, d + 0x100)
            a.mov_reg_imm64(RCX, exp_q0)
            a.cmp_rax_reg(RCX)
            a.jnz("fail")
            _mov_reg_rva(a, RAX, d + 0x140)
            a.cmp_rax_reg(RCX)
            a.jnz("fail")

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["BCryptCloseAlgorithmProvider"])
            _test_eax(a)
            _js(a, "fail")

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0005001)
            a.label("done")
            a.add_rsp(0x48)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_cng_aes_gcm_roundtrip_and_rsa_sign_verify(self) -> None:
        imports = [
            "BCryptOpenAlgorithmProvider",
            "BCryptCloseAlgorithmProvider",
            "BCryptSetProperty",
            "BCryptGenerateSymmetricKey",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "BCryptDestroyKey",
            "BCryptGenerateKeyPair",
            "BCryptFinalizeKeyPair",
            "BCryptSignHash",
            "BCryptVerifySignature",
        ]
        d = DATA_RVA
        data_blob = bytearray(0x600)

        aes_str = _u16("AES")
        chain_prop = _u16("ChainingMode")
        chain_gcm = _u16("ChainingModeGCM")
        rsa_str = _u16("RSA")
        sha_str = _u16("SHA256")
        data_blob[0x040 : 0x040 + len(aes_str)] = aes_str
        data_blob[0x060 : 0x060 + len(chain_prop)] = chain_prop
        data_blob[0x090 : 0x090 + len(chain_gcm)] = chain_gcm
        data_blob[0x0C0 : 0x0C0 + len(rsa_str)] = rsa_str
        data_blob[0x0E0 : 0x0E0 + len(sha_str)] = sha_str

        data_blob[0x100:0x110] = bytes(range(16))
        data_blob[0x110:0x11C] = bytes(range(0x10, 0x1C))
        data_blob[0x120:0x128] = b"AAD12345"
        plaintext = b"HelloKevlarGCM!!"
        data_blob[0x130:0x140] = plaintext

        # Exact x64 BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (88 bytes) at 0x180
        struct.pack_into("<II", data_blob, 0x180 + 0x00, 88, 1)
        struct.pack_into("<QI", data_blob, 0x180 + 0x08, DRV_BASE + d + 0x110, 12)
        struct.pack_into("<QI", data_blob, 0x180 + 0x18, DRV_BASE + d + 0x120, 8)
        struct.pack_into("<QI", data_blob, 0x180 + 0x28, DRV_BASE + d + 0x140, 16)

        digest = hashlib.sha256(b"kevlar-rsa-test").digest()
        data_blob[0x200:0x220] = digest
        struct.pack_into("<Q", data_blob, 0x230, DRV_BASE + d + 0x0E0)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x68)

            # AES-GCM
            a.lea_reg_rva(RCX, d + 0x00)
            a.lea_reg_rva(RDX, d + 0x040)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptOpenAlgorithmProvider"])
            _test_eax(a)
            _js(a, "fail")
            _mov_reg_rva(a, R12, d + 0x00)

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, d + 0x060)
            a.lea_reg_rva(R8, d + 0x090)
            a.mov_reg_imm64(R9, len(chain_gcm))
            _mov_rsp_imm32(a, 0x20, 0)
            a.call_iat(iat["BCryptSetProperty"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, d + 0x08)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, d + 0x100)
            a.mov_rsp_off_reg(0x20, RAX)
            _mov_rsp_imm32(a, 0x28, 16)
            _mov_rsp_imm32(a, 0x30, 0)
            a.call_iat(iat["BCryptGenerateSymmetricKey"])
            _test_eax(a)
            _js(a, "fail")
            _mov_reg_rva(a, R13, d + 0x08)

            # Encrypt
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, d + 0x130)
            a.mov_reg_imm64(R8, 16)
            a.lea_reg_rva(R9, d + 0x180)
            _mov_rsp_imm64(a, 0x20, 0)
            _mov_rsp_imm32(a, 0x28, 0)
            a.lea_reg_rva(RAX, d + 0x150)
            a.mov_rsp_off_reg(0x30, RAX)
            _mov_rsp_imm32(a, 0x38, 16)
            a.lea_reg_rva(RAX, d + 0x10)
            a.mov_rsp_off_reg(0x40, RAX)
            _mov_rsp_imm32(a, 0x48, 0)
            a.call_iat(iat["BCryptEncrypt"])
            _test_eax(a)
            _js(a, "fail")

            # Decrypt
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, d + 0x150)
            a.mov_reg_imm64(R8, 16)
            a.lea_reg_rva(R9, d + 0x180)
            _mov_rsp_imm64(a, 0x20, 0)
            _mov_rsp_imm32(a, 0x28, 0)
            a.lea_reg_rva(RAX, d + 0x160)
            a.mov_rsp_off_reg(0x30, RAX)
            _mov_rsp_imm32(a, 0x38, 16)
            a.lea_reg_rva(RAX, d + 0x10)
            a.mov_rsp_off_reg(0x40, RAX)
            _mov_rsp_imm32(a, 0x48, 0)
            a.call_iat(iat["BCryptDecrypt"])
            _test_eax(a)
            _js(a, "fail")

            _mov_reg_rva(a, RAX, d + 0x160)
            a.mov_reg_imm64(RCX, struct.unpack_from("<Q", plaintext, 0)[0])
            a.cmp_rax_reg(RCX)
            a.jnz("fail")
            _mov_reg_rva(a, RAX, d + 0x168)
            a.mov_reg_imm64(RCX, struct.unpack_from("<Q", plaintext, 8)[0])
            a.cmp_rax_reg(RCX)
            a.jnz("fail")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["BCryptDestroyKey"])
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["BCryptCloseAlgorithmProvider"])

            # RSA Sign & Verify
            a.lea_reg_rva(RCX, d + 0x18)
            a.lea_reg_rva(RDX, d + 0x0C0)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptOpenAlgorithmProvider"])
            _test_eax(a)
            _js(a, "fail")
            _mov_reg_rva(a, R14, d + 0x18)

            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, d + 0x20)
            a.mov_reg_imm64(R8, 2048)
            a.xor_reg_reg(R9)
            a.call_iat(iat["BCryptGenerateKeyPair"])
            _test_eax(a)
            _js(a, "fail")
            _mov_reg_rva(a, R15, d + 0x20)

            a.mov_reg_reg(RCX, R15)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["BCryptFinalizeKeyPair"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R15)
            a.lea_reg_rva(RDX, d + 0x230)
            a.lea_reg_rva(R8, d + 0x200)
            a.mov_reg_imm64(R9, 32)
            a.lea_reg_rva(RAX, d + 0x300)
            a.mov_rsp_off_reg(0x20, RAX)
            _mov_rsp_imm32(a, 0x28, 256)
            a.lea_reg_rva(RAX, d + 0x28)
            a.mov_rsp_off_reg(0x30, RAX)
            _mov_rsp_imm32(a, 0x38, 2)  # BCRYPT_PAD_PKCS1
            a.call_iat(iat["BCryptSignHash"])
            _test_eax(a)
            _js(a, "fail")

            a.mov_reg_reg(RCX, R15)
            a.lea_reg_rva(RDX, d + 0x230)
            a.lea_reg_rva(R8, d + 0x200)
            a.mov_reg_imm64(R9, 32)
            a.lea_reg_rva(RAX, d + 0x300)
            a.mov_rsp_off_reg(0x20, RAX)
            _mov_rsp_imm32(a, 0x28, 256)
            _mov_rsp_imm32(a, 0x30, 2)
            a.call_iat(iat["BCryptVerifySignature"])
            _test_eax(a)
            _js(a, "fail")

            # Tamper signature -> verify must fail
            a.lea_reg_rva(RAX, d + 0x300)
            a.emit(b"\x80\x30\xFF")
            a.mov_reg_reg(RCX, R15)
            a.lea_reg_rva(RDX, d + 0x230)
            a.lea_reg_rva(R8, d + 0x200)
            a.mov_reg_imm64(R9, 32)
            a.lea_reg_rva(RAX, d + 0x300)
            a.mov_rsp_off_reg(0x20, RAX)
            _mov_rsp_imm32(a, 0x28, 256)
            _mov_rsp_imm32(a, 0x30, 2)
            a.call_iat(iat["BCryptVerifySignature"])
            _test_eax(a)
            _jns(a, "fail")

            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["BCryptDestroyKey"])
            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["BCryptCloseAlgorithmProvider"])

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0006001)
            a.label("done")
            a.add_rsp(0x68)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_multipage_rtl_copy_and_compare(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "RtlFillMemory",
            "RtlCopyMemory",
            "RtlCompareMemory",
            "memcmp",
        ]
        size = 0x2400

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x38)

            # Allocate two 0x2400-byte multi-page pool buffers
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, size)
            a.mov_reg_imm64(R8, 0x41414141)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.test_rax_rax()
            a.jz("fail")
            a.mov_reg_reg(R12, RAX)

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, size)
            a.mov_reg_imm64(R8, 0x42424242)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.test_rax_rax()
            a.jz("fail")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, size)
            a.mov_reg_imm64(R8, 0x5A)
            a.call_iat(iat["RtlFillMemory"])

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, size)
            a.call_iat(iat["RtlCopyMemory"])

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, size)
            a.call_iat(iat["RtlCompareMemory"])
            a.mov_reg_imm64(RCX, size)
            a.cmp_rax_reg(RCX)
            a.jnz("fail")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, size)
            a.call_iat(iat["memcmp"])
            a.test_rax_rax()
            a.jnz("fail")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x41414141)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x42424242)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.xor_reg_reg(RAX)
            a.jmp_label("done")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0007001)
            a.label("done")
            a.add_rsp(0x38)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
