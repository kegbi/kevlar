#!/usr/bin/env python3
"""Unit tests for extended _SE_EXPORTS, IoQueryFullDriverPath, straddling-TB code scans,
MOV CR8/CR3 architectural behavior, and O(1) sentinel reuse."""
from __future__ import annotations

import struct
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
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _emit_mov_reg_mem_base_disp(a: Asm64, dst: int, base: int, disp: int) -> None:
    """mov dst, [base + disp32] (64-bit)."""
    rex = 0x48 | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0)
    modrm = 0x80 | ((dst & 7) << 3) | (base & 7)
    extra = bytes([0x24]) if (base & 7) == 4 else b""
    a.emit(bytes([rex, 0x8B, modrm]) + extra + struct.pack("<i", disp))


def _emit_mov_mem_base_disp_reg(a: Asm64, base: int, disp: int, src: int) -> None:
    """mov [base + disp32], src (64-bit)."""
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if base >= 8 else 0)
    modrm = 0x80 | ((src & 7) << 3) | (base & 7)
    extra = bytes([0x24]) if (base & 7) == 4 else b""
    a.emit(bytes([rex, 0x89, modrm]) + extra + struct.pack("<i", disp))


def _emit_mov_mem_base_disp_imm32(a: Asm64, base: int, disp: int, imm: int) -> None:
    """mov qword ptr [base + disp32], signext(imm32)."""
    rex = 0x48 | (0x01 if base >= 8 else 0)
    modrm = 0x80 | (base & 7)
    extra = bytes([0x24]) if (base & 7) == 4 else b""
    a.emit(bytes([rex, 0xC7, modrm]) + extra + struct.pack("<i", disp) + struct.pack("<I", imm & 0xFFFFFFFF))


def _emit_mov_cr8_rax(a: Asm64) -> None:
    # 44 0F 22 C0 = mov cr8, rax
    a.emit(b"\x44\x0F\x22\xC0")


def _emit_mov_cr3_rax(a: Asm64) -> None:
    # 0F 22 D8 = mov cr3, rax
    a.emit(b"\x0F\x22\xD8")


def _emit_wstr_cmp_eq(a: Asm64, r_lhs: int, r_rhs: int, n_chars: int, fail_code: int, epilog: str) -> None:
    """Compare n_chars UTF-16LE chars at [r_lhs] and [r_rhs]; jump to epilog with fail_code on mismatch."""
    a.mov_reg_imm64(R10, n_chars)
    loop_lbl = f"_wcmp_loop_{len(a.buf)}"
    ok_lbl = f"_wcmp_ok_{len(a.buf)}"
    a.label(loop_lbl)
    a.emit(b"\x48\x85\xD2")  # placeholder avoided below
    # Actually compare using r10: test r10, r10
    a.buf[-3:] = b"\x4D\x85\xD2"
    a.jz(ok_lbl)
    # movzx eax, word ptr [r_lhs]
    if r_lhs >= 8:
        a.emit(bytes([0x41, 0x0F, 0xB7, 0x00 | (r_lhs & 7)]))
    else:
        a.emit(bytes([0x0F, 0xB7, 0x00 | (r_lhs & 7)]))
    # cmp ax, word ptr [r_rhs]
    if r_rhs >= 8:
        a.emit(bytes([0x66, 0x41, 0x3B, 0x00 | (r_rhs & 7)]))
    else:
        a.emit(bytes([0x66, 0x3B, 0x00 | (r_rhs & 7)]))
    cont_lbl = f"_wcmp_cont_{len(a.buf)}"
    a.jz(cont_lbl)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(cont_lbl)
    # add r_lhs, 2; add r_rhs, 2; dec r10
    a.emit(bytes([0x48 | (1 if r_lhs >= 8 else 0), 0x83, 0xC0 | (r_lhs & 7), 2]))
    a.emit(bytes([0x48 | (1 if r_rhs >= 8 else 0), 0x83, 0xC0 | (r_rhs & 7), 2]))
    a.emit(b"\x49\xFF\xCA")
    a.jmp_label(loop_lbl)
    a.label(ok_lbl)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSeExportsDriverPathCr8(KevlarTestBase):
    def test_se_exports_luid_and_extended_sids(self) -> None:
        imports = [
            "SeExports",
            "RtlValidSid",
            "RtlCreateAcl",
            "RtlAddAccessAllowedAce",
        ]
        data_init = bytearray(0x400)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x30)

            # RBX = *SeExports
            a.mov_rax_rva64(iat["SeExports"])
            _emit_mov_reg_mem_base_disp(a, RBX, RAX, 0)
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(1, "epilog")

            # Verify LUID blocks preserved:
            # 0x168..0x178 = 0x19, 0x1a, 0x1b
            expected_luids = [
                (0x168, 0x19), (0x170, 0x1A), (0x178, 0x1B),
                (0x190, 0x1C), (0x198, 0x1D), (0x1A0, 0x1E), (0x1A8, 0x1F),
                (0x1B0, 0x20), (0x1B8, 0x21), (0x1C0, 0x22), (0x1C8, 0x23),
                (0x228, 0x24),
            ]
            for step, (off, val) in enumerate(expected_luids, start=10):
                _emit_mov_reg_mem_base_disp(a, RAX, RBX, off)
                a.cmp_eax_imm32(val)
                ok = f"_luid_ok_{step}"
                a.jz(ok)
                a.mov_reg_imm64(RAX, 0xC0000100 + step)
                a.jmp_label("epilog")
                a.label(ok)

            # Check all PSID slots in [0x258, 0x3F8]:
            # non-null, inside [RBX + 0x400, RBX + 0x2000), and RtlValidSid == TRUE
            a.mov_reg_imm64(R12, 0x258)
            a.label("sid_loop")
            # cmp r12, 0x3F8; ja sid_loop_done
            a.emit(b"\x49\x81\xFC" + struct.pack("<I", 0x3F8))
            a.ja("sid_loop_done")

            # r13 = qword ptr [rbx + r12]
            a.emit(b"\x4E\x8B\x2C\x23")
            a.mov_reg_reg(RAX, R13)
            a.fail_if_zero(30, "epilog")

            # r14 = r13 - rbx
            a.mov_reg_reg(R14, R13)
            a.emit(b"\x49\x29\xDE")  # sub r14, rbx
            # check r14 >= 0x400 and r14 < 0x2000
            a.emit(b"\x49\x81\xFE" + struct.pack("<I", 0x400))
            a.jae("range_lo_ok_" + str(len(a.buf)))
            a.mov_reg_imm64(RAX, 0xC0000201)
            a.jmp_label("epilog")
            a.label("range_lo_ok_" + str(len(a.buf) - 10))
            # simpler clean jump labels
            a.emit(b"\x90")

            a.emit(b"\x49\x81\xFE" + struct.pack("<I", 0x2000))
            a.jb("range_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000202)
            a.jmp_label("epilog")
            a.label("range_hi_ok")

            # RtlValidSid(r13)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["RtlValidSid"])
            a.test_al_al()
            a.jnz("sid_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000203)
            a.jmp_label("epilog")
            a.label("sid_valid_ok")

            # r12 += 8
            a.emit(b"\x49\x83\xC4\x08")
            a.jmp_label("sid_loop")

            a.label("sid_loop_done")

            # RtlCreateAcl(acl_buf, 0x200, 2)
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 0x200)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlCreateAcl"])
            a.fail_if_nonzero_eax(40, "epilog")

            # RtlAddAccessAllowedAce(acl_buf, 2, 0x10000000, *(RBX + 0x3F8))
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 2)
            a.mov_reg_imm64(R8, 0x10000000)
            _emit_mov_reg_mem_base_disp(a, R9, RBX, 0x3F8)
            a.call_iat(iat["RtlAddAccessAllowedAce"])
            a.fail_if_nonzero_eax(41, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        # Fix the label typo risk by building cleanly below
        def build_code_clean(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x30)

            a.mov_rax_rva64(iat["SeExports"])
            _emit_mov_reg_mem_base_disp(a, RBX, RAX, 0)
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(1, "epilog")

            expected_luids = [
                (0x168, 0x19), (0x170, 0x1A), (0x178, 0x1B),
                (0x190, 0x1C), (0x198, 0x1D), (0x1A0, 0x1E), (0x1A8, 0x1F),
                (0x1B0, 0x20), (0x1B8, 0x21), (0x1C0, 0x22), (0x1C8, 0x23),
                (0x228, 0x24),
            ]
            for step, (off, val) in enumerate(expected_luids, start=10):
                _emit_mov_reg_mem_base_disp(a, RAX, RBX, off)
                a.cmp_eax_imm32(val)
                ok = f"_luid_ok_{step}"
                a.jz(ok)
                a.mov_reg_imm64(RAX, 0xC0000100 + step)
                a.jmp_label("epilog")
                a.label(ok)

            a.mov_reg_imm64(R12, 0x258)
            a.label("sid_loop")
            a.emit(b"\x49\x81\xFC" + struct.pack("<I", 0x3F8))
            a.ja("sid_loop_done")

            # r13 = qword ptr [rbx + r12]
            a.emit(b"\x4E\x8B\x2C\x23")
            a.mov_reg_reg(RAX, R13)
            a.fail_if_zero(30, "epilog")

            # r14 = r13 - rbx
            a.mov_reg_reg(R14, R13)
            a.emit(b"\x49\x29\xDE")  # sub r14, rbx
            a.emit(b"\x49\x81\xFE" + struct.pack("<I", 0x400))
            a.jae("range_lo_ok")
            a.mov_reg_imm64(RAX, 0xC0000201)
            a.jmp_label("epilog")
            a.label("range_lo_ok")

            a.emit(b"\x49\x81\xFE" + struct.pack("<I", 0x2000))
            a.jb("range_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000202)
            a.jmp_label("epilog")
            a.label("range_hi_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["RtlValidSid"])
            a.test_al_al()
            a.jnz("sid_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000203)
            a.jmp_label("epilog")
            a.label("sid_valid_ok")

            a.emit(b"\x49\x83\xC4\x08")
            a.jmp_label("sid_loop")
            a.label("sid_loop_done")

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 0x200)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlCreateAcl"])
            a.fail_if_nonzero_eax(40, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 2)
            a.mov_reg_imm64(R8, 0x10000000)
            _emit_mov_reg_mem_base_disp(a, R9, RBX, 0x3F8)
            a.call_iat(iat["RtlAddAccessAllowedAce"])
            a.fail_if_nonzero_eax(41, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code_clean, bytes(data_init))
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_io_query_full_driver_path(self) -> None:
        imports = [
            "IoQueryFullDriverPath",
            "ExFreePool",
        ]
        custom_full = "\\SystemRoot\\System32\\drivers\\MySynthDrv.sys"
        custom_drv_name = "\\Driver\\FallbackDrv"
        expected_fallback = "\\SystemRoot\\System32\\drivers\\FallbackDrv.sys"

        data_init = bytearray(0x800)
        _put_wstr(data_init, 0x100, custom_full)
        _put_wstr(data_init, 0x200, custom_drv_name)
        _put_wstr(data_init, 0x300, expected_fallback)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x30)

            a.mov_reg_reg(RBX, RCX)  # Real DriverObject

            # Case 1: FullPath == nullptr -> STATUS_INVALID_PARAMETER (0xC000000D)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoQueryFullDriverPath"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("c1_ok")
            a.mov_reg_imm64(RAX, 0xC0000301)
            a.jmp_label("epilog")
            a.label("c1_ok")

            # Case 2: DriverObject == nullptr -> STATUS_INVALID_PARAMETER and FullPath zeroed
            a.lea_reg_rva(R12, 0x3020)
            _emit_mov_mem_base_disp_imm32(a, R12, 0, 0x11223344)
            _emit_mov_mem_base_disp_imm32(a, R12, 8, 0x55667788)
            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["IoQueryFullDriverPath"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("c2_st_ok")
            a.mov_reg_imm64(RAX, 0xC0000302)
            a.jmp_label("epilog")
            a.label("c2_st_ok")
            _emit_mov_reg_mem_base_disp(a, RAX, R12, 0)
            a.test_rax_rax()
            a.jz("c2_z1")
            a.mov_reg_imm64(RAX, 0xC0000303)
            a.jmp_label("epilog")
            a.label("c2_z1")
            _emit_mov_reg_mem_base_disp(a, RAX, R12, 8)
            a.test_rax_rax()
            a.jz("c2_z2")
            a.mov_reg_imm64(RAX, 0xC0000304)
            a.jmp_label("epilog")
            a.label("c2_z2")

            # Case 3: Unmapped DriverObject -> STATUS_INVALID_PARAMETER and FullPath zeroed
            _emit_mov_mem_base_disp_imm32(a, R12, 0, 0x01020304)
            _emit_mov_mem_base_disp_imm32(a, R12, 8, 0x05060708)
            a.mov_reg_imm64(RCX, 0xFFFFD000DEADB000)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["IoQueryFullDriverPath"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("c3_ok")
            a.mov_reg_imm64(RAX, 0xC0000305)
            a.jmp_label("epilog")
            a.label("c3_ok")
            _emit_mov_reg_mem_base_disp(a, RAX, R12, 8)
            a.test_rax_rax()
            a.jz("c3_z")
            a.mov_reg_imm64(RAX, 0xC0000306)
            a.jmp_label("epilog")
            a.label("c3_z")

            # Case 4: Valid DriverSection->FullDllName (synthetic KLDR_DATA_TABLE_ENTRY at 0x3500)
            # FullDllName offset in KLDR_DATA_TABLE_ENTRY is 0x48:
            # InLoadOrderLinks(0x10) + ExcTbl(8) + ExcSize(8) + Gp(8) + NonPaged(8) + DllBase(8) + EP(8) + Size(8) = 0x48
            a.lea_reg_rva(R13, 0x3500)
            a.lea_reg_rva(RAX, 0x3100)
            _emit_mov_mem_base_disp_imm32(a, R13, 0x48, (len(custom_full) * 2) | (((len(custom_full) + 1) * 2) << 16))
            _emit_mov_mem_base_disp_reg(a, R13, 0x50, RAX)

            # Synthetic DRIVER_OBJECT at 0x3400 with DriverSection (+0x28) = R13
            a.lea_reg_rva(RCX, 0x3400)
            _emit_mov_mem_base_disp_reg(a, RCX, 0x28, R13)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["IoQueryFullDriverPath"])
            a.fail_if_nonzero_eax(4, "epilog")
            # Check returned Buffer != 0 and matches custom_full
            _emit_mov_reg_mem_base_disp(a, RCX, R12, 8)
            a.mov_reg_reg(RAX, RCX)
            a.fail_if_zero(5, "epilog")
            a.lea_reg_rva(RDX, 0x3100)
            _emit_wstr_cmp_eq(a, RCX, RDX, len(custom_full), 0xC0000307, "epilog")
            # Free returned pool buffer
            _emit_mov_reg_mem_base_disp(a, RCX, R12, 8)
            a.call_iat(iat["ExFreePool"])

            # Case 5: DriverSection == nullptr -> Fallback to DriverName
            a.lea_reg_rva(RCX, 0x3400)
            _emit_mov_mem_base_disp_imm32(a, RCX, 0x28, 0)  # DriverSection = nullptr
            a.lea_reg_rva(RAX, 0x3200)
            _emit_mov_mem_base_disp_imm32(a, RCX, 0x38, (len(custom_drv_name) * 2) | (((len(custom_drv_name) + 1) * 2) << 16))
            _emit_mov_mem_base_disp_reg(a, RCX, 0x40, RAX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["IoQueryFullDriverPath"])
            a.fail_if_nonzero_eax(6, "epilog")
            _emit_mov_reg_mem_base_disp(a, RCX, R12, 8)
            a.lea_reg_rva(RDX, 0x3300)
            _emit_wstr_cmp_eq(a, RCX, RDX, len(expected_fallback), 0xC0000308, "epilog")
            _emit_mov_reg_mem_base_disp(a, RCX, R12, 8)
            a.call_iat(iat["ExFreePool"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_straddling_tb_code_scan_near_4kb_boundary(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePool",
            "KeGetCurrentIrql",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x28)

            # Allocate 0x2000 bytes (two 4KB pages)
            a.xor_reg_reg(RCX)  # NonPagedPool
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 0x4254424B)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)

            # Place a stub straddling the 0x1000 boundary starting at RBX + 0xFF9:
            # 0xFF9: B8 02 00 00 00  -> mov eax, 2        (5 bytes: 0xFF9..0xFFD)
            # 0xFFE: 44 0F 22 C0     -> mov cr8, rax      (4 bytes: 0xFFE..0x1001 -> STRADDLES 4KB!)
            # 0x1002: C3             -> ret               (1 byte)
            a.emit(b"\x48\x8D\xBB" + struct.pack("<I", 0xFF9))  # lea rdi, [rbx + 0xFF9]
            stub = b"\xB8\x02\x00\x00\x00\x44\x0F\x22\xC0\xC3"
            for i, b in enumerate(stub):
                a.emit(bytes([0xC6, 0x47, i, b]))  # mov byte ptr [rdi + i], b

            # Call RBX + 0xFF9
            a.mov_reg_reg(RAX, RDI)
            a.call_rax()

            # Verify IRQL is now 2 (CR8 hook fired even on straddling TB!)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x3C\x02")  # cmp al, 2
            a.jz("irql_straddle_ok")
            a.mov_reg_imm64(RAX, 0xC0000401)
            a.jmp_label("cleanup")
            a.label("irql_straddle_ok")

            # Lower CR8 back to 0
            a.xor_reg_reg(RAX)
            _emit_mov_cr8_rax(a)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.test_al_al()
            a.jz("irql_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000402)
            a.jmp_label("cleanup")
            a.label("irql_zero_ok")
            a.xor_reg_reg(R12)
            a.jmp_label("free_and_ret")

            a.label("cleanup")
            a.mov_reg_reg(R12, RAX)
            a.xor_reg_reg(RAX)
            _emit_mov_cr8_rax(a)

            a.label("free_and_ret")
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ExFreePool"])
            a.mov_reg_reg(RAX, R12)

            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_cr8_invalid_value_raises_gp_and_cr3_updates_eprocess(self) -> None:
        imports = [
            "__C_specific_handler",
            "KeGetCurrentIrql",
            "PsGetCurrentProcess",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x28)
            a.label("prolog_end")

            # Set IRQL = 2 via MOV CR8, 2
            a.mov_reg_imm64(RAX, 2)
            _emit_mov_cr8_rax(a)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x3C\x02")  # cmp al, 2
            a.jz("irql2_ok")
            a.mov_reg_imm64(RAX, 0xC0000501)
            a.jmp_label("epilog")
            a.label("irql2_ok")

            # Case 1: MOV CR8, 0x10 -> must raise #GP (0xC0000096) caught by SEH
            a.label("try1_start")
            a.mov_reg_imm64(RAX, 0x10)
            _emit_mov_cr8_rax(a)
            a.label("try1_end")
            a.mov_reg_imm64(RAX, 0xC0000502)
            a.jmp_label("epilog")

            a.label("try1_handler")
            # Verify IRQL remained 2
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x3C\x02")
            a.jz("try1_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000503)
            a.jmp_label("epilog")
            a.label("try1_irql_ok")

            # Case 2: MOV CR8, 0x100000000 -> must raise #GP (0xC0000096) caught by SEH
            a.label("try2_start")
            a.mov_reg_imm64(RAX, 0x100000000)
            _emit_mov_cr8_rax(a)
            a.label("try2_end")
            a.mov_reg_imm64(RAX, 0xC0000504)
            a.jmp_label("epilog")

            a.label("try2_handler")
            # Verify IRQL remained 2
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x3C\x02")
            a.jz("try2_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000505)
            a.jmp_label("epilog")
            a.label("try2_irql_ok")

            # Lower IRQL back to 0
            a.xor_reg_reg(RAX)
            _emit_mov_cr8_rax(a)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.test_al_al()
            a.jz("irql0_ok")
            a.mov_reg_imm64(RAX, 0xC0000506)
            a.jmp_label("epilog")
            a.label("irql0_ok")

            # Verify MOV CR3, rax updates EPROCESS+0x28:
            # Read original EPROCESS->Pcb.DirectoryTableBase, poison field with 0xDEAD,
            # execute MOV CR3, orig, assert field restored to orig!
            a.call_iat(iat["PsGetCurrentProcess"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)
            _emit_mov_reg_mem_base_disp(a, R12, RBX, 0x28)
            _emit_mov_mem_base_disp_imm32(a, RBX, 0x28, 0x0000DEAD)
            a.mov_reg_reg(RAX, R12)
            _emit_mov_cr3_rax(a)
            _emit_mov_reg_mem_base_disp(a, RAX, RBX, 0x28)
            a.cmp_rax_reg(R12)
            a.jz("cr3_ok")
            a.mov_reg_imm64(RAX, 0xC0000507)
            a.jmp_label("epilog")
            a.label("cr3_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            # Filter: return EXCEPTION_EXECUTE_HANDLER (1) only if ExceptionCode == 0xC0000096
            a.label("gp_filter")
            a.emit(b"\x48\x8B\x01")          # mov rax, [rcx] (ExceptionRecord)
            a.emit(b"\x8B\x00")              # mov eax, [rax] (ExceptionCode)
            a.cmp_eax_imm32(0xC0000096)
            a.jz("gp_match")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("gp_match")
            a.mov_reg_imm64(RAX, 1)
            a.ret()
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unw_rva: int):
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            # UNWIND_INFO: version=1, flags=UNW_FLAG_EHANDLER(1), 3 codes:
            # sub rsp, 0x28 (op=2, info=4), push r12 (op=0, info=12), push rbx (op=0, info=3)
            hdr = bytes([0x09, prolog_size, 3, 0])
            codes = bytes([
                prolog_size, 0x42,  # UWOP_ALLOC_SMALL (0x28 = (4+1)*8)
                2, 0xC0,            # UWOP_PUSH_NONVOL R12
                1, 0x30,            # UWOP_PUSH_NONVOL RBX
            ])
            pad = b"\x00\x00"
            handler_rva = struct.pack("<I", iat["__C_specific_handler"])
            # Actually handler RVA needs to be code RVA; emit a tiny thunk or use jump?
            # Wait: KEVLAR reads UNWIND_INFO handler RVA and compares to SentinelMap/IAT?
            # Check standard _synth_pe64 pattern: use direct jmp [iat] thunk!
            raise RuntimeError("unreachable")

        # Include a tiny jmp [iat["__C_specific_handler"]] thunk at the end of .text
        def build_code_with_thunk(a: Asm64, iat: dict[str, int]) -> int:
            entry = build_code(a, iat)
            a.label("c_specific_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return entry

        def build_unwind_ok(a: Asm64, iat: dict[str, int], unw_rva: int):
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            hdr = bytes([0x09, prolog_size, 3, 0])
            codes = bytes([
                prolog_size, 0x42,
                3, 0xC0,  # push r12 is 2 bytes (41 54) ending at offset 3
                1, 0x30,  # push rbx is 1 byte (53) ending at offset 1
            ])
            pad = b"\x00\x00"
            handler = struct.pack("<I", a.labels["c_specific_thunk"])
            scope = struct.pack(
                "<I", 2
            ) + struct.pack(
                "<IIII",
                a.labels["try1_start"],
                a.labels["try1_end"],
                a.labels["gp_filter"],
                a.labels["try1_handler"],
            ) + struct.pack(
                "<IIII",
                a.labels["try2_start"],
                a.labels["try2_end"],
                a.labels["gp_filter"],
                a.labels["try2_handler"],
            )
            unw = hdr + codes + pad + handler + scope
            pdata = [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]
            return unw, pdata

        sys_bytes = build_synthetic_sys(imports, build_code_with_thunk, unwind_builder=build_unwind_ok)
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_sentinel_reuse_and_distinctness(self) -> None:
        # Import KeGetCurrentIrql twice and KeGetCurrentThread once in the same IAT.
        # SentinelByKey must return the exact same sentinel address for the duplicate symbol
        # and a different address for the distinct symbol.
        imports = [
            "KeGetCurrentIrql",
            "KeGetCurrentThread",
            "KeGetCurrentIrql",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # IAT starts at RVA 0x2250:
            #   0x2250 = KeGetCurrentIrql (#0)
            #   0x2258 = KeGetCurrentThread (#1)
            #   0x2260 = KeGetCurrentIrql (#2)
            a.mov_rax_rva64(0x2250)
            a.fail_if_zero(1, "fail")
            a.mov_reg_reg(R8, RAX)
            a.mov_rax_rva64(0x2260)
            a.fail_if_zero(2, "fail")
            a.cmp_rax_reg(R8)
            a.jz("dup_ok")
            a.mov_reg_imm64(RAX, 0xC0000601)
            a.ret()
            a.label("dup_ok")

            a.mov_rax_rva64(0x2258)
            a.fail_if_zero(3, "fail")
            a.cmp_rax_reg(R8)
            a.jnz("distinct_ok")
            a.mov_reg_imm64(RAX, 0xC0000602)
            a.ret()
            a.label("distinct_ok")

            a.xor_reg_reg(RAX)
            a.ret()
            a.label("fail")
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)


if __name__ == "__main__":
    unittest.main()
