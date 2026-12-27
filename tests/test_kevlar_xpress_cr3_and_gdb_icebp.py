#!/usr/bin/env python3
"""Adversarial unit tests for XPRESS/XPRESS_HUFF + RtlDecompressFragment, XMM6 + empty-slot
ExEnumHandleTable, mapped ntoskrnl!MmPteBase, cross-engine 2MB PDE.PS=1 large pages, ICEBP (INT 1)
SEH STATUS_SINGLE_STEP, and live GDB monitor va2pa + ICEBP trap handling."""
from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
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
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _rsp_pack(payload: str) -> bytes:
    raw = payload.encode("ascii")
    return b"$" + raw + f"#{sum(raw) & 0xFF:02x}".encode("ascii")


def _rsp_recv_packet(sock: socket.socket) -> str:
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF waiting for GDB packet '$'")
        if ch == b"$":
            break
    body = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF inside GDB packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarXpressCr3AndGdbIcebp(KevlarTestBase):
    def test_xpress_huff_fragment_xmm6_handle_enum_and_cross_engine_large_pages(self) -> None:
        imports = [
            "__C_specific_handler",
            "PsLoadedModuleList",
            "MmPdeBase",
            "MmGetSystemRoutineAddress",
            "RtlInitUnicodeString",
            "ExAllocatePoolWithTag",
            "RtlGetCompressionWorkSpaceSize",
            "RtlCompressBuffer",
            "RtlDecompressBufferEx",
            "RtlDecompressFragment",
            "ExEnumHandleTable",
            "ExUnlockHandleTableEntry",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmGetPhysicalAddress",
            "MmIsAddressValid",
            "KeExpandKernelStackAndCalloutEx",
        ]

        data_init = bytearray(0x600)
        _put_wstr(data_init, 0x040, "MmPteBase")
        struct.pack_into("<QQ", data_init, 0x080, 0xDEADBEEF55667788, 0xCAFEBABE11223344)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.label("prolog_end")

            # 1) Verify MmGetSystemRoutineAddress(L"MmPteBase") resolves INSIDE ntoskrnl.exe [DllBase, DllBase+SizeOfImage)!
            a.mov_rax_rva64(iat["PsLoadedModuleList"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x4C\x8B\x60\x30")  # mov r12, [rax+0x30] (DllBase)
            a.emit(b"\x44\x8B\x68\x40")  # mov r13d, [rax+0x40] (SizeOfImage)
            a.emit(b"\x4D\x01\xE5")  # add r13, r12 (DllEnd)

            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["MmGetSystemRoutineAddress"])
            a.fail_if_zero(1, "epilog")
            a.cmp_rax_reg(R12)
            a.jae("nt_pte_lo_ok")
            a.mov_reg_imm64(RAX, 0xC0000B40)
            a.jmp_label("epilog")
            a.label("nt_pte_lo_ok")
            a.cmp_rax_reg(R13)
            a.jb("nt_pte_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000B41)
            a.jmp_label("epilog")
            a.label("nt_pte_hi_ok")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xFFFFF68000000000)
            a.cmp_rax_reg(RCX)
            a.jz("nt_pte_val_ok")
            a.mov_reg_imm64(RAX, 0xC0000B42)
            a.jmp_label("epilog")
            a.label("nt_pte_val_ok")

            # 2) Multi-page (16 KB) LZNT1 (2), XPRESS (3), XPRESS_HUFF (4) compress/decompress + RtlDecompressFragment(0x1200)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x30000)
            a.mov_reg_imm64(R8, 0x73727058)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.xor_reg_reg(RCX)
            a.label("fill_xpress_src")
            a.mov_reg_reg(RAX, RCX)
            a.emit(b"\x48\xC1\xE8\x05")
            a.emit(b"\x48\x35\x5A\x5A\x5A\x0A")
            a.emit(b"\x48\x89\x04\x0B")
            a.emit(b"\x48\x83\xC1\x08")
            a.emit(b"\x48\x81\xF9\x00\x40\x00\x00")
            a.jb("fill_xpress_src")

            for fmt_idx, fmt_code in enumerate((2, 3, 4)):
                a.mov_reg_imm64(RCX, fmt_code)
                a.lea_reg_rva(RDX, 0x3120)
                a.lea_reg_rva(R8, 0x3128)
                a.call_iat(iat["RtlGetCompressionWorkSpaceSize"])
                a.fail_if_nonzero_eax(10 + fmt_idx * 4, "epilog")

                a.mov_reg_imm64(RCX, fmt_code)
                a.mov_reg_reg(RDX, RBX)
                a.mov_reg_imm64(R8, 0x4000)
                a.emit(b"\x4C\x8D\x8B\x00\x40\x00\x00")
                a.mov_reg_imm64(RAX, 0x6000)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, 4096)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, 0x3130)
                a.mov_rsp_off_reg(0x30, RAX)
                a.emit(b"\x48\x8D\x83\x00\x00\x01\x00")
                a.mov_rsp_off_reg(0x38, RAX)
                a.call_iat(iat["RtlCompressBuffer"])
                a.fail_if_nonzero_eax(11 + fmt_idx * 4, "epilog")

                a.mov_reg_imm64(RCX, fmt_code)
                a.emit(b"\x48\x8D\x93\x00\xA0\x00\x00")
                a.mov_reg_imm64(R8, 0x4000)
                a.emit(b"\x4C\x8D\x8B\x00\x40\x00\x00")
                a.mov_rax_rva64(0x3130)
                a.emit(b"\x89\x44\x24\x20")
                a.lea_reg_rva(RAX, 0x3138)
                a.mov_rsp_off_reg(0x28, RAX)
                a.emit(b"\x48\x8D\x83\x00\x00\x01\x00")
                a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat["RtlDecompressBufferEx"])
                a.fail_if_nonzero_eax(12 + fmt_idx * 4, "epilog")

                a.emit(b"\x48\x8B\x83\x00\xB2\x00\x00")
                a.emit(b"\x48\x3B\x83\x00\x12\x00\x00")
                a.jz(f"decomp_mid_ok_{fmt_code}")
                a.mov_reg_imm64(RAX, 0xC0000B43 + fmt_idx)
                a.jmp_label("epilog")
                a.label(f"decomp_mid_ok_{fmt_code}")

                a.mov_reg_imm64(RCX, fmt_code)
                a.emit(b"\x48\x8D\x93\x00\xE0\x00\x00")
                a.mov_reg_imm64(R8, 0x100)
                a.emit(b"\x4C\x8D\x8B\x00\x40\x00\x00")
                a.mov_rax_rva64(0x3130)
                a.emit(b"\x89\x44\x24\x20")
                a.mov_reg_imm64(RAX, 0x1200)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, 0x3140)
                a.mov_rsp_off_reg(0x30, RAX)
                a.emit(b"\x48\x8D\x83\x00\x00\x01\x00")
                a.mov_rsp_off_reg(0x38, RAX)
                a.call_iat(iat["RtlDecompressFragment"])
                if fmt_code == 2:
                    a.fail_if_nonzero_eax(13, "epilog")
                    a.emit(b"\x48\x8B\x83\x00\xE0\x00\x00")
                    a.emit(b"\x48\x3B\x83\x00\x12\x00\x00")
                    a.jz("frag_lznt1_ok")
                    a.mov_reg_imm64(RAX, 0xC0000B46)
                    a.jmp_label("epilog")
                    a.label("frag_lznt1_ok")
                else:
                    a.cmp_eax_imm32(0xC000025F)
                    a.jz(f"frag_xpress_unsup_ok_{fmt_code}")
                    a.mov_reg_imm64(RAX, 0xC0000B47)
                    a.jmp_label("epilog")
                    a.label(f"frag_xpress_unsup_ok_{fmt_code}")

            # 3) ExEnumHandleTable: skip unlocked empty slot (LowValue == 1 at handle 0x4) AND preserve caller XMM6!
            a.mov_reg_imm64(RAX, 0x10)
            a.mov_rva64_rax(0x3200)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3208)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3310)
            a.mov_reg_imm64(RAX, 0xFFFF800011220001)
            a.mov_rva64_rax(0x3320)
            a.mov_reg_imm64(RAX, 0xFFFF800033440001)
            a.mov_rva64_rax(0x3330)

            a.lea_reg_rva(RCX, 0x3080)
            a.emit(b"\x0F\x10\x31")  # movups xmm6, [rcx]
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "enum_cb_clobber_xmm6")
            a.lea_reg_rva(R8, 0x3400)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExEnumHandleTable"])

            a.lea_reg_rva(RCX, 0x3090)
            a.emit(b"\x0F\x11\x31")  # movups [rcx], xmm6
            a.mov_rax_rva64(0x3090)
            a.mov_reg_imm64(RCX, 0xDEADBEEF55667788)
            a.cmp_rax_reg(RCX)
            a.jz("xmm6_lo_ok")
            a.mov_reg_imm64(RAX, 0xC0000B48)
            a.jmp_label("epilog")
            a.label("xmm6_lo_ok")
            a.mov_rax_rva64(0x3098)
            a.mov_reg_imm64(RCX, 0xCAFEBABE11223344)
            a.cmp_rax_reg(RCX)
            a.jz("xmm6_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000B49)
            a.jmp_label("epilog")
            a.label("xmm6_hi_ok")

            a.mov_rax_rva64(0x3400)
            a.cmp_eax_imm32(2)
            a.jz("enum_count_2_ok")
            a.mov_reg_imm64(RAX, 0xC0000B4A)
            a.jmp_label("epilog")
            a.label("enum_count_2_ok")
            a.mov_rax_rva64(0x3408)
            a.cmp_eax_imm32(0x8)
            a.jz("enum_first_8_ok")
            a.mov_reg_imm64(RAX, 0xC0000B4B)
            a.jmp_label("epilog")
            a.label("enum_first_8_ok")

            # 4) 2 MB PDE.PS=1 cross-engine visibility, reserved bit-13 #PF, and PS=0 4 KB PT split restoration!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x400000)
            a.mov_reg_imm64(R8, 0x324D4C50)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_imm64(RCX, 0x1FFFFF)
            a.emit(b"\x48\x01\xC8")
            a.mov_reg_imm64(RCX, ~0x1FFFFF & 0xFFFFFFFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RAX, 0x4B345F4F52494721)
            a.emit(b"\x49\x89\x84\x24\x00\x20\x00\x00")

            a.mov_reg_imm64(RCX, 0x200000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.mov_reg_imm64(R9, 0x200000)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_imm64(RAX, 0x55AA778811223344)
            a.emit(b"\x49\x89\x85\x00\x50\x10\x00")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(RBX, RAX)

            a.mov_rax_rva64(iat["MmPdeBase"])
            a.emit(b"\x4C\x8B\x30")
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x15")
            a.mov_reg_imm64(RCX, 0x7FFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.emit(b"\x48\xC1\xE0\x03")
            a.emit(b"\x49\x01\xC6")
            a.emit(b"\x4D\x8B\x3E")

            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\x83\x00\x00\x00")
            a.emit(b"\x49\x89\x06")
            a.emit(b"\x41\x0F\x01\x3C\x24")

            a.lea_reg_label(RCX, "cross_engine_lp_callout")
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 0x10000)
            a.mov_reg_imm64(R9, 1)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeExpandKernelStackAndCalloutEx"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.emit(b"\x49\x8B\x85\x00\x50\x10\x00")
            a.mov_reg_imm64(RCX, 0x9988776655443322)
            a.cmp_rax_reg(RCX)
            a.jz("cross_engine_lp_ok")
            a.mov_reg_imm64(RAX, 0xC0000B4C)
            a.jmp_label("epilog")
            a.label("cross_engine_lp_ok")

            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\x83\x20\x00\x00")
            a.emit(b"\x49\x89\x06")
            a.emit(b"\x41\x0F\x01\x3C\x24")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("rsvd_bit13_invalid_ok")
            a.mov_reg_imm64(RAX, 0xC0000B4D)
            a.jmp_label("epilog")
            a.label("rsvd_bit13_invalid_ok")

            a.label("try_rsvd_pde_begin")
            a.emit(b"\x49\x8B\x04\x24")
            a.mov_reg_imm64(RAX, 0xC0000B4E)
            a.jmp_label("epilog")
            a.label("try_rsvd_pde_end")

            a.label("except_rsvd_pde")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("rsvd_bit13_pf_ok")
            a.mov_reg_imm64(RAX, 0xC0000B4F)
            a.jmp_label("epilog")
            a.label("rsvd_bit13_pf_ok")

            a.emit(b"\x4D\x89\x3E")
            a.emit(b"\x41\x0F\x01\x3C\x24")
            a.emit(b"\x49\x8B\x84\x24\x00\x20\x00\x00")
            a.mov_reg_imm64(RCX, 0x4B345F4F52494721)
            a.cmp_rax_reg(RCX)
            a.jz("ps0_split_restore_ok")
            a.mov_reg_imm64(RAX, 0xC0000B50)
            a.jmp_label("epilog")
            a.label("ps0_split_restore_ok")

            # 5) ICEBP (0xF1 / INT1) inside __try/__except(1) MUST raise STATUS_SINGLE_STEP (0x80000004), NOT #UD!
            a.label("try_icebp_seh_begin")
            a.emit(b"\xF1")
            a.mov_reg_imm64(RAX, 0xC0000B51)
            a.jmp_label("epilog")
            a.label("try_icebp_seh_end")

            a.label("except_icebp_seh")
            a.cmp_eax_imm32(0x80000004)
            a.jz("icebp_seh_ok")
            a.mov_reg_imm64(RAX, 0xC0000B52)
            a.jmp_label("epilog")
            a.label("icebp_seh_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            a.label("enum_cb_clobber_xmm6")
            a.sub_rsp(0x28)
            a.emit(b"\x0F\x57\xF6")
            a.emit(b"\x49\x8B\x01")
            a.test_rax_rax()
            a.jnz("cb_not_first")
            a.emit(b"\x4D\x89\x41\x08")
            a.label("cb_not_first")
            a.emit(b"\x49\xFF\x01")
            a.call_iat(iat["ExUnlockHandleTableEntry"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("cross_engine_lp_callout")
            a.emit(b"\x48\x8B\x81\x00\x50\x10\x00")
            a.mov_reg_imm64(RDX, 0x55AA778811223344)
            a.cmp_rax_reg(RDX)
            a.jnz("callout_done")
            a.mov_reg_imm64(RAX, 0x9988776655443322)
            a.emit(b"\x48\x89\x81\x00\x50\x10\x00")
            a.label("callout_done")
            a.ret()
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            codes = [(prolog_size, 0xB2), (9, 0xF0), (7, 0xE0), (5, 0xD0), (3, 0xC0), (1, 0x30)]
            hdr = bytearray([0x09, prolog_size, len(codes), 0x00])
            for off, op in codes:
                hdr.extend([off, op])
            tail = bytearray(4 + 4 + 32)
            struct.pack_into("<II", tail, 0, iat["__C_specific_handler"], 2)
            struct.pack_into("<IIII", tail, 8, a.labels["try_rsvd_pde_begin"], a.labels["try_rsvd_pde_end"], 1, a.labels["except_rsvd_pde"])
            struct.pack_into("<IIII", tail, 24, a.labels["try_icebp_seh_begin"], a.labels["try_icebp_seh_end"], 1, a.labels["except_icebp_seh"])
            return bytes(hdr) + bytes(tail), [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))

    def test_gdb_va2pa_on_2mb_large_page_and_icebp_int1_trap(self) -> None:
        imports = [
            "MmPdeBase",
            "ExAllocatePoolWithTag",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmGetPhysicalAddress",
        ]
        rvas: dict[str, int] = {}

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x30)

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x400000)
            a.mov_reg_imm64(R8, 0x47444250)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.mov_reg_imm64(RCX, 0x1FFFFF)
            a.emit(b"\x48\x01\xC8")
            a.mov_reg_imm64(RCX, ~0x1FFFFF & 0xFFFFFFFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(R12, RAX)
            a.mov_rva64_rax(0x3050)

            a.mov_reg_imm64(RCX, 0x200000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.mov_reg_imm64(R9, 0x200000)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(RBX, RAX)
            a.mov_rva64_rax(0x3058)

            a.mov_rax_rva64(iat["MmPdeBase"])
            a.emit(b"\x4C\x8B\x28")
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x15")
            a.mov_reg_imm64(RCX, 0x7FFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.emit(b"\x48\xC1\xE0\x03")
            a.emit(b"\x49\x01\xC5")
            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\x83\x00\x00\x00")
            a.emit(b"\x49\x89\x45\x00")
            a.emit(b"\x41\x0F\x01\x3C\x24")

            a.label("icebp_site")
            a.emit(b"\xF1")
            a.label("after_icebp")
            a.xor_reg_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            rvas["icebp_site"] = a.labels["icebp_site"]
            rvas["after_icebp"] = a.labels["after_icebp"]
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_path = tdir / "synth_gdb_lp_icebp.sys"
            drv_path.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir()
            sum_path = tdir / "summary.json"
            log_fh = (tdir / "gdb.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_path),
                    "--offline",
                    "--max-seconds",
                    "25",
                    "--gdb",
                    str(port),
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(sum_path),
                ],
                cwd=str(tdir),
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", port))
                        break
                    except OSError:
                        time.sleep(0.05)

                with sock:
                    sock.sendall(_rsp_pack("p10"))
                    drv_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0] - 0x1000

                    sock.sendall(_rsp_pack("c"))
                    stop_pkt = _rsp_recv_packet(sock)
                    self.assertTrue(stop_pkt.startswith("T05"), f"Expected T05 on ICEBP, got {stop_pkt}")
                    sock.sendall(_rsp_pack("p10"))
                    rip_icebp = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_icebp, drv_base + rvas["icebp_site"])

                    sock.sendall(_rsp_pack(f"m{drv_base + 0x3050:x},10"))
                    chunk_va, large_pa = struct.unpack("<QQ", bytes.fromhex(_rsp_recv_packet(sock)))
                    probe_va = chunk_va + 0x135790
                    expected_pa = large_pa + 0x135790
                    mon_cmd = f"va2pa 0x{probe_va:x}"
                    sock.sendall(_rsp_pack("qRcmd," + mon_cmd.encode("ascii").hex()))
                    mon_out = bytes.fromhex(_rsp_recv_packet(sock)).decode("ascii", errors="replace")
                    self.assertIn("2MB Large Page PDE.PS=1", mon_out, mon_out)
                    self.assertIn(f"pa=0x{expected_pa:016x}", mon_out.lower(), mon_out)

                    next_rip_hex = struct.pack("<Q", drv_base + rvas["after_icebp"]).hex()
                    sock.sendall(_rsp_pack(f"P10={next_rip_hex}"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                rc = proc.wait(timeout=15)
                log_fh.close()
                self.assertEqual(rc, 0)
                summary = json.loads(sum_path.read_text(encoding="utf-8"))
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            finally:
                if not log_fh.closed:
                    log_fh.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
