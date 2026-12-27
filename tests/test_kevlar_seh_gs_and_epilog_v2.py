#!/usr/bin/env python3
"""Regression tests for __GSHandlerCheck_SEH body classification, GS trailer validation,
version 2 UWOP_EPILOG multi-epilog / Zydis emulation, and UWOP_SET_FPREG prolog parity."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, RBP, RDI, RSP, R8, R9, Asm64, KevlarTestBase
    from .test_kevlar_pe_loader_and_seh import (
        DRIVER_BASE_UC,
        _build_custom_sys,
        _emit_csh_thunk,
        _make_scope_unwind,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, RBP, RDI, RSP, R8, R9, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_pe_loader_and_seh import (  # type: ignore[no-redef]
        DRIVER_BASE_UC,
        _build_custom_sys,
        _emit_csh_thunk,
        _make_scope_unwind,
    )

DATA_RVA = 0x3000
CONTEXT_SIZE = 0x4D0
OFF_RSP = 0x98
OFF_RBX = 0x90
OFF_RBP = 0xA0
OFF_RDI = 0xB0
OFF_RIP = 0xF8


def _make_gs_scope_unwind(
    handler_rva: int,
    prolog_size: int,
    codes: list[tuple[int, int]],
    scopes: list[tuple[int, int, int, int]],
    gs_trailer: bytes = b"",
    flags: int = 0x01,
) -> bytes:
    cnt = len(codes)
    unw = bytearray([(flags << 3) | 1, prolog_size, cnt, 0])
    for off, op in codes:
        unw.extend(bytes([off, op]))
    if cnt & 1:
        unw.extend(b"\x00\x00")
    unw.extend(struct.pack("<I", handler_rva))
    unw.extend(struct.pack("<I", len(scopes)))
    for begin_rva, end_rva, h_addr, jmp_target in scopes:
        unw.extend(struct.pack("<IIII", begin_rva, end_rva, h_addr, jmp_target))
    unw.extend(gs_trailer)
    return bytes(unw)


def _emit_call_rel(a: Asm64, label_name: str) -> None:
    a.emit(b"\xE8")
    a._fixups.append((len(a.buf), label_name, "rel32"))
    a.emit(b"\x00\x00\x00\x00")


def _emit_mov_reg_mem_rsp(a: Asm64, dst: int, disp: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0)
    a.emit(bytes([rex, 0x8B, 0x44 | ((dst & 7) << 3), 0x24, disp & 0xFF]))


def _emit_lea_rsp_rsp(a: Asm64, disp: int) -> None:
    a.emit(bytes([0x48, 0x8D, 0x64, 0x24, disp & 0xFF]))


def _emit_mem_write_imm64(a: Asm64, base_reg: int, disp: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    rex = 0x48 | (0x01 if base_reg >= 8 else 0)
    if disp < 0x80:
        a.emit(bytes([rex, 0x89, 0x40 | (base_reg & 7), disp]))
    else:
        a.emit(bytes([rex, 0x89, 0x80 | (base_reg & 7)]) + struct.pack("<I", disp))


def _emit_mem_read_cmp_imm64(a: Asm64, base_reg: int, disp: int, expected: int, fail_label: str) -> None:
    rex = 0x48 | (0x01 if base_reg >= 8 else 0)
    if disp < 0x80:
        a.emit(bytes([rex, 0x8B, 0x40 | (base_reg & 7), disp]))
    else:
        a.emit(bytes([rex, 0x8B, 0x80 | (base_reg & 7)]) + struct.pack("<I", disp))
    a.mov_reg_imm64(RCX, expected)
    a.cmp_rax_reg(RCX)
    a.jnz(fail_label)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSehGsAndEpilogV2(KevlarTestBase):
    def test_01_gs_handler_check_seh_2hop_thunk_4b_trailer(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry_begin")
            a.sub_rsp(0x28)
            a.label("entry_prolog_end")
            a.label("try_begin")
            a.emit(b"\xCC")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000A01)
            a.jmp_label("entry_epilog")
            a.label("entry_except")
            a.cmp_eax_imm32(0x80000003)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000A02)
            a.jmp_label("entry_epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("entry_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("entry_end")

            # Statically linked __GSHandlerCheck_SEH with early ret (tests HandlerRt bounds!)
            a.label("gs_seh_begin")
            a.sub_rsp(0x28)
            a.emit(b"\x48\x85\xC9")  # test rcx, rcx
            a.jnz("gs_seh_body")
            a.add_rsp(0x28)
            a.ret()
            a.label("gs_seh_body")
            _emit_call_rel(a, "gs_common")
            _emit_call_rel(a, "csh_hop1")
            a.add_rsp(0x28)
            a.ret()
            a.label("gs_seh_end")

            a.label("gs_common")
            a.xor_reg_reg(RAX)
            a.ret()

            # 2-hop thunk: E9 -> FF 25 [iat___C_specific_handler]
            a.label("csh_hop1")
            a.jmp_label("csh_hop2")
            a.label("csh_hop2")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return a.labels["entry_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            p = a.labels["entry_prolog_end"] - a.labels["entry_begin"]
            # Negative cookie offset (-0x80) with EHandler flag (0x1)
            gs_trailer = struct.pack("<I", 0xFFFFFF81)
            entry_unw = _make_gs_scope_unwind(
                a.labels["gs_seh_begin"],
                p,
                [(p, 0x42)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["entry_except"])],
                gs_trailer=gs_trailer,
            )
            gs_unw_rva = unwind_rva + len(entry_unw)
            gs_unw = bytes([0x01, 4, 1, 0, 4, 0x42, 0, 0])
            return entry_unw + gs_unw, [
                (a.labels["entry_begin"], a.labels["entry_end"], unwind_rva),
                (a.labels["gs_seh_begin"], a.labels["gs_seh_end"], gs_unw_rva),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_02_gs_handler_check_seh_iat_call_12b_aligned_trailer(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry_begin")
            a.sub_rsp(0x28)
            a.label("entry_prolog_end")
            a.label("try_begin")
            a.emit(b"\xCC")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000A11)
            a.jmp_label("entry_epilog")
            a.label("entry_except")
            a.cmp_eax_imm32(0x80000003)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000A12)
            a.jmp_label("entry_epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("entry_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("entry_end")

            a.label("gs_seh_begin")
            a.sub_rsp(0x28)
            _emit_call_rel(a, "gs_common")
            a.call_iat(iat["__C_specific_handler"])
            a.add_rsp(0x28)
            a.ret()
            a.label("gs_seh_end")

            a.label("gs_common")
            a.xor_reg_reg(RAX)
            a.ret()
            return a.labels["entry_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            p = a.labels["entry_prolog_end"] - a.labels["entry_begin"]
            # HasAlignment (0x4) | EHandler (0x1), AlignedBaseOffset=-0x20, Alignment=32
            gs_trailer = struct.pack("<IiI", 0x00000005, -0x20, 32)
            entry_unw = _make_gs_scope_unwind(
                a.labels["gs_seh_begin"],
                p,
                [(p, 0x42)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["entry_except"])],
                gs_trailer=gs_trailer,
            )
            return entry_unw, [(a.labels["entry_begin"], a.labels["entry_end"], unwind_rva)]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_03_gs_handler_check_seh_truncated_trailer_rejected(self) -> None:
        for case_name, tail_bytes in (
            ("missing_4b_trailer", b""),
            ("truncated_12b_aligned_trailer", struct.pack("<Ii", 0x00000005, -0x20)),
        ):
            with self.subTest(case=case_name):
                imports = ["__C_specific_handler"]

                def build_code(a: Asm64, iat: dict[str, int]) -> int:
                    a.label("outer_begin")
                    a.sub_rsp(0x28)
                    a.label("outer_prolog_end")
                    a.label("outer_try_begin")
                    _emit_call_rel(a, "inner_begin")
                    a.label("outer_try_end")
                    a.mov_reg_imm64(RAX, 0xC0000B01)
                    a.jmp_label("outer_epilog")
                    a.label("outer_except")
                    a.cmp_eax_imm32(0x80000003)
                    a.jz("outer_ok")
                    a.mov_reg_imm64(RAX, 0xC0000B02)
                    a.jmp_label("outer_epilog")
                    a.label("outer_ok")
                    a.xor_reg_reg(RAX)
                    a.label("outer_epilog")
                    a.add_rsp(0x28)
                    a.ret()
                    a.label("outer_end")

                    a.label("inner_begin")
                    a.sub_rsp(0x28)
                    a.label("inner_prolog_end")
                    a.label("inner_try_begin")
                    a.emit(b"\xCC")
                    a.label("inner_try_end")
                    a.jmp_label("inner_epilog")
                    a.label("inner_bad_except")
                    a.mov_reg_imm64(RAX, 0xC0000B99)
                    a.label("inner_epilog")
                    a.add_rsp(0x28)
                    a.ret()
                    a.label("inner_end")

                    a.label("gs_seh_stub")
                    a.sub_rsp(0x28)
                    _emit_call_rel(a, "gs_common")
                    a.call_iat(iat["__C_specific_handler"])
                    a.add_rsp(0x28)
                    a.ret()
                    a.label("gs_common")
                    a.xor_reg_reg(RAX)
                    a.ret()
                    _emit_csh_thunk(a, iat)
                    return a.labels["outer_begin"]

                placed: dict[str, bytes] = {}

                def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
                    outer_p = a.labels["outer_prolog_end"] - a.labels["outer_begin"]
                    outer_unw = _make_scope_unwind(
                        a.labels["csh_thunk"],
                        outer_p,
                        [(outer_p, 0x42)],
                        [(a.labels["outer_try_begin"], a.labels["outer_try_end"], 1, a.labels["outer_except"])],
                    )
                    inner_p = a.labels["inner_prolog_end"] - a.labels["inner_begin"]
                    inner_unw = _make_gs_scope_unwind(
                        a.labels["gs_seh_stub"],
                        inner_p,
                        [(inner_p, 0x42)],
                        [(a.labels["inner_try_begin"], a.labels["inner_try_end"], 1, a.labels["inner_bad_except"])],
                        gs_trailer=tail_bytes,
                    )
                    inner_rva = 0x5000 - len(inner_unw)
                    placed["inner_unw"] = inner_unw
                    return outer_unw, [
                        (a.labels["outer_begin"], a.labels["outer_end"], unwind_rva),
                        (a.labels["inner_begin"], a.labels["inner_end"], inner_rva),
                    ]

                sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
                blob = placed["inner_unw"]
                patched = bytearray(sys_bytes)
                # .pdata sits at file offset 0x3400..0x4400 (VA 0x4000..0x5000 == ModSize).
                patched[0x4400 - len(blob) : 0x4400] = blob
                with tempfile.TemporaryDirectory() as tmp:
                    _, summary = self.run_kevlar(Path(tmp), bytes(patched))
                    self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_04_plain_gshandler_check_negative_control(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("outer_begin")
            a.sub_rsp(0x28)
            a.label("outer_prolog_end")
            a.label("outer_try_begin")
            _emit_call_rel(a, "inner_begin")
            a.label("outer_try_end")
            a.mov_reg_imm64(RAX, 0xC0000C01)
            a.jmp_label("outer_epilog")
            a.label("outer_except")
            a.cmp_eax_imm32(0x80000003)
            a.jz("outer_ok")
            a.mov_reg_imm64(RAX, 0xC0000C02)
            a.jmp_label("outer_epilog")
            a.label("outer_ok")
            a.xor_reg_reg(RAX)
            a.label("outer_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("outer_end")

            a.label("inner_begin")
            a.sub_rsp(0x28)
            a.label("inner_prolog_end")
            a.label("inner_try_begin")
            a.emit(b"\xCC")
            a.label("inner_try_end")
            a.jmp_label("inner_epilog")
            a.label("inner_bad_except")
            a.mov_reg_imm64(RAX, 0xC0000C99)
            a.label("inner_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("inner_end")

            # Plain __GSHandlerCheck: only calls __GSHandlerCheckCommon, never __C_specific_handler
            a.label("plain_gs_handler")
            a.sub_rsp(0x28)
            _emit_call_rel(a, "gs_common")
            a.mov_reg_imm64(RAX, 1)
            a.add_rsp(0x28)
            a.ret()
            a.label("gs_common")
            a.xor_reg_reg(RAX)
            a.ret()
            _emit_csh_thunk(a, iat)
            return a.labels["outer_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            outer_p = a.labels["outer_prolog_end"] - a.labels["outer_begin"]
            outer_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                outer_p,
                [(outer_p, 0x42)],
                [(a.labels["outer_try_begin"], a.labels["outer_try_end"], 1, a.labels["outer_except"])],
            )
            inner_p = a.labels["inner_prolog_end"] - a.labels["inner_begin"]
            # Crafted SCOPE_TABLE-like bytes + valid 4B GS trailer
            inner_unw = _make_gs_scope_unwind(
                a.labels["plain_gs_handler"],
                inner_p,
                [(inner_p, 0x42)],
                [(a.labels["inner_try_begin"], a.labels["inner_try_end"], 1, a.labels["inner_bad_except"])],
                gs_trailer=struct.pack("<I", 0x00000041),
            )
            return outer_unw + inner_unw, [
                (a.labels["outer_begin"], a.labels["outer_end"], unwind_rva),
                (a.labels["inner_begin"], a.labels["inner_end"], unwind_rva + len(outer_unw)),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_05_v2_epilog_multi_mid_tail_call_and_rtl_virtual_unwind(self) -> None:
        imports = ["__C_specific_handler", "RtlLookupFunctionEntry", "RtlVirtualUnwind"]
        want_rbx = 0x1122334455667788
        want_rdi = 0xAABBCCDDEEFF0011
        fake_ret = DRIVER_BASE_UC + 0x1234

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("root_begin")
            a.push_reg(RBX)
            a.push_reg(RDI)
            a.sub_rsp(0x38)
            a.label("root_prolog_end")

            a.mov_reg_imm64(RBX, want_rbx)
            a.mov_reg_imm64(RDI, want_rdi)
            a.mov_reg_reg(RAX, RSP)
            a.mov_rva64_rax(DATA_RVA + 0x00)  # saved outer RSP

            # Phase A: mid-function v2 epilog (Codes[0].OpInfo == 0)
            a.label("try_a_begin")
            _emit_call_rel(a, "ep_a_begin")
            a.label("try_a_end")
            a.mov_reg_imm64(RAX, 0xC0000D01)
            a.jmp_label("root_epilog")
            a.label("except_a")
            a.emit(b"\x9C\x48\x81\x24\x24\xFF\xFE\xFF\xFF\x9D")  # clear TF
            a.cmp_eax_imm32(0x80000004)  # STATUS_SINGLE_STEP
            a.jnz("fail_a")
            a.mov_reg_imm64(RCX, want_rbx)
            a.mov_reg_reg(RAX, RBX)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_a_rbx")
            a.mov_reg_imm64(RCX, want_rdi)
            a.mov_reg_reg(RAX, RDI)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_a_rdi")
            a.mov_rax_rva64(DATA_RVA + 0x00)
            a.emit(b"\x48\x39\xC4")  # cmp rsp, rax
            a.jnz("fail_a_rsp")
            a.jmp_label("phase_b")
            a.label("fail_a")
            a.mov_reg_imm64(RAX, 0xC0000D02)
            a.jmp_label("root_epilog")
            a.label("fail_a_rbx")
            a.mov_reg_imm64(RAX, 0xC0000D03)
            a.jmp_label("root_epilog")
            a.label("fail_a_rdi")
            a.mov_reg_imm64(RAX, 0xC0000D04)
            a.jmp_label("root_epilog")
            a.label("fail_a_rsp")
            a.mov_reg_imm64(RAX, 0xC0000D05)
            a.jmp_label("root_epilog")

            # Phase B: tail-call v2 epilog (Codes[0].OpInfo == 1, jmp [rip+disp])
            a.label("phase_b")
            a.mov_reg_imm64(RBX, want_rbx)
            a.mov_reg_imm64(RDI, want_rdi)
            a.label("try_b_begin")
            _emit_call_rel(a, "ep_b_begin")
            a.label("try_b_end")
            a.mov_reg_imm64(RAX, 0xC0000D11)
            a.jmp_label("root_epilog")
            a.label("except_b")
            a.emit(b"\x9C\x48\x81\x24\x24\xFF\xFE\xFF\xFF\x9D")  # clear TF
            a.cmp_eax_imm32(0x80000004)  # STATUS_SINGLE_STEP
            a.jnz("fail_b")
            a.mov_reg_imm64(RCX, want_rbx)
            a.mov_reg_reg(RAX, RBX)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_b_rbx")
            a.mov_rax_rva64(DATA_RVA + 0x00)
            a.emit(b"\x48\x39\xC4")  # cmp rsp, rax
            a.jnz("fail_b_rsp")
            a.jmp_label("phase_c")
            a.label("fail_b")
            a.mov_reg_imm64(RAX, 0xC0000D12)
            a.jmp_label("root_epilog")
            a.label("fail_b_rbx")
            a.mov_reg_imm64(RAX, 0xC0000D13)
            a.jmp_label("root_epilog")
            a.label("fail_b_rsp")
            a.mov_reg_imm64(RAX, 0xC0000D14)
            a.jmp_label("root_epilog")

            # Phase C: direct guest RtlVirtualUnwind on ep_a mid-function epilog
            a.label("phase_c")
            a.lea_reg_label(RCX, "ep_a_mid_ep_fault")
            a.lea_reg_rva(RDX, DATA_RVA + 0x100)  # ImageBase out
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.test_rax_rax()
            a.jnz("have_rf_c")
            a.mov_reg_imm64(RAX, 0xC0000D21)
            a.jmp_label("root_epilog")
            a.label("have_rf_c")
            a.mov_reg_reg(R9, RAX)  # FunctionEntry

            # Populate CONTEXT at DATA_RVA + 0x200 and fake stack at DATA_RVA + 0x800
            a.lea_reg_rva(RBX, DATA_RVA + 0x200)
            a.lea_reg_rva(RDI, DATA_RVA + 0x800)
            _emit_mem_write_imm64(a, RBX, OFF_RBX, 0xBAD0BAD0BAD0BAD0)
            _emit_mem_write_imm64(a, RBX, OFF_RDI, 0xDEADDEADDEADDEAD)
            a.mov_reg_reg(RAX, RDI)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RSP))  # Ctx.Rsp = fake_stack
            _emit_mem_write_imm64(a, RDI, 0x18, want_rbx)   # [rsp+0x18] saved RBX (mov rbx,[rsp+0x18])
            _emit_mem_write_imm64(a, RDI, 0x20, want_rdi)   # [rsp+0x20] saved RDI (pop rdi after lea rsp,[rsp+0x20])
            _emit_mem_write_imm64(a, RDI, 0x28, fake_ret)   # return addr after pop rdi

            # Call RtlVirtualUnwind(1, ImageBase, ControlPc, Rf, &Ctx, &HandlerData, &EstFrame, NULL)
            a.mov_reg_imm64(RCX, 1)  # UNW_FLAG_EHANDLER
            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "ep_a_mid_ep_fault")
            a.mov_rsp_off_reg(0x20, RBX)  # ContextRecord
            a.lea_reg_rva(RAX, DATA_RVA + 0x110)
            a.mov_rsp_off_reg(0x28, RAX)  # HandlerData
            a.lea_reg_rva(RAX, DATA_RVA + 0x120)
            a.mov_rsp_off_reg(0x30, RAX)  # EstablisherFrame
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)  # ContextPointers = NULL
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jz("c_handler_ok")
            a.mov_reg_imm64(RAX, 0xC0000D22)
            a.jmp_label("root_epilog")
            a.label("c_handler_ok")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RIP, fake_ret, "fail_c_rip")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RBX, want_rbx, "fail_c_rbx")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RDI, want_rdi, "fail_c_rdi")
            a.lea_reg_rva(RCX, DATA_RVA + 0x830)
            a.emit(b"\x48\x8B\x83" + struct.pack("<I", OFF_RSP))
            a.cmp_rax_reg(RCX)
            a.jnz("fail_c_rsp")
            a.mov_rax_rva64(DATA_RVA + 0x120)
            a.cmp_rax_reg(RDI)  # EstFrame == pre-epilog RSP
            a.jnz("fail_c_est")

            a.xor_reg_reg(RAX)
            a.jmp_label("root_epilog")
            a.label("fail_c_rip")
            a.mov_reg_imm64(RAX, 0xC0000D23)
            a.jmp_label("root_epilog")
            a.label("fail_c_rbx")
            a.mov_reg_imm64(RAX, 0xC0000D24)
            a.jmp_label("root_epilog")
            a.label("fail_c_rdi")
            a.mov_reg_imm64(RAX, 0xC0000D25)
            a.jmp_label("root_epilog")
            a.label("fail_c_rsp")
            a.mov_reg_imm64(RAX, 0xC0000D26)
            a.jmp_label("root_epilog")
            a.label("fail_c_est")
            a.mov_reg_imm64(RAX, 0xC0000D27)

            a.label("root_epilog")
            a.add_rsp(0x38)
            a.pop_reg(RDI)
            a.pop_reg(RBX)
            a.ret()
            a.label("root_end")

            # Function A: mid-function v2 epilog (Codes[0].OpInfo == 0)
            a.label("ep_a_begin")
            a.push_reg(RDI)
            a.sub_rsp(0x20)
            a.mov_rsp_off_reg(0x18, RBX)
            a.label("ep_a_prolog_end")
            a.mov_reg_imm64(RBX, 0xDEAD111122223333)
            a.mov_reg_imm64(RDI, 0xDEAD444455556666)
            # Arm TF so #DB fires on a real instruction inside the epilog (no INT3!)
            a.emit(b"\x9C\x48\x81\x0C\x24\x00\x01\x00\x00\x9D")
            a.label("ep_a_mid_ep_start")
            a.emit(b"\x66\x90")  # 2-byte nop
            a.label("ep_a_mid_ep_fault")
            _emit_mov_reg_mem_rsp(a, RBX, 0x18)
            a.emit(b"\x0F\x1F\x40\x00")  # 4-byte nop
            _emit_lea_rsp_rsp(a, 0x20)
            a.pop_reg(RDI)
            a.ret()
            a.label("ep_a_mid_ep_end")
            # Trailing unreachable padding so mid-function epilog has OffFromEnd > 0
            a.emit(b"\x90\x90\x90\x90\xC3")
            a.label("ep_a_end")

            # Function B: tail-call v2 epilog at end of function (Codes[0].OpInfo == 1)
            a.label("ep_b_begin")
            a.sub_rsp(0x28)
            a.mov_rsp_off_reg(0x20, RBX)
            a.label("ep_b_prolog_end")
            a.mov_reg_imm64(RBX, 0xBAD0BEEF00001111)
            a.emit(b"\x9C\x48\x81\x0C\x24\x00\x01\x00\x00\x9D")
            a.label("ep_b_ep_start")
            a.emit(b"\x66\x90")
            _emit_mov_reg_mem_rsp(a, RBX, 0x20)
            a.add_rsp(0x28)
            a.emit(b"\xFF\x25" + struct.pack("<i", (DATA_RVA + 0x180) - (a.rva + 6)))
            a.label("ep_b_end")

            _emit_csh_thunk(a, iat)
            return a.labels["root_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            buf = bytearray()
            pdata: list[tuple[int, int, int]] = []

            root_p = a.labels["root_prolog_end"] - a.labels["root_begin"]
            root_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                root_p,
                [(root_p, 0x62), (2, 0x70), (1, 0x30)],  # alloc 0x38, push rdi, push rbx
                [
                    (a.labels["try_a_begin"], a.labels["try_a_end"], 1, a.labels["except_a"]),
                    (a.labels["try_b_begin"], a.labels["try_b_end"], 1, a.labels["except_b"]),
                ],
            )
            pdata.append((a.labels["root_begin"], a.labels["root_end"], unwind_rva + len(buf)))
            buf.extend(root_unw)

            # ep_a: v2 with Codes[0].OpInfo == 0 (no end epilog), Codes[1] points to mid-function epilog
            ep_a_p = a.labels["ep_a_prolog_end"] - a.labels["ep_a_begin"]
            ep_a_len = a.labels["ep_a_mid_ep_end"] - a.labels["ep_a_mid_ep_start"]
            off_from_end = a.labels["ep_a_end"] - a.labels["ep_a_mid_ep_start"]
            ep_a_rva = unwind_rva + len(buf)
            ep_a_codes = [
                (ep_a_len, (0 << 4) | 6),  # UWOP_EPILOG, OpInfo=0
                (off_from_end & 0xFF, (((off_from_end >> 8) & 0x0F) << 4) | 6),
                (5, 0x32),  # alloc 0x20
                (1, 0x70),  # push rdi
            ]
            # UNW_FLAG_EHANDLER covering whole function -> MUST be suppressed in epilog!
            ep_a_unw = bytearray([0x0A, ep_a_p, len(ep_a_codes), 0])
            for co, op in ep_a_codes:
                ep_a_unw.extend(bytes([co, op]))
            ep_a_unw.extend(struct.pack("<I", a.labels["csh_thunk"]))
            ep_a_unw.extend(struct.pack("<I", 1))
            ep_a_unw.extend(struct.pack("<IIII", a.labels["ep_a_begin"], a.labels["ep_a_end"], 1, a.labels["fail_a"]))
            pdata.append((a.labels["ep_a_begin"], a.labels["ep_a_end"], ep_a_rva))
            buf.extend(ep_a_unw)

            # ep_b: v2 with Codes[0].OpInfo == 1 (tail-call epilog at end of function)
            ep_b_p = a.labels["ep_b_prolog_end"] - a.labels["ep_b_begin"]
            ep_b_len = a.labels["ep_b_end"] - a.labels["ep_b_ep_start"]
            ep_b_rva = unwind_rva + len(buf)
            ep_b_unw = bytearray([0x0A, ep_b_p, 2, 0, ep_b_len, (1 << 4) | 6, 4, 0x42])
            ep_b_unw.extend(struct.pack("<I", a.labels["csh_thunk"]))
            ep_b_unw.extend(struct.pack("<I", 1))
            ep_b_unw.extend(struct.pack("<IIII", a.labels["ep_b_begin"], a.labels["ep_b_end"], 1, a.labels["fail_b"]))
            pdata.append((a.labels["ep_b_begin"], a.labels["ep_b_end"], ep_b_rva))
            buf.extend(ep_b_unw)

            return bytes(buf), pdata

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_06_set_fpreg_prolog_boundary_parity(self) -> None:
        imports = ["__C_specific_handler", "RtlLookupFunctionEntry", "RtlVirtualUnwind"]
        garbage_rbp = 0xDEADBEEFDEADBEEF
        saved_rbp = 0x0102030405060708
        fake_ret = DRIVER_BASE_UC + 0x1555

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("root_begin")
            a.push_reg(RBP)
            a.sub_rsp(0x30)
            a.label("root_prolog_end")
            a.mov_reg_reg(RAX, RSP)
            a.mov_rva64_rax(DATA_RVA + 0x00)

            # Live SehDispatch test at +0x05 (before lea rbp) with garbage RBP!
            a.mov_reg_imm64(RBP, garbage_rbp)
            a.label("try_p5_begin")
            _emit_call_rel(a, "fp_p5_begin")
            a.label("try_p5_end")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("root_epilog")
            a.label("except_p5")
            a.cmp_eax_imm32(0x80000003)
            a.jnz("fail_p5")
            a.mov_reg_imm64(RCX, garbage_rbp)
            a.mov_reg_reg(RAX, RBP)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_p5_rbp")
            a.mov_rax_rva64(DATA_RVA + 0x00)
            a.emit(b"\x48\x39\xC4")
            a.jnz("fail_p5_rsp")
            a.jmp_label("live_p10")
            a.label("fail_p5")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("root_epilog")
            a.label("fail_p5_rbp")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("root_epilog")
            a.label("fail_p5_rsp")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("root_epilog")

            # Live SehDispatch test at +0x0A (after lea rbp) -> inner handler must NOT fire
            a.label("live_p10")
            a.mov_reg_imm64(RBP, saved_rbp)
            a.label("try_p10_begin")
            _emit_call_rel(a, "fp_p10_begin")
            a.label("try_p10_end")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("root_epilog")
            a.label("except_p10")
            a.cmp_eax_imm32(0x80000003)
            a.jnz("fail_p10")
            a.mov_reg_imm64(RCX, saved_rbp)
            a.mov_reg_reg(RAX, RBP)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_p10_rbp")
            a.mov_rax_rva64(DATA_RVA + 0x00)
            a.emit(b"\x48\x39\xC4")
            a.jnz("fail_p10_rsp")
            a.jmp_label("live_body")
            a.label("fail_p10")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("root_epilog")
            a.label("fail_p10_rbp")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("root_epilog")
            a.label("fail_p10_rsp")
            a.mov_reg_imm64(RAX, 0xC0000E14)
            a.jmp_label("root_epilog")

            # Live SehDispatch test at +0x0B (body >= SizeOfProlog) -> inner handler MUST fire
            a.label("live_body")
            a.mov_reg_imm64(RBP, saved_rbp)
            _emit_call_rel(a, "fp_body_begin")
            a.cmp_eax_imm32(0x55AA1234)
            a.jz("direct_api")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("root_epilog")

            # Direct guest RtlVirtualUnwind parity checks at +0x05, +0x0A, +0x0B
            a.label("direct_api")
            a.lea_reg_label(RCX, "fp_body_begin")
            a.lea_reg_rva(RDX, DATA_RVA + 0x100)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.test_rax_rax()
            a.jnz("have_rf")
            a.mov_reg_imm64(RAX, 0xC0000E31)
            a.jmp_label("root_epilog")
            a.label("have_rf")
            a.mov_reg_reg(R9, RAX)
            a.mov_rva64_rax(DATA_RVA + 0x130)

            a.lea_reg_rva(RBX, DATA_RVA + 0x200)
            a.lea_reg_rva(RDI, DATA_RVA + 0x800)  # fake RSP = +0x800 (saved RBP at +0x840, ret at +0x848)
            _emit_mem_write_imm64(a, RDI, 0x40, saved_rbp)
            _emit_mem_write_imm64(a, RDI, 0x48, fake_ret)

            # (1) +0x05: garbage RBP ignored, returns NULL handler
            a.mov_reg_reg(RAX, RDI)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RSP))
            _emit_mem_write_imm64(a, RBX, OFF_RBP, garbage_rbp)
            _emit_mem_write_imm64(a, RBX, OFF_RIP, 0)
            a.mov_reg_imm64(RCX, 1)
            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "fp_body_p5")
            a.mov_rax_rva64(DATA_RVA + 0x130)
            a.mov_reg_reg(R9, RAX)
            a.mov_rsp_off_reg(0x20, RBX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x110)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x120)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jnz("fail_api_1")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RIP, fake_ret, "fail_api_1_rip")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RBP, saved_rbp, "fail_api_1_rbp")
            a.lea_reg_rva(RCX, DATA_RVA + 0x850)
            a.emit(b"\x48\x8B\x83" + struct.pack("<I", OFF_RSP))
            a.cmp_rax_reg(RCX)
            a.jnz("fail_api_1_rsp")

            # (2) +0x0A: after lea rbp, RBP = fake_rsp + 0x20, live RSP corrupted, returns NULL handler
            a.lea_reg_rva(RAX, DATA_RVA + 0x700)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RSP))
            a.lea_reg_rva(RAX, DATA_RVA + 0x820)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RBP))
            _emit_mem_write_imm64(a, RBX, OFF_RIP, 0)
            a.mov_reg_imm64(RCX, 1)
            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "fp_body_p10")
            a.mov_rax_rva64(DATA_RVA + 0x130)
            a.mov_reg_reg(R9, RAX)
            a.mov_rsp_off_reg(0x20, RBX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x110)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x120)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jnz("fail_api_2")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RIP, fake_ret, "fail_api_2_rip")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RBP, saved_rbp, "fail_api_2_rbp")

            # (3) +0x0B: body >= SizeOfProlog, returns non-NULL handler
            a.lea_reg_rva(RAX, DATA_RVA + 0x700)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RSP))
            a.lea_reg_rva(RAX, DATA_RVA + 0x820)
            a.emit(b"\x48\x89\x83" + struct.pack("<I", OFF_RBP))
            _emit_mem_write_imm64(a, RBX, OFF_RIP, 0)
            a.mov_reg_imm64(RCX, 1)
            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "fp_body_fault")
            a.mov_rax_rva64(DATA_RVA + 0x130)
            a.mov_reg_reg(R9, RAX)
            a.mov_rsp_off_reg(0x20, RBX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x110)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x120)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jz("fail_api_3")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RIP, fake_ret, "fail_api_3_rip")
            _emit_mem_read_cmp_imm64(a, RBX, OFF_RBP, saved_rbp, "fail_api_3_rbp")

            a.xor_reg_reg(RAX)
            a.jmp_label("root_epilog")
            a.label("fail_api_1")
            a.mov_reg_imm64(RAX, 0xC0000E41)
            a.jmp_label("root_epilog")
            a.label("fail_api_1_rip")
            a.mov_reg_imm64(RAX, 0xC0000E42)
            a.jmp_label("root_epilog")
            a.label("fail_api_1_rbp")
            a.mov_reg_imm64(RAX, 0xC0000E43)
            a.jmp_label("root_epilog")
            a.label("fail_api_1_rsp")
            a.mov_reg_imm64(RAX, 0xC0000E44)
            a.jmp_label("root_epilog")
            a.label("fail_api_2")
            a.mov_reg_imm64(RAX, 0xC0000E51)
            a.jmp_label("root_epilog")
            a.label("fail_api_2_rip")
            a.mov_reg_imm64(RAX, 0xC0000E52)
            a.jmp_label("root_epilog")
            a.label("fail_api_2_rbp")
            a.mov_reg_imm64(RAX, 0xC0000E53)
            a.jmp_label("root_epilog")
            a.label("fail_api_3")
            a.mov_reg_imm64(RAX, 0xC0000E61)
            a.jmp_label("root_epilog")
            a.label("fail_api_3_rip")
            a.mov_reg_imm64(RAX, 0xC0000E62)
            a.jmp_label("root_epilog")
            a.label("fail_api_3_rbp")
            a.mov_reg_imm64(RAX, 0xC0000E63)

            a.label("root_epilog")
            a.add_rsp(0x30)
            a.pop_reg(RBP)
            a.ret()
            a.label("root_end")

            # fp_p5: int3 at +0x05 (before lea rbp)
            a.label("fp_p5_begin")
            a.push_reg(RBP)           # +0x00 (1B)
            a.sub_rsp(0x40)           # +0x01 (4B)
            a.emit(b"\xCC")           # +0x05 (fault before lea rbp!)
            a.emit(b"\x90\x90\x90\x90\x90")  # +0x06..+0x0A
            a.label("fp_p5_bad_except")
            a.mov_reg_imm64(RAX, 0xC0000E99)
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fp_p5_end")

            # fp_p10: int3 at +0x0A (after lea rbp, still < SizeOfProlog=0x0B)
            a.label("fp_p10_begin")
            a.push_reg(RBP)           # +0x00 (1B)
            a.sub_rsp(0x40)           # +0x01 (4B)
            a.emit(b"\x48\x8D\x6C\x24\x20")  # +0x05 (5B): lea rbp, [rsp+0x20]
            a.emit(b"\xCC")           # +0x0A (fault inside prolog, after lea rbp!)
            a.label("fp_p10_bad_except")
            a.mov_reg_imm64(RAX, 0xC0000E98)
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fp_p10_end")

            # fp_body: valid prolog of 0x0B bytes, fault at +0x0B (body >= SizeOfProlog)
            a.label("fp_body_begin")
            a.push_reg(RBP)           # +0x00 (1B)
            a.sub_rsp(0x40)           # +0x01 (4B)
            a.label("fp_body_p5")
            a.emit(b"\x48\x8D\x6C\x24\x20")  # +0x05 (5B): lea rbp, [rsp+0x20]
            a.label("fp_body_p10")
            a.emit(b"\x90")           # +0x0A (1B)
            a.label("fp_body_fault")
            a.emit(b"\xCC")           # +0x0B (body!)
            a.mov_reg_imm64(RAX, 0xC0000E97)
            a.jmp_label("fp_body_epilog")
            a.label("fp_body_except")
            a.mov_reg_imm64(RAX, 0x55AA1234)
            a.label("fp_body_epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fp_body_end")

            _emit_csh_thunk(a, iat)
            return a.labels["root_begin"]

        def _make_fp_unwind(csh_rva: int, begin_rva: int, end_rva: int, except_rva: int) -> bytes:
            # Version=1, Flags=UNW_FLAG_EHANDLER, SizeOfProlog=0x0B, CountOfCodes=3
            # FrameRegister=RBP(5), FrameOffset=0x20 -> 0x25
            unw = bytearray([0x09, 0x0B, 3, 0x25])
            unw.extend(bytes([0x0A, 0x03]))  # UWOP_SET_FPREG
            unw.extend(bytes([0x05, 0x72]))  # UWOP_ALLOC_SMALL 0x40
            unw.extend(bytes([0x01, 0x50]))  # UWOP_PUSH_NONVOL RBP
            unw.extend(b"\x00\x00")          # align to 4 codes
            unw.extend(struct.pack("<I", csh_rva))
            unw.extend(struct.pack("<I", 1))
            unw.extend(struct.pack("<IIII", begin_rva, end_rva, 1, except_rva))
            return bytes(unw)

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            buf = bytearray()
            pdata: list[tuple[int, int, int]] = []
            root_p = a.labels["root_prolog_end"] - a.labels["root_begin"]
            root_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                root_p,
                [(root_p, 0x52), (1, 0x50)],  # alloc 0x30, push rbp
                [
                    (a.labels["try_p5_begin"], a.labels["try_p5_end"], 1, a.labels["except_p5"]),
                    (a.labels["try_p10_begin"], a.labels["try_p10_end"], 1, a.labels["except_p10"]),
                ],
            )
            pdata.append((a.labels["root_begin"], a.labels["root_end"], unwind_rva + len(buf)))
            buf.extend(root_unw)

            for name, exc in (
                ("fp_p5", "fp_p5_bad_except"),
                ("fp_p10", "fp_p10_bad_except"),
                ("fp_body", "fp_body_except"),
            ):
                u = _make_fp_unwind(a.labels["csh_thunk"], a.labels[f"{name}_begin"], a.labels[f"{name}_end"], a.labels[exc])
                pdata.append((a.labels[f"{name}_begin"], a.labels[f"{name}_end"], unwind_rva + len(buf)))
                buf.extend(u)
            return bytes(buf), pdata

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
