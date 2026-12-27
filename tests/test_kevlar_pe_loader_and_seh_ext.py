#!/usr/bin/env python3
"""Extended Iteration 4 regression tests: ordinal imports, UWOP_SAVE_XMM128 + pool exec unwind,
and EXCEPTION_CONTINUE_SEARCH unwinding to outer frame."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, Asm64, KevlarTestBase
    from .test_kevlar_pe_loader_and_seh import (
        _build_custom_sys,
        _emit_csh_thunk,
        _make_scope_unwind,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_pe_loader_and_seh import (  # type: ignore[no-redef]
        _build_custom_sys,
        _emit_csh_thunk,
        _make_scope_unwind,
    )


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPeLoaderAndSehExt(KevlarTestBase):
    def test_10_ordinal_import_resolution_from_ntoskrnl(self) -> None:
        ntos_path = Path(r"C:\Windows\System32\ntoskrnl.exe")
        if not ntos_path.is_file():
            self.skipTest("ntoskrnl.exe not available")
        raw = ntos_path.read_bytes()
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        n_sec = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
        opt_sz = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_sz
        secs = [struct.unpack_from("<8sIIIIIIHHI", raw, sec_off + i * 40) for i in range(n_sec)]

        def r2o(rva: int) -> int:
            for _, vsz, va, rsz, rptr, *_ in secs:
                if va <= rva < va + max(vsz, rsz):
                    return rptr + (rva - va)
            raise RuntimeError(f"RVA {rva:#x} not in sections")

        exp_rva, _ = struct.unpack_from("<II", raw, e_lfanew + 24 + 112)
        exp_off = r2o(exp_rva)
        _, _, _, _, base_ord, _, n_names, _, addr_names, addr_ords = struct.unpack_from("<IIIIIIIIII", raw, exp_off)
        names_off = r2o(addr_names)
        ords_off = r2o(addr_ords)
        target_ord = None
        for i in range(n_names):
            nrva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
            noff = r2o(nrva)
            end = raw.index(b"\x00", noff)
            if raw[noff:end] == b"KeGetCurrentIrql":
                ord_idx = struct.unpack_from("<H", raw, ords_off + i * 2)[0]
                target_ord = base_ord + ord_idx
                break
        self.assertIsNotNone(target_ord, "KeGetCurrentIrql export not found in ntoskrnl.exe")
        assert target_ord is not None

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.call_iat(0x2250)  # IAT[0]
            a.test_al_al()
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000901)
            a.jmp_label("epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        def patch_ord_import(rdata: bytearray, data: bytearray, a: Asm64, iat: dict[str, int]) -> None:
            ord_thunk = 0x8000000000000000 | target_ord
            struct.pack_into("<QQ", rdata, 0x050, ord_thunk, 0)  # ILT
            struct.pack_into("<QQ", rdata, 0x250, ord_thunk, 0)  # IAT

        sys_bytes = _build_custom_sys([], build_code, rdata_patcher=patch_ord_import)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_11_save_xmm128_and_exec_pool_code_unwind(self) -> None:
        imports = ["__C_specific_handler", "ExAllocatePoolWithTag", "ExFreePoolWithTag"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("root_begin")
            a.sub_rsp(0x38)
            a.label("root_prolog_end")

            a.mov_reg_imm64(RCX, 0)  # NonPagedPoolExecute
            a.mov_reg_imm64(RDX, 0x1000)
            a.emit(b"\x41\xB8" + struct.pack("<I", 0x54534554))  # mov r8d, 'TEST'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "root_epilog")
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x66\xC7\x03\xCC\xC3")  # mov word [rbx], 0xC3CC (int3; ret)

            a.mov_reg_imm64(RAX, 0x1111222233334444)
            a.emit(b"\x66\x48\x0F\x6E\xF0")  # movq xmm6, rax
            a.mov_reg_reg(RCX, RBX)
            a.label("try_begin")
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "child_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000A01)
            a.jmp_label("root_epilog")

            a.label("root_except")
            a.emit(b"\x66\x48\x0F\x7E\xF0")  # movq rax, xmm6
            a.mov_reg_imm64(RCX, 0x1111222233334444)
            a.emit(b"\x48\x39\xC8")
            a.jz("xmm_restored")
            a.mov_reg_imm64(RAX, 0xC0000A02)
            a.jmp_label("root_epilog")
            a.label("xmm_restored")
            a.mov_reg_reg(RCX, RBX)
            a.emit(b"\xBA" + struct.pack("<I", 0x54534554))
            a.call_iat(iat["ExFreePoolWithTag"])
            a.xor_reg_reg(RAX)
            a.label("root_epilog")
            a.add_rsp(0x38)
            a.ret()
            a.label("root_end")

            a.label("child_begin")
            a.sub_rsp(0x38)
            a.emit(b"\x0F\x29\x74\x24\x10")  # movaps [rsp+0x10], xmm6
            a.label("child_prolog_end")
            a.mov_reg_imm64(RAX, 0xDEADDEADDEADDEAD)
            a.emit(b"\x66\x48\x0F\x6E\xF0")  # movq xmm6, rax
            a.emit(b"\xFF\xD1")              # call rcx (pool stub: int3; ret)
            a.add_rsp(0x38)
            a.ret()
            a.label("child_end")

            _emit_csh_thunk(a, iat)
            return a.labels["root_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            root_p = a.labels["root_prolog_end"] - a.labels["root_begin"]
            root_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                root_p,
                [(root_p, 0x62)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["root_except"])],
            )
            child_p = a.labels["child_prolog_end"] - a.labels["child_begin"]
            child_unw = bytes([0x01, child_p, 3, 0, child_p, (6 << 4) | 8, 1, 0, 4, 0x62, 0, 0])
            return root_unw + child_unw, [
                (a.labels["root_begin"], a.labels["root_end"], unwind_rva),
                (a.labels["child_begin"], a.labels["child_end"], unwind_rva + len(root_unw)),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_12_continue_search_outer_and_prolog_guard(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("outer_begin")
            a.sub_rsp(0x28)
            a.label("outer_prolog_end")
            a.label("outer_try_begin")
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "inner_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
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
            a.mov_reg_imm64(RAX, 0xC0000B03)
            a.jmp_label("inner_epilog")
            a.label("inner_except")
            a.mov_reg_imm64(RAX, 0xC0000B04)
            a.label("inner_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("inner_end")

            a.label("filter_zero")
            a.emit(b"\x31\xC0\xC3")  # xor eax, eax; ret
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
            inner_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                inner_p,
                [(inner_p, 0x42)],
                [(a.labels["inner_try_begin"], a.labels["inner_try_end"], a.labels["filter_zero"], a.labels["inner_except"])],
            )
            return outer_unw + inner_unw, [
                (a.labels["outer_begin"], a.labels["outer_end"], unwind_rva),
                (a.labels["inner_begin"], a.labels["inner_end"], unwind_rva + len(outer_unw)),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
