#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for _OBJECT_HEADER backing in
ObReferenceObjectByHandle, --precreate-section CLI support, and lazy per-site
SSE alignment checking + block-level RIP ring in --diag mode."""
from __future__ import annotations

import json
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
        RBP,
        RSI,
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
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
        RBP,
        RSI,
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _prolog(a: Asm64, stack_sz: int = 0x70) -> None:
    for r in (RBX, RSI, RDI, R12, R13):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x70) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0003000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _make_scope_unwind(
    handler_rva: int,
    prolog_size: int,
    codes: list[tuple[int, int]],
    scopes: list[tuple[int, int, int, int]],
) -> bytes:
    buf = bytearray()
    buf += struct.pack("<BBBB", 0x09, prolog_size, len(codes), 0)
    for off, info in codes:
        buf += struct.pack("<BB", off, info)
    if len(codes) & 1:
        buf += b"\x00\x00"
    buf += struct.pack("<II", handler_rva, len(scopes))
    for begin_rva, end_rva, flt_rva, jmp_rva in scopes:
        buf += struct.pack("<IIII", begin_rva, end_rva, flt_rva, jmp_rva)
    return bytes(buf)


def _pack_obj_attr_data(buf: bytearray, oa_off: int, us_off: int, str_off: int, nt_path: str) -> None:
    encoded = nt_path.encode("utf-16le")
    buf[str_off : str_off + len(encoded)] = encoded
    struct.pack_into("<HHI", buf, us_off, len(encoded), len(encoded) + 2, 0)
    struct.pack_into("<I", buf, oa_off, 0x30)
    struct.pack_into("<I", buf, oa_off + 0x18, 0x40)


class TestObjHdrPrecreateSecDiag(KevlarTestBase):
    def _build_section_probe_sys(self, expect_found: bool, check_objhdr: bool) -> bytes:
        imports = [
            "ZwOpenSection",
            "ZwMapViewOfSection",
            "ZwUnmapViewOfSection",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwClose",
        ]
        base_rva = 0x3000
        data = bytearray(0x300)
        oa_off, us_off, str_off = 0x00, 0x40, 0x60
        sec_h_off, obj_off, base_off, view_sz_off = 0x140, 0x148, 0x150, 0x158
        _pack_obj_attr_data(data, oa_off, us_off, str_off, r"\Device\KevlarTestSec")
        struct.pack_into("<Q", data, view_sz_off, 0x2000)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, stack_sz=0x80)

            a.lea_reg_rva(R10, base_rva + us_off)
            a.lea_reg_rva(RAX, base_rva + str_off)
            a.emit(b"\x49\x89\x42\x08")  # mov [r10+8], rax
            a.lea_reg_rva(R10, base_rva + oa_off)
            a.lea_reg_rva(RAX, base_rva + us_off)
            a.emit(b"\x49\x89\x42\x10")  # mov [r10+0x10], rax

            a.lea_reg_rva(RCX, base_rva + sec_h_off)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, base_rva + oa_off)
            a.call_iat(iat["ZwOpenSection"])

            if not expect_found:
                _fail_if_ne_imm32(a, 0xC0000034, 1)
                a.xor_reg_reg(RAX)
                _epilog(a, stack_sz=0x80)
                return 0x1000

            _fail_if_ne_imm32(a, 0, 2)
            a.mov_rax_rva64(base_rva + sec_h_off)
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R12, RAX)

            if check_objhdr:
                a.mov_reg_reg(RCX, R12)
                a.mov_reg_imm64(RDX, 0x000F001F)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(RAX, base_rva + obj_off)
                a.mov_rsp_off_reg(0x20, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ObReferenceObjectByHandle"])
                _fail_if_ne_imm32(a, 0, 4)

                a.mov_rax_rva64(base_rva + obj_off)
                a.fail_if_zero(5, "epilog")
                a.mov_reg_reg(RBX, RAX)

                # _OBJECT_HEADER at Body - 0x30: PointerCount >= 1
                a.emit(b"\x48\x8B\x43\xD0")  # mov rax, [rbx-0x30]
                a.emit(b"\x48\x83\xF8\x01")  # cmp rax, 1
                a.emit(b"\x73\x0C")          # jae +12
                a.mov_reg_imm64(RAX, 0xC0003006)
                a.jmp_label("epilog")

                # HandleCount >= 1 at Body - 0x28
                a.emit(b"\x48\x8B\x43\xD8")  # mov rax, [rbx-0x28]
                a.emit(b"\x48\x83\xF8\x01")  # cmp rax, 1
                a.emit(b"\x73\x0C")          # jae +12
                a.mov_reg_imm64(RAX, 0xC0003007)
                a.jmp_label("epilog")

                # Flags == 0x02 (OB_FLAG_KERNEL_OBJECT) at Body - 0x15
                a.emit(b"\x0F\xB6\x43\xEB")  # movzx eax, byte [rbx-0x15]
                _fail_if_ne_imm32(a, 0x02, 8)

                # TypeIndex byte at Body - 0x18 must be readable (touch without fault)
                a.emit(b"\x0F\xB6\x43\xE8")  # movzx eax, byte [rbx-0x18]

                a.mov_reg_reg(RCX, RBX)
                a.call_iat(iat["ObfDereferenceObject"])

            # Map RW view of pre-created section and verify write/readback
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, base_rva + base_off)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, base_rva + view_sz_off)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 4)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            _fail_if_ne_imm32(a, 0, 9)

            a.mov_rax_rva64(base_rva + base_off)
            a.fail_if_zero(10, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.emit(b"\x49\x89\x4D\x00")  # mov [r13], rcx
            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [r13]
            a.cmp_rax_reg(RCX)
            a.jz("rw_ok")
            a.mov_reg_imm64(RAX, 0xC000300B)
            a.jmp_label("epilog")
            a.label("rw_ok")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["ZwUnmapViewOfSection"])

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            a.xor_reg_reg(RAX)
            _epilog(a, stack_sz=0x80)
            return 0x1000

        return build_synthetic_sys(imports, build_code, data_blob=bytes(data))

    def test_precreate_section_missing_without_flag(self) -> None:
        sys_bytes = self._build_section_probe_sys(expect_found=False, check_objhdr=False)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_precreate_section_and_ob_reference_object_header(self) -> None:
        sys_bytes = self._build_section_probe_sys(expect_found=True, check_objhdr=True)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(
                Path(tmp),
                sys_bytes,
                extra_args=["--precreate-section", r"\Device\KevlarTestSec:0x20000"],
            )
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_diag_lazy_sse_align_fault_and_summary(self) -> None:
        imports = ["__C_specific_handler"]
        data = bytearray(0x80)
        buf_rva = 0x3000

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBP)
            a.sub_rsp(0x40)
            a.label("prolog_end")

            # Intentionally misaligned pointer (0x3000 + 3) for MOVAPS [rax], xmm0
            a.lea_reg_rva(RAX, buf_rva + 3)
            a.label("try_begin")
            a.emit(b"\x0F\x29\x00")  # movaps [rax], xmm0
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0003001)
            a.jmp_label("epilog")

            a.label("except_target")
            _fail_if_ne_imm32(a, 0xC0000005, 2)
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return a.labels["fn_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            prolog = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                prolog,
                [(prolog, 0x72), (1, 0x50)],  # ALLOC_SMALL 0x40, PUSH_NONVOL RBP
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["except_target"])],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--diag"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, cp.stdout[-1500:])
            self.assertGreaterEqual(summary["seh_count"], 1)
            self.assertIn("[DIAG SUMMARY]", cp.stdout)
            self.assertIn("SSE alignment fault", cp.stdout)
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
