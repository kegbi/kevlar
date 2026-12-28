#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for DbgPrompt SEH behavior,
MmGetPhysicalAddress 48-bit self-ref walk vs canonical MmIsAddressValid,
ZwOpenSection missing-target vs read-only KnownDlls access checks,
and 8-arg KeCapturePersistentThreadState DUMP_HEADER64/KDDEBUGGER_DATA64 output."""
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
    a.mov_reg_imm64(RAX, 0xC0002000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_al_ne(a: Asm64, expected: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_alok_{step}_{len(a.buf)}"
    a.emit(bytes([0x3C, expected & 0xFF]))
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0002000 + step)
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
    # UNICODE_STRING is patched at runtime with absolute VA for Buffer
    struct.pack_into("<HHI", buf, us_off, len(encoded), len(encoded) + 2, 0)
    # OBJECT_ATTRIBUTES: Length=0x30, Attributes=0x40 (OBJ_CASE_INSENSITIVE)
    struct.pack_into("<I", buf, oa_off, 0x30)
    struct.pack_into("<I", buf, oa_off + 0x18, 0x40)


class TestDbgPromptKdbgSelfRef(KevlarTestBase):
    def test_dbgprompt_raises_breakpoint_to_seh_when_no_kd(self) -> None:
        imports = ["DbgPrompt", "__C_specific_handler"]
        data = bytearray(0x100)
        prompt = b"probe? \x00"
        data[0 : len(prompt)] = prompt
        prompt_rva = 0x3000
        resp_rva = 0x3040

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBP)
            a.sub_rsp(0x40)
            a.label("prolog_end")

            a.label("try_begin")
            a.lea_reg_rva(RCX, prompt_rva)
            a.lea_reg_rva(RDX, resp_rva)
            a.mov_reg_imm64(R8, 0x20)
            a.call_iat(iat["DbgPrompt"])
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0002001)
            a.jmp_label("epilog")

            a.label("except_target")
            _fail_if_ne_imm32(a, 0x80000003, 2)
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
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertGreaterEqual(summary["seh_count"], 1)
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_mm_selfref_valid_and_noncanonical_physaddr(self) -> None:
        imports = ["MmIsAddressValid", "MmGetPhysicalAddress"]
        pxe_canon = 0xFFFFF6FB7DBED000
        pxe_noncanon = 0x0000F6FB7DBED000

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # Capture active CR3 page frame into R12
            a.emit(b"\x41\x0F\x20\xDC")  # mov r12, cr3
            a.mov_reg_imm64(RAX, 0xFFFFFFFFFFFFF000)
            a.emit(b"\x49\x21\xC4")  # and r12, rax

            # MmIsAddressValid(canonical PXE base) == TRUE (1)
            a.mov_reg_imm64(RCX, pxe_canon)
            a.call_iat(iat["MmIsAddressValid"])
            _fail_if_al_ne(a, 1, 1)

            # MmIsAddressValid(non-canonical 48-bit PXE base) == FALSE (0)
            a.mov_reg_imm64(RCX, pxe_noncanon)
            a.call_iat(iat["MmIsAddressValid"])
            _fail_if_al_ne(a, 0, 2)

            # MmGetPhysicalAddress(canonical PXE base) == CR3 & ~0xFFF (non-zero)
            a.mov_reg_imm64(RCX, pxe_canon)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(3, "epilog")
            a.cmp_rax_reg(R12)
            a.jz("canon_ok")
            a.mov_reg_imm64(RAX, 0xC0002004)
            a.jmp_label("epilog")
            a.label("canon_ok")

            # MmGetPhysicalAddress(non-canonical PXE base) == CR3 & ~0xFFF
            a.mov_reg_imm64(RCX, pxe_noncanon)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.cmp_rax_reg(R12)
            a.jz("noncanon_ok")
            a.mov_reg_imm64(RAX, 0xC0002005)
            a.jmp_label("epilog")
            a.label("noncanon_ok")

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_zw_open_section_missing_vs_known_dlls_readonly(self) -> None:
        imports = ["ZwOpenSection", "ZwClose"]
        data = bytearray(0x300)
        missing_oa, missing_us, missing_str = 0x00, 0x40, 0x60
        known_oa, known_us, known_str = 0x100, 0x140, 0x160
        handle_off = 0x200
        _pack_obj_attr_data(data, missing_oa, missing_us, missing_str, r"\Device\NonExistentTestSection")
        _pack_obj_attr_data(data, known_oa, known_us, known_str, r"\KnownDlls\ntdll.dll")

        base_rva = 0x3000

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # Wire UNICODE_STRING.Buffer and OBJECT_ATTRIBUTES.ObjectName at runtime
            for oa_off, us_off, str_off in (
                (missing_oa, missing_us, missing_str),
                (known_oa, known_us, known_str),
            ):
                a.lea_reg_rva(R10, base_rva + us_off)
                a.lea_reg_rva(RAX, base_rva + str_off)
                a.emit(b"\x49\x89\x42\x08")  # mov [r10+8], rax
                a.lea_reg_rva(R10, base_rva + oa_off)
                a.lea_reg_rva(RAX, base_rva + us_off)
                a.emit(b"\x49\x89\x42\x10")  # mov [r10+0x10], rax

            # Missing section with write mask -> STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)
            a.lea_reg_rva(RCX, base_rva + handle_off)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, base_rva + missing_oa)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0xC0000034, 1)

            # Read-only KnownDlls section with write mask -> STATUS_ACCESS_DENIED (0xC0000022)
            a.lea_reg_rva(RCX, base_rva + handle_off)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, base_rva + known_oa)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0xC0000022, 2)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_ke_capture_persistent_thread_state_writes_dump_header(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "PsGetCurrentThread",
            "KeCapturePersistentThreadState",
        ]
        data = bytearray(0x600)
        ctx_rva = 0x3000
        struct.pack_into("<Q", data, 0xF8, 0xFFFFF80100123456)  # Context.Rip

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, stack_sz=0x80)

            # Capture active CR3 page frame into R13
            a.emit(b"\x41\x0F\x20\xDD")  # mov r13, cr3
            a.mov_reg_imm64(RAX, 0xFFFFFFFFFFFFF000)
            a.emit(b"\x49\x21\xC5")  # and r13, rax

            # Allocate 0x40000 dump header buffer
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x40000)
            a.mov_reg_imm64(R8, 0x504D444B)  # 'KDMP'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)

            # Get current ETHREAD into RSI
            a.call_iat(iat["PsGetCurrentThread"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RSI, RAX)

            # Call 8-arg KeCapturePersistentThreadState(ctx, thread, 0xDEAD, 1, 2, 3, 4, dump)
            a.lea_reg_rva(RCX, ctx_rva)
            a.mov_reg_reg(RDX, RSI)
            a.mov_reg_imm64(R8, 0xDEAD)
            a.mov_reg_imm64(R9, 1)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RBX)
            a.call_iat(iat["KeCapturePersistentThreadState"])
            _fail_if_ne_imm32(a, 0x40000, 3)

            # +0x000: "PAGEDU64"
            a.mov_reg_imm64(RCX, 0x3436554445474150)
            a.emit(b"\x48\x8B\x03")  # mov rax, [rbx]
            a.cmp_rax_reg(RCX)
            a.jz("sig_ok")
            a.mov_reg_imm64(RAX, 0xC0002004)
            a.jmp_label("cleanup")
            a.label("sig_ok")

            # +0x010: DirectoryTableBase == CR3 & ~0xFFF
            a.emit(b"\x48\x8B\x43\x10")  # mov rax, [rbx+0x10]
            a.cmp_rax_reg(R13)
            a.jz("cr3_ok")
            a.mov_reg_imm64(RAX, 0xC0002005)
            a.jmp_label("cleanup")
            a.label("cr3_ok")

            # +0x020: non-zero PsLoadedModuleList
            a.emit(b"\x48\x8B\x43\x20")
            a.test_rax_rax()
            a.jnz("lml_ok")
            a.mov_reg_imm64(RAX, 0xC0002006)
            a.jmp_label("cleanup")
            a.label("lml_ok")

            # +0x030: MachineImageType == 0x8664
            a.emit(b"\x8B\x43\x30")
            _fail_if_ne_imm32(a, 0x8664, 7, "cleanup")

            # +0x2070: KDBG offset == 0x2080
            a.emit(b"\x8B\x83\x70\x20\x00\x00")
            _fail_if_ne_imm32(a, 0x2080, 8, "cleanup")

            # +0x2090: OwnerTag == 'KDBG' (0x4742444B)
            a.emit(b"\x8B\x83\x90\x20\x00\x00")
            _fail_if_ne_imm32(a, 0x4742444B, 9, "cleanup")

            # +0x23E0: PteBase == 0xFFFFF68000000000
            a.mov_reg_imm64(RCX, 0xFFFFF68000000000)
            a.emit(b"\x48\x8B\x83\xE0\x23\x00\x00")
            a.cmp_rax_reg(RCX)
            a.jz("ptebase_ok")
            a.mov_reg_imm64(RAX, 0xC000200A)
            a.jmp_label("cleanup")
            a.label("ptebase_ok")

            # +0x3FFFC: trailing 'TRGD' (0x44475254)
            a.emit(b"\x8B\x83\xFC\xFF\x03\x00")
            _fail_if_ne_imm32(a, 0x44475254, 11, "cleanup")

            a.xor_reg_reg(R12)
            a.jmp_label("free_buf")

            a.label("cleanup")
            a.mov_reg_reg(R12, RAX)

            a.label("free_buf")
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x504D444B)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.mov_reg_reg(RAX, R12)

            _epilog(a, stack_sz=0x80)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
