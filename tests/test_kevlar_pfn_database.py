#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for synthesized Windows x64
MmPfnDatabase (_MMPFN array) at 0xFFFFFA8000000000 and nt!MmPfnDatabase patching."""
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
        RSI,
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
        RSI,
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

PTE_BASE = 0xFFFFF68000000000
PDE_BASE = 0xFFFFF6FB40000000
PPE_BASE = 0xFFFFF6FB7DA00000
PXE_BASE = 0xFFFFF6FB7DBED000
PXE_SELF = 0xFFFFF6FB7DBEDF68
PFN_DB_BASE = 0xFFFFFA8000000000
BASE_RVA = 0x3000


def _prolog(a: Asm64, stack_sz: int = 0x80) -> None:
    for r in (RBX, RSI, RDI, R12, R13, R14, R15):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x80) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R15, R14, R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0005000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_rax_ne_reg(a: Asm64, reg: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_eq_{step}_{len(a.buf)}"
    a.cmp_rax_reg(reg)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0005000 + step)
    a.jmp_label(epilog)
    a.label(ok)


class TestPfnDatabase(KevlarTestBase):
    def test_pfn_database_selfref_walk_and_mmpfn_fields(self) -> None:
        imports = ["MmIsAddressValid", "MmGetPhysicalAddress"]
        data = bytearray(0x80)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            # Save DriverStart from DRIVER_OBJECT+0x18 in R12
            a.emit(b"\x4C\x8B\x61\x18")  # mov r12, [rcx+0x18]

            # 1) Verify PML4[501] (0x1F5) is Present
            a.mov_reg_imm64(RAX, PXE_BASE + 0x1F5 * 8)
            a.emit(b"\x48\x8B\x00")      # mov rax, [rax]
            a.emit(b"\x83\xE0\x01")      # and eax, 1
            _fail_if_ne_imm32(a, 1, 1)

            # 2) Compute self-ref PDPTE/PDE/PTE VAs for DriverStart (R12)
            # mask = R12 & 0xFFFFFFFFFFFF
            # pde_va = PDE_BASE + ((mask >> 21) << 3)
            # pdpte_va = PPE_BASE + ((mask >> 30) << 3)
            # pte_va = PTE_BASE + ((mask >> 12) << 3)
            a.mov_reg_reg(R13, R12)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFFFFF)
            a.emit(b"\x49\x21\xCD")      # and r13, rcx

            # R14 = pde_va
            a.mov_reg_reg(R14, R13)
            a.emit(b"\x49\xC1\xEE\x15")  # shr r14, 21
            a.emit(b"\x49\xC1\xE6\x03")  # shl r14, 3
            a.mov_reg_imm64(RCX, PDE_BASE)
            a.emit(b"\x49\x01\xCE")      # add r14, rcx

            # R15 = pdpte_va
            a.mov_reg_reg(R15, R13)
            a.emit(b"\x49\xC1\xEF\x1E")  # shr r15, 30
            a.emit(b"\x49\xC1\xE7\x03")  # shl r15, 3
            a.mov_reg_imm64(RCX, PPE_BASE)
            a.emit(b"\x49\x01\xCF")      # add r15, rcx

            # RBX = pte_va
            a.mov_reg_reg(RBX, R13)
            a.emit(b"\x48\xC1\xEB\x0C")  # shr rbx, 12
            a.emit(b"\x48\xC1\xE3\x03")  # shl rbx, 3
            a.mov_reg_imm64(RCX, PTE_BASE)
            a.emit(b"\x48\x01\xCB")      # add rbx, rcx

            # Load PtPfn = (*pde_va >> 12) & 0xFFFFFFFFF into RSI
            a.emit(b"\x49\x8B\x36")      # mov rsi, [r14]
            a.emit(b"\x48\x89\xF0")      # mov rax, rsi
            a.emit(b"\x83\xE0\x01")
            _fail_if_ne_imm32(a, 1, 2)
            a.emit(b"\x48\xC1\xEE\x0C")  # shr rsi, 12
            a.mov_reg_imm64(RCX, 0xFFFFFFFFF)
            a.emit(b"\x48\x21\xCE")      # and rsi, rcx

            # Load PdPfn = (*pdpte_va >> 12) & 0xFFFFFFFFF into RDI
            a.emit(b"\x49\x8B\x3F")      # mov rdi, [r15]
            a.emit(b"\x48\xC1\xEF\x0C")  # shr rdi, 12
            a.emit(b"\x48\x21\xCF")      # and rdi, rcx

            # Compute _MMPFN[PtPfn] address -> R12 (reuse R12)
            a.mov_reg_reg(R12, RSI)
            a.emit(b"\x4D\x6B\xE4\x30")  # imul r12, r12, 0x30
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            a.emit(b"\x49\x01\xCC")      # add r12, rcx

            # MmIsAddressValid(&MmPfnDatabase[PtPfn]) == 1
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsAddressValid"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 1, 3)

            # MmGetPhysicalAddress(&MmPfnDatabase[PtPfn]) != 0
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(4, "epilog")

            # _MMPFN[PtPfn].PteAddress (+0x08) == pde_va (R14)
            a.emit(b"\x49\x8B\x44\x24\x08")  # mov rax, [r12+8]
            _fail_if_rax_ne_reg(a, R14, 5)

            # ShareCount (+0x18) >= 1
            a.emit(b"\x49\x8B\x44\x24\x18")
            a.emit(b"\x48\x85\xC0")
            a.jnz("sc_ok")
            a.mov_reg_imm64(RAX, 0xC0005006)
            a.jmp_label("epilog")
            a.label("sc_ok")

            # ReferenceCount (+0x20) >= 1
            a.emit(b"\x41\x0F\xB7\x44\x24\x20")
            a.emit(b"\x85\xC0")
            a.jnz("rc_ok")
            a.mov_reg_imm64(RAX, 0xC0005007)
            a.jmp_label("epilog")
            a.label("rc_ok")

            # PageLocation (+0x22 & 7) == 6 (ActiveAndValid)
            a.emit(b"\x41\x0F\xB6\x44\x24\x22")
            a.emit(b"\x83\xE0\x07")
            _fail_if_ne_imm32(a, 6, 8)

            # PteFrame (+0x28 & 0xFFFFFFFFFF) == PdPfn (RDI)
            a.emit(b"\x49\x8B\x44\x24\x28")
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            _fail_if_rax_ne_reg(a, RDI, 9)

            # Also verify leaf page _MMPFN[LeafPfn]: PteAddress == pte_va (RBX), PteFrame == PtPfn (RSI)
            a.emit(b"\x48\x8B\x03")      # mov rax, [rbx]
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12
            a.mov_reg_imm64(RCX, 0xFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.emit(b"\x48\x6B\xC0\x30")  # imul rax, rax, 0x30
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            a.emit(b"\x48\x01\xC8")      # add rax, rcx
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x49\x8B\x45\x08")  # PteAddress
            _fail_if_rax_ne_reg(a, RBX, 10)
            a.emit(b"\x49\x8B\x45\x28")  # PteFrame
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            _fail_if_rax_ne_reg(a, RSI, 11)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_pfn_database_cr3_and_nt_global_coherence(self) -> None:
        imports = ["ExAllocatePoolWithTag", "ExFreePoolWithTag", "KeCapturePersistentThreadState"]
        data = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x40000)
            a.mov_reg_imm64(R8, 0x6E665054)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)  # dump header buffer

            # 8-arg KeCapturePersistentThreadState(ctx, NULL, 0xDEADDEAD, 0, 0, 0, 0, dump)
            a.emit(b"\x49\x8D\x8C\x24\x48\x03\x00\x00")  # lea rcx, [r12+0x348]
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xDEADDEAD)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, R12)
            a.call_iat(iat["KeCapturePersistentThreadState"])
            _fail_if_ne_imm32(a, 0x40000, 2)

            # DUMP_HEADER64.PfnDataBase (+0x18) == PFN_DB_BASE
            a.emit(b"\x49\x8B\x44\x24\x18")
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            _fail_if_rax_ne_reg(a, RCX, 3)

            # KDBG->MmPfnDatabase (+0xC0) points to patched ntoskrnl global == PFN_DB_BASE
            a.emit(b"\x49\x8B\x84\x24\x40\x21\x00\x00")  # mov rax, [r12+0x2080+0xC0]
            a.fail_if_zero(4, "epilog")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            _fail_if_rax_ne_reg(a, RCX, 5)

            # _MMPFN[CR3 >> 12]: PteAddress == PXE_SELF, PteFrame == CR3 >> 12
            a.emit(b"\x49\x8B\x5C\x24\x10")  # DirectoryTableBase at +0x10
            a.emit(b"\x48\xC1\xEB\x0C")      # cr3_pfn = CR3 >> 12
            a.mov_reg_reg(R13, RBX)
            a.emit(b"\x4D\x6B\xED\x30")      # imul r13, r13, 0x30
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            a.emit(b"\x49\x01\xCD")
            a.emit(b"\x49\x8B\x45\x08")
            a.mov_reg_imm64(RCX, PXE_SELF)
            _fail_if_rax_ne_reg(a, RCX, 6)
            a.emit(b"\x49\x8B\x45\x28")
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            _fail_if_rax_ne_reg(a, RBX, 7)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x6E665054)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("Patched MmPfnDatabase", log_text)

    def test_pfn_database_unbacked_hole_and_adjacent_entries(self) -> None:
        imports = ["MmIsAddressValid"]
        data = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            # Far unbacked PFN hole MUST return FALSE
            a.mov_reg_imm64(RCX, PFN_DB_BASE + 0x0FFFFFF0)
            a.call_iat(iat["MmIsAddressValid"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 0, 1)

            # Read adjacent _MMPFN entries across chunk 0 page-table PFNs (0x4000, 0x4001, 0x4002)
            # Verify 8-byte PteAddress fields at +0x08 are canonical kernel VAs (>= 0xFFFFF68000000000)
            for idx, pfn in enumerate((0x4000, 0x4001, 0x4002), start=2):
                a.mov_reg_imm64(RAX, PFN_DB_BASE + pfn * 0x30)
                a.emit(b"\x48\x8B\x40\x08")
                a.mov_reg_imm64(RCX, PTE_BASE)
                a.emit(b"\x48\x39\xC8")
                ok = f"_canon_{idx}"
                a.jae(ok)
                a.mov_reg_imm64(RAX, 0xC0005000 + idx)
                a.jmp_label("epilog")
                a.label(ok)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_independent_pages_sig_match_and_mmpfn_coherence(self) -> None:
        nt_path = Path(r"C:\Windows\System32\ntoskrnl.exe")
        if not nt_path.is_file():
            self.skipTest("ntoskrnl.exe not present")
        raw = nt_path.read_bytes()
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        num_sec = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
        opt_sz = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_sz
        sections = []
        for i in range(num_sec):
            o = sec_off + i * 40
            vsz, va, rsz, rptr, chars = struct.unpack_from("<IIII12xI", raw, o + 8)
            if chars & 0x20000000:
                sections.append((va, rptr, min(rsz, vsz if vsz else rsz)))

        def rva_bytes(rva: int, length: int) -> bytes:
            for va, rptr, sz in sections:
                if va <= rva and (rva - va) + length <= sz:
                    p = rptr + (rva - va)
                    return raw[p : p + length]
            return b""

        alloc_rva = None
        head_a = bytes.fromhex("48 83 ec 28 45 33 c9 45 33 c0 e8")
        tail_a = bytes.fromhex("48 83 c4 28 c3")
        test_rcx = bytes.fromhex("48 f7 c1 ff 0f 00 00")
        for va, rptr, sz in sections:
            chunk = raw[rptr : rptr + sz]
            pos = 0
            while True:
                pos = chunk.find(head_a, pos)
                if pos == -1 or pos + 20 > len(chunk):
                    break
                if chunk[pos + 15 : pos + 20] == tail_a:
                    rel = struct.unpack_from("<i", chunk, pos + 11)[0]
                    callee = va + pos + 15 + rel
                    if test_rcx in rva_bytes(callee, 64):
                        alloc_rva = va + pos
                        break
                pos += 1
            if alloc_rva is not None:
                break

        free_rva = None
        head_f = bytes.fromhex("48 89 5c 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8b ec 48 83 ec 60")
        test_rdx = bytes.fromhex("48 f7 c2 ff 0f 00 00")
        pte_mask = bytes.fromhex("48 b8 f8 ff ff ff 7f 00 00 00")
        for va, rptr, sz in sections:
            chunk = raw[rptr : rptr + sz]
            pos = 0
            while True:
                pos = chunk.find(head_f, pos)
                if pos == -1 or pos + 0x50 > len(chunk):
                    break
                w = chunk[pos : pos + 0x50]
                if test_rdx in w and pte_mask in w:
                    free_rva = va + pos
                    break
                pos += 1
            if free_rva is not None:
                break

        if alloc_rva is None or free_rva is None:
            self.skipTest("host ntoskrnl.exe build does not match independent-page sigs")

        imports = [
            "ZwQuerySystemInformation",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
        ]
        data = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            # Allocate buffer for ZwQuerySystemInformation(SystemModuleInformation=11)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x20000)
            a.mov_reg_imm64(R8, 0x646D4D49)  # 'IMmd'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RCX, 11)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 0x20000)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ZwQuerySystemInformation"])
            _fail_if_ne_imm32(a, 0, 2)

            # RTL_PROCESS_MODULES: +0x00 ULONG NumberOfModules, +0x08 Modules[0], +0x18 ImageBase
            a.emit(b"\x49\x8B\x5C\x24\x18")  # mov rbx, [r12+0x18] (ntoskrnl ImageBase)
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(3, "epilog")

            # Free query buffer
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x646D4D49)
            a.call_iat(iat["ExFreePoolWithTag"])

            # Call ntoskrnl!MmAllocateIndependentPages(0x4000, 0xFFFFFFFF)
            a.mov_reg_imm64(RCX, 0x4000)
            a.mov_reg_imm64(RDX, 0xFFFFFFFF)
            a.mov_reg_imm64(RAX, alloc_rva)
            a.emit(b"\x48\x01\xD8")  # add rax, rbx
            a.emit(b"\xFF\xD0")      # call rax
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(R12, RAX)  # allocated VA

            # Write and verify sentinel 0xDEADBEEFCAFEBABE at page 0 and page 3
            a.mov_reg_imm64(RCX, 0xDEADBEEFCAFEBABE)
            a.emit(b"\x49\x89\x0C\x24")              # mov [r12], rcx
            a.emit(b"\x49\x89\x8C\x24\x00\x30\x00\x00")  # mov [r12+0x3000], rcx
            a.emit(b"\x49\x8B\x04\x24")
            _fail_if_rax_ne_reg(a, RCX, 5)
            a.emit(b"\x49\x8B\x84\x24\x00\x30\x00\x00")
            _fail_if_rax_ne_reg(a, RCX, 6)

            # Verify self-ref PTE and _MMPFN[pfn].PteAddress == PteVa for page 0
            a.mov_reg_reg(R13, R12)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFFFFF)
            a.emit(b"\x49\x21\xCD")      # and r13, rcx
            a.emit(b"\x49\xC1\xED\x0C")  # shr r13, 12
            a.emit(b"\x49\xC1\xE5\x03")  # shl r13, 3
            a.mov_reg_imm64(RCX, PTE_BASE)
            a.emit(b"\x49\x01\xCD")      # r13 = PteVa
            a.emit(b"\x49\x8B\x45\x00")  # rax = *PteVa
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12
            a.mov_reg_imm64(RCX, 0xFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")      # pfn
            a.emit(b"\x48\x6B\xC0\x30")  # * 0x30
            a.mov_reg_imm64(RCX, PFN_DB_BASE)
            a.emit(b"\x48\x01\xC8")
            a.emit(b"\x48\x8B\x40\x08")  # _MMPFN[pfn].PteAddress
            _fail_if_rax_ne_reg(a, R13, 7)

            # Call ntoskrnl!MmFreeIndependentPages(va, 0x4000)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x4000)
            a.mov_reg_imm64(RAX, free_rva)
            a.emit(b"\x48\x01\xD8")  # add rax, rbx
            a.emit(b"\xFF\xD0")      # call rax

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("SysMod sig-match: ntoskrnl.exe!MmAllocateIndependentPages", log_text)
            self.assertIn("SysMod sig-match: ntoskrnl.exe!MmFreeIndependentPages", log_text)


if __name__ == "__main__":
    unittest.main()
