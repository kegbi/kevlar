#!/usr/bin/env python3
"""Adversarial unit tests for 4-level CR3 page tables, self-referential PTEs, live \\Device\\PhysicalMemory views, KeStackAttachProcess CR3 coherence, and Ring-0 system/cache/PMU instructions."""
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


def _emit_init_oa(a: Asm64, oa_rva: int, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)

    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, 0x40)  # OBJ_CASE_INSENSITIVE
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPagingPhysmemInsn(KevlarTestBase):
    def test_cr3_4level_walk_selfref_ptes_physmem_section_and_kestackattach(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "MmGetPhysicalAddress",
            "MmCopyMemory",
            "MmIsAddressValid",
            "IoAllocateMdl",
            "MmBuildMdlForNonPagedPool",
            "MmProtectMdlSystemAddress",
            "IoFreeMdl",
            "ZwOpenSection",
            "ZwMapViewOfSection",
            "ZwUnmapViewOfSection",
            "ZwClose",
            "PsLookupProcessByProcessId",
            "KeStackAttachProcess",
            "KeUnstackDetachProcess",
            "KeExpandKernelStackAndCalloutEx",
            "DbgPrint",
        ]

        data_init = bytearray(0x600)
        data_init[0x080:0x095] = b"SNAP_CR3_SELFREF_OK\n\x00"
        len_phys, _ = _put_wstr(data_init, 0x100, "\\Device\\PhysicalMemory")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x70)

            a.lea_reg_label(RAX, "paging_unload")
            a.emit(b"\x48\x89\x41\x68")  # mov [rcx+0x68], rax (DriverObject->DriverUnload)

            # 1) Read CR3 (mov rax, cr3) -> System CR3 == 0x1AD002 (PML4 PA == 0x1AD000)
            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.mov_reg_imm64(RCX, 0x1AD002)
            a.cmp_rax_reg(RCX)
            a.jz("cr3_sys_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("cr3_sys_ok")

            # 2) Allocate 4 KB pool page, write 0xCAFEBABE12345678 at +0x120, query MmGetPhysicalAddress(va+0x120)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x54675074)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)  # R12 = pool_va

            a.mov_reg_imm64(RCX, 0xCAFEBABE12345678)
            a.emit(b"\x49\x89\x8C\x24\x20\x01\x00\x00")  # mov [r12+0x120], rcx

            a.mov_reg_reg(RCX, R12)
            a.emit(b"\x48\x81\xC1\x20\x01\x00\x00")  # add rcx, 0x120
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R13, RAX)  # R13 = pa (with +0x120 offset)
            a.emit(b"\x25\xFF\x0F\x00\x00")  # and eax, 0xFFF
            a.cmp_eax_imm32(0x120)
            a.jz("pa_off_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("pa_off_ok")
            a.emit(b"\x49\x81\xE5\x00\xF0\xFF\xFF")  # and r13, ~0xFFF -> R13 = pool page PA

            # 3) 4-level physical page-table walk from CR3 (0x1AD000) using MmCopyMemory(MM_COPY_MEMORY_PHYSICAL=1)
            def emit_phys_read_qword(pa_reg: int) -> None:
                # MmCopyMemory(0x3200, pa_val_by_value_in_RDX, 8, 1, 0x3208)
                a.lea_reg_rva(RCX, 0x3200)
                a.mov_reg_reg(RDX, pa_reg)
                a.mov_reg_imm64(R8, 8)
                a.mov_reg_imm64(R9, 1)
                a.lea_reg_rva(RAX, 0x3208)
                a.mov_rsp_off_reg(0x20, RAX)
                a.call_iat(iat["MmCopyMemory"])

            # Level 4: PML4E = Phys[0x1AD000 + ((R12 >> 39) & 0x1FF) * 8]
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x27")  # shr rax, 39
            a.emit(b"\x25\xFF\x01\x00\x00")  # and eax, 0x1FF
            a.emit(b"\x48\xC1\xE0\x03")  # shl rax, 3
            a.mov_reg_imm64(RBX, 0x1AD000)
            a.emit(b"\x48\x01\xC3")  # add rbx, rax
            emit_phys_read_qword(RBX)
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3200)
            a.emit(b"\xA8\x01")  # test al, 1 (Present)
            a.jnz("pml4e_p_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("pml4e_p_ok")
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")  # and rax, rcx -> PdptPa
            a.mov_reg_reg(RBX, RAX)

            # Level 3: PDPTE = Phys[PdptPa + ((R12 >> 30) & 0x1FF) * 8]
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x1E")  # shr rax, 30
            a.emit(b"\x25\xFF\x01\x00\x00")
            a.emit(b"\x48\xC1\xE0\x03")
            a.emit(b"\x48\x01\xC3")  # add rbx, rax
            emit_phys_read_qword(RBX)
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3200)
            a.emit(b"\xA8\x01")
            a.jnz("pdpte_p_ok")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("pdpte_p_ok")
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(RBX, RAX)

            # Level 2: PDE = Phys[PdPa + ((R12 >> 21) & 0x1FF) * 8]
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x15")  # shr rax, 21
            a.emit(b"\x25\xFF\x01\x00\x00")
            a.emit(b"\x48\xC1\xE0\x03")
            a.emit(b"\x48\x01\xC3")
            emit_phys_read_qword(RBX)
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x3200)
            a.emit(b"\xA8\x81")  # test al, 0x81
            a.emit(b"\x24\x81")  # and al, 0x81 (Present=1, PS=0)
            a.emit(b"\x3C\x01")  # cmp al, 1
            a.jz("pde_p_ok")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("pde_p_ok")
            a.mov_rax_rva64(0x3200)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(R14, RAX)  # R14 = PtPa (4 KB aligned)

            # 4) Open \Device\PhysicalMemory & map TWO views:
            #    (a) PtPa -> verify PTE[pti] matches R13 (pool page PA) with P|RW (0x3)
            #    (b) R13 (pool page PA) -> verify live read of 0xCAFEBABE12345678 AND live update!
            _emit_init_oa(a, 0x3220, 0x3260, 0x3100, len_phys)
            a.lea_reg_rva(RCX, 0x3270)  # &PhysSecH
            a.mov_reg_imm64(RDX, 0x0004)  # SECTION_MAP_READ
            a.lea_reg_rva(R8, 0x3220)
            a.call_iat(iat["ZwOpenSection"])
            a.fail_if_nonzero_eax(7, "epilog")

            def emit_map_phys_page(pa_reg: int, base_rva: int) -> None:
                a.xor_reg_reg(RAX)
                a.mov_rva64_rax(base_rva)
                a.mov_reg_imm64(RAX, 0x1000)
                a.mov_rva64_rax(0x3280)
                a.mov_reg_reg(RAX, pa_reg)
                a.mov_rva64_rax(0x3288)  # SectionOffset
                a.mov_rax_rva64(0x3270)
                a.mov_reg_reg(RCX, RAX)
                a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
                a.lea_reg_rva(R8, base_rva)
                a.xor_reg_reg(R9)
                a.mov_rsp_off_reg(0x20, R9)
                a.lea_reg_rva(RAX, 0x3288)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, 0x3280)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, 2)
                a.mov_rsp_off_reg(0x38, RAX)
                a.mov_rsp_off_reg(0x40, R9)
                a.mov_reg_imm64(RAX, 0x02)  # PAGE_READONLY
                a.mov_rsp_off_reg(0x48, RAX)
                a.call_iat(iat["ZwMapViewOfSection"])

            emit_map_phys_page(R14, 0x3290)
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x3290)
            a.mov_reg_reg(RBX, RAX)  # mapped PT view
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12
            a.emit(b"\x25\xFF\x01\x00\x00")
            a.emit(b"\x48\x8B\x04\xC3")  # mov rax, [rbx + rax*8]
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")  # and rax, PFN_MASK
            a.cmp_rax_reg(R13)
            a.jz("pt_view_pfn_ok")
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label("pt_view_pfn_ok")
            a.emit(b"\xF6\xC2\x03")
            a.emit(b"\x80\xE2\x03")
            a.emit(b"\x80\xFA\x03")  # (pte & 3) == 3
            a.jz("pt_view_flags_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("pt_view_flags_ok")

            # Map R13 (pool page PA) via \Device\PhysicalMemory -> verify live aliasing!
            emit_map_phys_page(R13, 0x3298)
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3298)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x48\x8B\x83\x20\x01\x00\x00")  # mov rax, [rbx+0x120]
            a.mov_reg_imm64(RCX, 0xCAFEBABE12345678)
            a.cmp_rax_reg(RCX)
            a.jz("phys_live1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E08)
            a.jmp_label("epilog")
            a.label("phys_live1_ok")

            # Mutate [R12+0x120] via kernel pool VA -> read back immediately through \Device\PhysicalMemory view!
            a.mov_reg_imm64(RCX, 0xDEADC0DE55AA1122)
            a.emit(b"\x49\x89\x8C\x24\x20\x01\x00\x00")  # mov [r12+0x120], rcx
            a.emit(b"\x48\x8B\x83\x20\x01\x00\x00")  # mov rax, [rbx+0x120]
            a.cmp_rax_reg(RCX)
            a.jz("phys_live2_ok")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("phys_live2_ok")

            # 5) Self-referential PTE window (slot 0x1ED):
            #    PXE_SELFMAP = 0xFFFFF6FB7DBEDF68 -> PFN == 0x1AD000, NX=1, RW=1, P=1
            a.mov_reg_imm64(RBX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x03")  # mov rax, [rbx]
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jz("pxe_selfmap_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("pxe_selfmap_ok")

            # Compute PTE_BASE VA for R12: 0xFFFFF68000000000 | (((R12 >> 12) & 0xFFFFFFFFF) << 3)
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12
            a.mov_reg_imm64(RCX, 0x0000000FFFFFFFFF)
            a.emit(b"\x48\x21\xC8")
            a.emit(b"\x48\xC1\xE0\x03")  # shl rax, 3
            a.mov_reg_imm64(RCX, 0xFFFFF68000000000)
            a.emit(b"\x48\x09\xC8")  # or rax, rcx
            a.mov_reg_reg(R15, RAX)  # R15 = self-ref PTE VA for R12

            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jnz("selfref_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0B)
            a.jmp_label("epilog")
            a.label("selfref_valid_ok")

            a.emit(b"\x49\x8B\x07")  # mov rax, [r15]
            a.emit(b"\xA8\x02")  # test al, 2 (RW == 1 initially)
            a.jnz("selfref_rw1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0C)
            a.jmp_label("epilog")
            a.label("selfref_rw1_ok")

            # Protect R12 PAGE_READONLY via MmProtectMdlSystemAddress -> [R15] RW bit must flip live to 0!
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(10, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x02)  # PAGE_READONLY
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.emit(b"\x49\x8B\x07")  # mov rax, [r15]
            a.emit(b"\x24\x03")  # and al, 3 -> Present=1, RW=0 => 1
            a.emit(b"\x3C\x01")
            a.jz("selfref_ro_flipped_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0D)
            a.jmp_label("epilog")
            a.label("selfref_ro_flipped_ok")

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x40)  # PAGE_EXECUTE_READWRITE
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoFreeMdl"])

            # Unmapped 1 GB region's PTE_BASE VA must return MmIsAddressValid == FALSE (0)
            a.mov_reg_imm64(RCX, 0xFFFFF68028000000)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("unmapped_selfref_invalid_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0E)
            a.jmp_label("epilog")
            a.label("unmapped_selfref_invalid_ok")

            # 6) KeStackAttachProcess updates CR3 & PXE_SELFMAP (and propagates CR3 across KeExpandKernelStackAndCalloutEx!)
            a.mov_reg_imm64(RCX, 0x400)  # svchost.exe synthetic PID
            a.lea_reg_rva(RDX, 0x32A0)  # &TargetEproc
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x4C\x8B\x73\x28")  # mov r14, [rbx+0x28] (_KPROCESS.DirectoryTableBase)

            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_rva(RDX, 0x3300)  # KAPC_STATE
            a.call_iat(iat["KeStackAttachProcess"])

            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.cmp_rax_reg(R14)
            a.jz("attached_cr3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0F)
            a.jmp_label("epilog")
            a.label("attached_cr3_ok")

            # PXE_SELFMAP while attached must reflect R14 & ~0xFFF!
            a.mov_reg_imm64(RCX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(RDX, R14)
            a.emit(b"\x48\x21\xCA")
            a.cmp_rax_reg(RDX)
            a.jz("attached_selfmap_ok")
            a.mov_reg_imm64(RAX, 0xC0000E10)
            a.jmp_label("epilog")
            a.label("attached_selfmap_ok")

            # Call KeExpandKernelStackAndCalloutEx while attached -> callout engine must inherit attached CR3!
            a.lea_reg_label(RCX, "stack_callout_fn")
            a.lea_reg_rva(RDX, 0x32B0)
            a.mov_reg_imm64(R8, 0x4000)
            a.mov_reg_imm64(R9, 1)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeExpandKernelStackAndCalloutEx"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(0x32B0)
            a.cmp_rax_reg(R14)
            a.jz("callout_cr3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("epilog")
            a.label("callout_cr3_ok")

            # Detach -> CR3 & PXE_SELFMAP restored to 0x1AD002 / 0x1AD000
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["KeUnstackDetachProcess"])
            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.mov_reg_imm64(RCX, 0x1AD002)
            a.cmp_rax_reg(RCX)
            a.jz("detached_cr3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("epilog")
            a.label("detached_cr3_ok")

            a.mov_reg_imm64(RCX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jz("detached_selfmap_ok")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("epilog")
            a.label("detached_selfmap_ok")

            # Cleanup views and section handle; save PoolVa/PoolPa for post-snapshot DriverUnload verification
            a.mov_reg_reg(RAX, R12)
            a.mov_rva64_rax(0x32C0)
            a.mov_reg_reg(RAX, R13)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_rva64_rax(0x32C8)
            a.mov_reg_reg(RAX, R15)
            a.mov_rva64_rax(0x32D0)

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3290)
            a.mov_reg_reg(RDX, RAX)
            a.call_iat(iat["ZwUnmapViewOfSection"])
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3298)
            a.mov_reg_reg(RDX, RAX)
            a.call_iat(iat["ZwUnmapViewOfSection"])
            a.mov_rax_rva64(0x3270)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # PEXPAND_STACK_CALLOUT: void Callout(PVOID Parameter /*RCX*/)
            a.label("stack_callout_fn")
            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.emit(b"\x48\x89\x01")  # mov [rcx], rax
            a.ret()

            # DriverUnload invoked after --load-snapshot: verify CR3, physical 0x1AD000, PXE_SELFMAP & PTE PFN
            a.label("paging_unload")
            a.sub_rsp(0x48)
            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.mov_reg_imm64(RCX, 0x1AD002)
            a.cmp_rax_reg(RCX)
            a.jnz("paging_unload_fail")
            a.mov_reg_imm64(RCX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jnz("paging_unload_fail")
            a.lea_reg_rva(RCX, 0x32D8)
            a.mov_reg_imm64(RDX, 0x1AD000 + 0x1ED * 8)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)  # MM_COPY_MEMORY_PHYSICAL
            a.lea_reg_rva(RAX, 0x32E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.emit(b"\x85\xC0")
            a.jnz("paging_unload_fail")
            a.mov_rax_rva64(0x32D8)
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jnz("paging_unload_fail")
            a.mov_rax_rva64(0x32D0)  # saved self-ref PTE VA for PoolVa
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(RDX, RAX)
            a.mov_rax_rva64(0x32C8)  # saved PoolPa
            a.cmp_rax_reg(RDX)
            a.jnz("paging_unload_fail")
            a.mov_rax_rva64(0x32C0)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x54675074)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["DbgPrint"])
            a.label("paging_unload_fail")
            a.add_rsp(0x48)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, summary = self.run_kevlar(
                save_dir, sys_bytes, extra_args=["--backend", "unicorn", "--save-snapshot", str(snap_dir)]
            )
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))

            load_dir = tpath / "load_run"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir,
                sys_bytes,
                extra_args=["--backend", "unicorn", "--load-snapshot", str(snap_dir), "--test-unload"],
            )
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load["seh_count"], 0, json.dumps(sum_load, indent=2))
            self.assertIn("SNAP_CR3_SELFREF_OK", cp_load.stdout, cp_load.stdout[-2000:])

    def test_ring0_system_cache_xsetbv_invpcid_and_rdpmc_instructions(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.label("prolog_end")

            # 1) WBINVD (0F 09) and INVD (0F 08) execute cleanly in Ring-0
            a.emit(b"\x0F\x09")  # wbinvd
            a.emit(b"\x0F\x08")  # invd

            # 2) Set CR0.TS (bit 3 = 8), execute CLTS (0F 06), verify CR0.TS cleared
            a.emit(b"\x0F\x20\xC0")  # mov rax, cr0
            a.emit(b"\x48\x83\xC8\x08")  # or rax, 8
            a.emit(b"\x0F\x22\xC0")  # mov cr0, rax
            a.emit(b"\x0F\x06")  # clts
            a.emit(b"\x0F\x20\xC0")  # mov rax, cr0
            a.emit(b"\xA8\x08")  # test al, 8
            a.jz("clts_ok")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("epilog")
            a.label("clts_ok")

            # 3) XSETBV(0, 1) -> XGETBV(0) == 1; XSETBV(0, 3) -> XGETBV(0) == 3
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(RAX, 1)
            a.emit(b"\x0F\x01\xD1")  # xsetbv
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\x01\xD0")  # xgetbv
            a.cmp_eax_imm32(1)
            a.jz("xsetbv_1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E22)
            a.jmp_label("epilog")
            a.label("xsetbv_1_ok")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(RAX, 3)
            a.emit(b"\x0F\x01\xD1")  # xsetbv
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\x01\xD0")  # xgetbv
            a.cmp_eax_imm32(3)
            a.jz("xsetbv_3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E23)
            a.jmp_label("epilog")
            a.label("xsetbv_3_ok")

            # Illegal XSETBV(1, 3) -> #GP (0xC0000096)
            a.label("try_xsetbv_ecx1_begin")
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(RAX, 3)
            a.emit(b"\x0F\x01\xD1")
            a.mov_reg_imm64(RAX, 0xC0000E24)
            a.jmp_label("epilog")
            a.label("try_xsetbv_ecx1_end")

            a.label("except_xsetbv_ecx1")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("try_xsetbv_zero_begin")
            a.mov_reg_imm64(RAX, 0xC0000E25)
            a.jmp_label("epilog")

            # Illegal XSETBV(0, 0) [x87 bit 0 must be 1] -> #GP (0xC0000096)
            a.label("try_xsetbv_zero_begin")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(RAX)
            a.emit(b"\x0F\x01\xD1")
            a.mov_reg_imm64(RAX, 0xC0000E26)
            a.jmp_label("epilog")
            a.label("try_xsetbv_zero_end")

            a.label("except_xsetbv_zero")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("try_xsetbv_ymm_nosse_begin")
            a.mov_reg_imm64(RAX, 0xC0000E27)
            a.jmp_label("epilog")

            # Illegal XSETBV(0, 5) [YMM=1 with SSE=0 / unsupported] -> #GP (0xC0000096)
            a.label("try_xsetbv_ymm_nosse_begin")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(RAX, 5)
            a.emit(b"\x0F\x01\xD1")
            a.mov_reg_imm64(RAX, 0xC0000E28)
            a.jmp_label("epilog")
            a.label("try_xsetbv_ymm_nosse_end")

            a.label("except_xsetbv_ymm_nosse")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("invpcid_valid")
            a.mov_reg_imm64(RAX, 0xC0000E29)
            a.jmp_label("epilog")

            # 4) INVPCID (66 0F 38 82 0A = invpcid rcx, [rdx])
            a.label("invpcid_valid")
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3100)  # PCID = 0 (legal whether CR4.PCIDE is 0 or 1)
            a.mov_reg_imm64(RAX, 0xFFFFF80100001000)
            a.mov_rva64_rax(0x3108)  # Canonical LinearAddr
            a.xor_reg_reg(RCX)  # Type 0 = individual-address
            a.lea_reg_rva(RDX, 0x3100)
            a.emit(b"\x66\x0F\x38\x82\x0A")
            a.mov_reg_imm64(RCX, 2)  # Type 2 = all-context
            a.lea_reg_rva(RDX, 0x3100)
            a.emit(b"\x66\x0F\x38\x82\x0A")

            # Illegal INVPCID Type == 4 -> #GP (0xC0000096)
            a.label("try_invpcid_type4_begin")
            a.mov_reg_imm64(RCX, 4)
            a.lea_reg_rva(RDX, 0x3100)
            a.emit(b"\x66\x0F\x38\x82\x0A")
            a.mov_reg_imm64(RAX, 0xC0000E2A)
            a.jmp_label("epilog")
            a.label("try_invpcid_type4_end")

            a.label("except_invpcid_type4")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("try_invpcid_noncanon_begin")
            a.mov_reg_imm64(RAX, 0xC0000E2B)
            a.jmp_label("epilog")

            # Illegal INVPCID Type == 0 with non-canonical LinearAddr -> #GP (0xC0000096)
            a.label("try_invpcid_noncanon_begin")
            a.mov_reg_imm64(RAX, 0x0001000000000000)
            a.mov_rva64_rax(0x3108)
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3100)
            a.emit(b"\x66\x0F\x38\x82\x0A")
            a.mov_reg_imm64(RAX, 0xC0000E2C)
            a.jmp_label("epilog")
            a.label("try_invpcid_noncanon_end")

            a.label("except_invpcid_noncanon")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("rdpmc_valid")
            a.mov_reg_imm64(RAX, 0xC0000E2D)
            a.jmp_label("epilog")

            # 5) RDPMC (0F 33):
            #    (a) Fixed counter 0 (ECX=0x40000000) matches RDMSR(0x309) monotonic progression
            a.label("rdpmc_valid")
            a.mov_reg_imm64(RCX, 0x309)
            a.emit(b"\x0F\x32")  # rdmsr -> EDX:EAX
            a.emit(b"\x48\xC1\xE2\x20")  # shl rdx, 32
            a.emit(b"\x48\x09\xD0")  # or rax, rdx
            a.mov_reg_reg(RBX, RAX)  # RBX = msr_before

            a.mov_reg_imm64(RCX, 0x40000000)
            a.emit(b"\x0F\x33")  # rdpmc -> EDX:EAX
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.test_rax_rax()
            a.jnz("rdpmc_fixed_nz")
            a.mov_reg_imm64(RAX, 0xC0000E2E)
            a.jmp_label("epilog")
            a.label("rdpmc_fixed_nz")
            a.cmp_rax_reg(RBX)
            a.jae("rdpmc_fixed_mono")
            a.mov_reg_imm64(RAX, 0xC0000E2F)
            a.jmp_label("epilog")
            a.label("rdpmc_fixed_mono")

            #    (b) GP counter 0 (ECX=0): WRMSR(0xC1, 0x12340000) -> RDPMC(0) >= 0x12340000
            a.mov_reg_imm64(RCX, 0xC1)
            a.mov_reg_imm64(RAX, 0x12340000)
            a.xor_reg_reg(RDX)
            a.emit(b"\x0F\x30")  # wrmsr
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\x33")  # rdpmc(0)
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.mov_reg_imm64(RCX, 0x12340000)
            a.cmp_rax_reg(RCX)
            a.jae("rdpmc_gp0_ok")
            a.mov_reg_imm64(RAX, 0xC0000E30)
            a.jmp_label("epilog")
            a.label("rdpmc_gp0_ok")

            #    (c) Invalid RDPMC index ECX=0x40000009 -> #GP (0xC0000096)
            a.label("try_rdpmc_bad_begin")
            a.mov_reg_imm64(RCX, 0x40000009)
            a.emit(b"\x0F\x33")
            a.mov_reg_imm64(RAX, 0xC0000E31)
            a.jmp_label("epilog")
            a.label("try_rdpmc_bad_end")

            a.label("except_rdpmc_bad")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("triple_noncanon_gp_loop")
            a.mov_reg_imm64(RAX, 0xC0000E32)
            a.jmp_label("epilog")

            # 6) 3 consecutive hardware non-canonical #GP faults in a loop (proves QEMU env->old_exception
            #    is reset via IRETQ and never escalates to INT 0x08 Double Fault or Triple Fault!)
            a.label("triple_noncanon_gp_loop")
            a.mov_reg_imm64(R12, 3)
            a.label("next_gp_iter")
            a.label("try_noncanon_gp_begin")
            a.mov_reg_imm64(RAX, 0x0001000000000000)
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax] -> hardware #GP
            a.mov_reg_imm64(RAX, 0xC0000E33)
            a.jmp_label("epilog")
            a.label("try_noncanon_gp_end")

            a.label("except_noncanon_gp")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("noncanon_gp_code_ok")
            a.mov_reg_imm64(RAX, 0xC0000E34)
            a.jmp_label("epilog")
            a.label("noncanon_gp_code_ok")
            a.emit(b"\x49\xFF\xCC")  # dec r12
            a.jnz("next_gp_iter")

            a.label("all_insn_ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            scopes = [
                ("try_xsetbv_ecx1_begin", "try_xsetbv_ecx1_end", "except_xsetbv_ecx1"),
                ("try_xsetbv_zero_begin", "try_xsetbv_zero_end", "except_xsetbv_zero"),
                ("try_xsetbv_ymm_nosse_begin", "try_xsetbv_ymm_nosse_end", "except_xsetbv_ymm_nosse"),
                ("try_invpcid_type4_begin", "try_invpcid_type4_end", "except_invpcid_type4"),
                ("try_invpcid_noncanon_begin", "try_invpcid_noncanon_end", "except_invpcid_noncanon"),
                ("try_rdpmc_bad_begin", "try_rdpmc_bad_end", "except_rdpmc_bad"),
                ("try_noncanon_gp_begin", "try_noncanon_gp_end", "except_noncanon_gp"),
            ]
            unw = bytearray()
            unw += struct.pack("<BBBB", 0x09, prolog_sz, 3, 0)
            unw += struct.pack("<BBBBBBH", prolog_sz, 0x62, 3, 0xC0, 1, 0x30, 0)
            unw += struct.pack("<II", a.labels["csh_thunk"], len(scopes))
            for b_lbl, e_lbl, h_lbl in scopes:
                unw += struct.pack("<IIII", a.labels[b_lbl], a.labels[e_lbl], 1, a.labels[h_lbl])
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 9, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
