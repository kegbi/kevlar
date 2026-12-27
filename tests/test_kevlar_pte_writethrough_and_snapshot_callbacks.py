#!/usr/bin/env python3
"""Adversarial unit tests for live self-referential PTE write-through, INVLPG, MOV CR3, dynamic allocation PTE coherence, worker-thread triple-#GP SEH, process-notify veto rollback, and snapshot-persisted kernel callbacks."""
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


def _put_astr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("ascii") + b"\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 1


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPteWritethroughAndSnapshotCallbacks(KevlarTestBase):
    def test_dynamic_alloc_pte_writethrough_invlpg_movcr3_worker_seh_and_pmu_coherence(self) -> None:
        imports = [
            "__C_specific_handler",
            "__security_cookie",
            "__security_check_cookie",
            "IoGetCurrentProcess",
            "PsGetProcessSectionBaseAddress",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "MmGetPhysicalAddress",
            "MmIsAddressValid",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
            "PsLookupProcessByProcessId",
            "ZwAllocateVirtualMemory",
            "NtOpenDirectoryObject",
            "ObQueryNameString",
            "ZwClose",
            "IoWMIOpenBlock",
            "IoWMIQueryAllData",
            "ObfDereferenceObject",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "KeWaitForSingleObject",
        ]

        data_init = bytearray(0x800)
        len_dev_dir, _ = _put_wstr(data_init, 0x040, "\\Device")
        # MSSmBios_RawSMBiosTables GUID {8F680850-A584-11D1-BF38-00A0C9062910}
        data_init[0x080:0x090] = struct.pack(
            "<IHH8B", 0x8F680850, 0xA584, 0x11D1, 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10
        )

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.label("prolog_end")

            # 1) Verify __imp___security_cookie points to ntoskrnl's live LoadConfig.SecurityCookie
            #    and __security_check_cookie validates it.
            a.mov_rax_rva64(iat["__security_cookie"])  # RAX = guest VA of __security_cookie
            a.mov_reg_reg(R14, RAX)
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax]
            a.mov_reg_reg(R15, RAX)
            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["__security_check_cookie"])

            a.call_iat(iat["IoGetCurrentProcess"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PsGetProcessSectionBaseAddress"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)  # RBX = ntoskrnl UcBase
            a.emit(b"\x48\x63\x43\x3C")  # movsxd rax, dword ptr [rbx+0x3C] (e_lfanew)
            a.emit(b"\x48\x01\xD8")  # add rax, rbx -> IMAGE_NT_HEADERS64
            # OptionalHeader (+0x18) + DataDirectory (+0x70) + ENTRY_LOAD_CONFIG (10 * 8 = 0x50) => +0xD8
            a.emit(b"\x8B\x88\xD8\x00\x00\x00")  # mov ecx, [rax+0xD8] (LoadConfig RVA)
            a.emit(b"\x48\x01\xD9")  # add rcx, rbx -> IMAGE_LOAD_CONFIG_DIRECTORY64
            a.emit(b"\x48\x8B\x41\x58")  # mov rax, [rcx+0x58] (SecurityCookie VA)
            a.cmp_rax_reg(R14)
            a.jz("cookie_va_synced")
            a.mov_reg_imm64(RAX, 0xC0000D01)
            a.jmp_label("epilog")
            a.label("cookie_va_synced")

            # 2) Touch PXE_SELFMAP FIRST so 0x1AD000 page tables are already materialized BEFORE
            #    allocating new pool pages, then verify dynamic allocations appear in PTE_BASE!
            a.mov_reg_imm64(RAX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jz("pxe_pre_ok")
            a.mov_reg_imm64(RAX, 0xC0000D02)
            a.jmp_label("epilog")
            a.label("pxe_pre_ok")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 0x52775074)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)  # R12 = PageA
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x49\x81\xC5\x00\x10\x00\x00")  # add r13, 0x1000 -> PageB

            a.mov_reg_imm64(RAX, 0x1111222233334444)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax
            a.mov_reg_imm64(RAX, 0xAAAABBBBCCCCDDDD)
            a.emit(b"\x49\x89\x45\x00")  # mov [r13], rax

            # Compute PteVaA = 0xFFFFF68000000000 + ((PageA & 0x0000FFFFFFFFF000) >> 9) -> R14
            a.mov_reg_reg(RAX, R12)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")  # and rax, rcx
            a.emit(b"\x48\xC1\xE8\x09")  # shr rax, 9
            a.mov_reg_imm64(R14, 0xFFFFF68000000000)
            a.emit(b"\x49\x01\xC6")  # add r14, rax -> PteVaA

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(RBX, RAX)  # RBX = PhysA

            a.emit(b"\x49\x8B\x06")  # mov rax, [r14] (OrigPteA)
            a.mov_rva64_rax(0x3100)  # save OrigPteA
            a.emit(b"\x83\xE0\x03")  # and eax, 3
            a.cmp_eax_imm32(3)
            a.jz("dyn_pte_flags_ok")
            a.mov_reg_imm64(RAX, 0xC0000D03)
            a.jmp_label("epilog")
            a.label("dyn_pte_flags_ok")

            a.mov_rax_rva64(0x3100)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.cmp_rax_reg(RBX)
            a.jz("dyn_pte_pfn_ok")
            a.mov_reg_imm64(RAX, 0xC0000D04)
            a.jmp_label("epilog")
            a.label("dyn_pte_pfn_ok")

            # 3a) Live PFN swap via direct raw guest write to [PteVaA] + INVLPG [PageA]:
            #     Remap PageA's PTE to PageB's PFN -> reading [PageA] sees PageB, writing [PageA] mutates [PageB]!
            a.emit(b"\x49\x8B\x46\x08")  # mov rax, [r14+8] (PteB)
            a.emit(b"\x49\x89\x06")  # mov [r14], rax (raw write-through to PteVaA!)
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12]

            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12]
            a.mov_reg_imm64(RCX, 0xAAAABBBBCCCCDDDD)
            a.cmp_rax_reg(RCX)
            a.jz("pfn_swap_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000D05)
            a.jmp_label("epilog")
            a.label("pfn_swap_read_ok")

            a.mov_reg_imm64(RAX, 0x5555666677778888)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax
            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [r13]
            a.mov_reg_imm64(RCX, 0x5555666677778888)
            a.cmp_rax_reg(RCX)
            a.jz("pfn_swap_write_ok")
            a.mov_reg_imm64(RAX, 0xC0000D06)
            a.jmp_label("epilog")
            a.label("pfn_swap_write_ok")

            # 3b) Live RW=0 protection via direct raw guest write to [PteVaA] + INVLPG [PageA]:
            #     Write (OrigPteA & ~2) -> read [PageA] returns original 0x1111222233334444, write [PageA] faults 0xC0000005!
            a.mov_rax_rva64(0x3100)
            a.emit(b"\x48\x83\xE0\xFD")  # and rax, ~2 (clear RW)
            a.emit(b"\x49\x89\x06")  # mov [r14], rax
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12]

            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12]
            a.mov_reg_imm64(RCX, 0x1111222233334444)
            a.cmp_rax_reg(RCX)
            a.jz("ro_pte_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000D07)
            a.jmp_label("epilog")
            a.label("ro_pte_read_ok")

            a.label("try_ro_write_begin")
            a.mov_reg_imm64(RAX, 0x9999)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax -> #PF write fault!
            a.mov_reg_imm64(RAX, 0xC0000D08)
            a.jmp_label("epilog")
            a.label("try_ro_write_end")

            a.label("except_ro_write")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("ro_write_faulted_ok")
            a.mov_reg_imm64(RAX, 0xC0000D09)
            a.jmp_label("epilog")
            a.label("ro_write_faulted_ok")

            # 3c) Live Present=0 unmap via direct raw guest write to [PteVaA]:
            #     MmIsAddressValid(PageA) == FALSE and reading [PageA] faults 0xC0000005!
            a.xor_reg_reg(RAX)
            a.emit(b"\x49\x89\x06")  # mov [r14], 0

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsAddressValid"])
            a.emit(b"\x84\xC0")  # test al, al
            a.jz("unmap_invalid_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0A)
            a.jmp_label("epilog")
            a.label("unmap_invalid_ok")

            a.label("try_unmap_read_begin")
            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12] -> #PF unmapped read fault!
            a.mov_reg_imm64(RAX, 0xC0000D0B)
            a.jmp_label("epilog")
            a.label("try_unmap_read_end")

            a.label("except_unmap_read")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("unmap_read_faulted_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0C)
            a.jmp_label("epilog")
            a.label("unmap_read_faulted_ok")

            # 3d) Restore OrigPteA through physical PT frame mapped via MmMapIoSpace(MmGetPhysicalAddress(PteVaA), 8, 0)
            #     followed by INVLPG [PageA] -> verifies physical PT edit + INVLPG syncs FlatView!
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 8)
            a.xor_reg_reg(R8)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(RBX, RAX)  # RBX = IoSpace VA for PteVaA

            a.mov_rax_rva64(0x3100)  # OrigPteA
            a.emit(b"\x48\x89\x03")  # mov [rbx], rax (edit physical PT directly outside self-ref window!)
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12] -> syncs FlatView from physical PT!

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 8)
            a.call_iat(iat["MmUnmapIoSpace"])

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsAddressValid"])
            a.cmp_eax_imm32(1)
            a.jz("invlpg_restore_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0D)
            a.jmp_label("epilog")
            a.label("invlpg_restore_valid_ok")

            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12]
            a.mov_reg_imm64(RCX, 0x1111222233334444)
            a.cmp_rax_reg(RCX)
            a.jz("invlpg_restore_val_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0E)
            a.jmp_label("epilog")
            a.label("invlpg_restore_val_ok")

            # Free pool allocation
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x52775074)
            a.call_iat(iat["ExFreePoolWithTag"])

            # 3e) Direct MOV CR3, reg (0F 22 D8) updates active self-ref window PXE_SELFMAP!
            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3110)  # &TargetEproc
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3110)
            a.emit(b"\x48\x8B\x40\x28")  # mov rax, [eproc+0x28] (DirectoryTableBase)
            a.mov_reg_reg(RBX, RAX)  # RBX = TargetCr3
            a.emit(b"\x0F\x22\xD8")  # mov cr3, rax

            a.mov_reg_imm64(RAX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x00")  # mov rax, [PXE_SELFMAP]
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFF000)
            a.emit(b"\x48\x21\xC8")
            a.mov_reg_reg(RDX, RBX)
            a.emit(b"\x48\x21\xCA")  # and rdx, rcx
            a.cmp_rax_reg(RDX)
            a.jz("mov_cr3_pxe_ok")
            a.mov_reg_imm64(RAX, 0x1AD002)
            a.emit(b"\x0F\x22\xD8")
            a.mov_reg_imm64(RAX, 0xC0000D0F)
            a.jmp_label("epilog")
            a.label("mov_cr3_pxe_ok")

            # Restore System CR3 (0x1AD002)
            a.mov_reg_imm64(RAX, 0x1AD002)
            a.emit(b"\x0F\x22\xD8")
            a.mov_reg_imm64(RAX, 0xFFFFF6FB7DBEDF68)
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0x80000000001AD063)
            a.cmp_rax_reg(RCX)
            a.jz("mov_cr3_restore_ok")
            a.mov_reg_imm64(RAX, 0xC0000D10)
            a.jmp_label("epilog")
            a.label("mov_cr3_restore_ok")

            # 4) ZwAllocateVirtualMemory (ProcVmMap) buffer passed to UcPtr-backed NtOpenDirectoryObject
            #    & ObQueryNameString + IoWMIOpenBlock dereference cleanup on ObfDereferenceObject!
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3120)  # BaseAddr = 0
            a.mov_reg_imm64(RAX, 0x2000)
            a.mov_rva64_rax(0x3128)  # RegionSize = 0x2000
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3120)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3128)
            a.mov_reg_imm64(RAX, 0x3000)  # MEM_COMMIT | MEM_RESERVE
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x3120)
            a.mov_reg_reg(R15, RAX)  # R15 = ProcVmMap user buffer

            # Build OBJECT_ATTRIBUTES for L"\\Device" inside ProcVmMap buffer [R15+0x100]!
            a.mov_reg_imm64(RAX, (len_dev_dir & 0xFFFF) | (((len_dev_dir + 2) & 0xFFFF) << 16))
            a.emit(b"\x49\x89\x87\x40\x01\x00\x00")  # mov [r15+0x140], rax (UNICODE_STRING)
            a.lea_reg_rva(RAX, 0x3040)
            a.emit(b"\x49\x89\x87\x48\x01\x00\x00")  # mov [r15+0x148], rax (Buffer)
            a.mov_reg_imm64(RAX, 48)
            a.emit(b"\x49\x89\x87\x00\x01\x00\x00")  # OA.Length
            a.xor_reg_reg(RAX)
            a.emit(b"\x49\x89\x87\x08\x01\x00\x00")  # OA.RootDirectory
            a.mov_reg_reg(RAX, R15)
            a.emit(b"\x48\x05\x40\x01\x00\x00")  # add rax, 0x140
            a.emit(b"\x49\x89\x87\x10\x01\x00\x00")  # OA.ObjectName
            a.mov_reg_imm64(RAX, 0x40)
            a.emit(b"\x49\x89\x87\x18\x01\x00\x00")  # OA.Attributes
            a.xor_reg_reg(RAX)
            a.emit(b"\x49\x89\x87\x20\x01\x00\x00")
            a.emit(b"\x49\x89\x87\x28\x01\x00\x00")

            a.mov_reg_reg(RCX, R15)  # &DirHandle inside ProcVmMap buffer [R15+0x00]
            a.mov_reg_imm64(RDX, 1)  # DIRECTORY_QUERY
            a.mov_reg_reg(R8, R15)
            a.emit(b"\x49\x81\xC0\x00\x01\x00\x00")  # add r8, 0x100
            a.call_iat(iat["NtOpenDirectoryObject"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.emit(b"\x49\x8B\x0F")  # mov rcx, [r15] (DirHandle)
            a.mov_reg_reg(RDX, R15)
            a.emit(b"\x48\x81\xC2\x00\x02\x00\x00")  # add rdx, 0x200 (ObjectNameInfo in ProcVmMap)
            a.mov_reg_imm64(R8, 0x200)
            a.mov_reg_reg(R9, R15)
            a.emit(b"\x49\x83\xC1\x10")  # add r9, 0x10 (&ReturnLength in ProcVmMap)
            a.call_iat(iat["ObQueryNameString"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.emit(b"\x41\x0F\xB7\x87\x00\x02\x00\x00")  # movzx eax, word ptr [r15+0x200] (UNICODE_STRING.Length)
            a.cmp_eax_imm32(len_dev_dir)
            a.jz("procvm_ucptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000D11)
            a.jmp_label("epilog")
            a.label("procvm_ucptr_ok")

            a.emit(b"\x49\x8B\x0F")
            a.call_iat(iat["ZwClose"])

            # IoWMIOpenBlock -> ObfDereferenceObject -> IoWMIQueryAllData returns STATUS_INVALID_HANDLE (0xC0000008)
            a.lea_reg_rva(RCX, 0x3080)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3130)  # &WmiObj
            a.call_iat(iat["IoWMIOpenBlock"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3130)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            a.mov_reg_imm64(RAX, 0x200)
            a.mov_rva64_rax(0x3138)
            a.mov_rax_rva64(0x3130)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3138)
            a.mov_reg_reg(R8, R15)
            a.call_iat(iat["IoWMIQueryAllData"])
            a.cmp_eax_imm32(0xC0000008)
            a.jz("wmi_deref_closed_ok")
            a.mov_reg_imm64(RAX, 0xC0000D12)
            a.jmp_label("epilog")
            a.label("wmi_deref_closed_ok")

            # 5a) INVPCID Type 2 with non-zero PCID (Desc[0] = 1) MUST fault #GP (0xC0000096)!
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3140)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3148)
            a.label("try_invpcid_t2_pcid1_begin")
            a.mov_reg_imm64(RCX, 2)
            a.lea_reg_rva(RDX, 0x3140)
            a.emit(b"\x66\x0F\x38\x82\x0A")
            a.mov_reg_imm64(RAX, 0xC0000D13)
            a.jmp_label("epilog")
            a.label("try_invpcid_t2_pcid1_end")

            a.label("except_invpcid_t2_pcid1")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("invpcid_t2_pcid1_ok")
            a.mov_reg_imm64(RAX, 0xC0000D14)
            a.jmp_label("epilog")
            a.label("invpcid_t2_pcid1_ok")

            # 5b) CPUID(0x0A) <-> WRMSR(0xC3) <-> RDPMC(2) coherence
            a.mov_reg_imm64(RAX, 0x0A)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")  # cpuid
            a.emit(b"\xC1\xE8\x08")  # shr eax, 8
            a.emit(b"\x25\xFF\x00\x00\x00")  # and eax, 0xFF (num GP counters)
            a.cmp_eax_imm32(4)
            a.jz("cpuid_0a_gp_ok")
            a.mov_reg_imm64(RAX, 0xC0000D15)
            a.jmp_label("epilog")
            a.label("cpuid_0a_gp_ok")

            a.mov_reg_imm64(RCX, 0xC3)  # IA32_PMC2
            a.mov_reg_imm64(RAX, 0x22220000)
            a.xor_reg_reg(RDX)
            a.emit(b"\x0F\x30")  # wrmsr
            a.mov_reg_imm64(RCX, 2)
            a.emit(b"\x0F\x33")  # rdpmc(2)
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.mov_reg_imm64(RCX, 0x22220000)
            a.cmp_rax_reg(RCX)
            a.jae("rdpmc2_bias_ok")
            a.mov_reg_imm64(RAX, 0xC0000D16)
            a.jmp_label("epilog")
            a.label("rdpmc2_bias_ok")

            # 6) Spawn worker thread that executes 3 consecutive hardware #GP SEH faults!
            a.lea_reg_rva(RCX, 0x3160)  # &ThrH
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3170)  # &Cid
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn_begin")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.mov_rax_rva64(0x3160)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3160)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(0x33F0)
            a.cmp_eax_imm32(0x3333)
            a.jz("worker_triple_seh_ok")
            a.mov_reg_imm64(RAX, 0xC0000D17)
            a.jmp_label("epilog")
            a.label("worker_triple_seh_ok")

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

            # Worker thread function with its own RUNTIME_FUNCTION + 3x non-canonical #GP loop!
            a.label("worker_fn_begin")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.label("worker_prolog_end")

            a.mov_reg_imm64(R12, 3)
            a.label("worker_gp_loop")
            a.label("try_worker_gp_begin")
            a.mov_reg_imm64(RAX, 0x0001000000000000)
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax] -> hardware #GP on worker engine!
            a.jmp_label("worker_exit")
            a.label("try_worker_gp_end")

            a.label("except_worker_gp")
            a.cmp_eax_imm32(0xC0000005)
            a.jnz("worker_exit")
            a.emit(b"\x49\xFF\xCC")  # dec r12
            a.jnz("worker_gp_loop")

            a.mov_reg_imm64(RAX, 0x3333)
            a.mov_rva64_rax(0x33F0)

            a.label("worker_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            a.label("worker_fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            p1 = a.labels["prolog_end"] - a.labels["fn_begin"]
            scopes1 = [
                ("try_ro_write_begin", "try_ro_write_end", "except_ro_write"),
                ("try_unmap_read_begin", "try_unmap_read_end", "except_unmap_read"),
                ("try_invpcid_t2_pcid1_begin", "try_invpcid_t2_pcid1_end", "except_invpcid_t2_pcid1"),
            ]
            unw1 = bytearray()
            unw1 += struct.pack("<BBBB", 0x09, p1, 6, 0)
            unw1 += struct.pack(
                "<BBBBBBBBBBBB",
                p1, 0xB2,  # sub rsp, 0x60 -> (0x60-8)/8 = 11
                9, 0xF0,   # push r15
                7, 0xE0,   # push r14
                5, 0xD0,   # push r13
                3, 0xC0,   # push r12
                1, 0x30,   # push rbx
            )
            unw1 += struct.pack("<II", a.labels["csh_thunk"], len(scopes1))
            for b_lbl, e_lbl, h_lbl in scopes1:
                unw1 += struct.pack("<IIII", a.labels[b_lbl], a.labels[e_lbl], 1, a.labels[h_lbl])

            unw2_rva = unw_rva + len(unw1)
            p2 = a.labels["worker_prolog_end"] - a.labels["worker_fn_begin"]
            unw2 = bytearray()
            unw2 += struct.pack("<BBBB", 0x09, p2, 2, 0)
            unw2 += struct.pack("<BBBB", p2, 0x52, 2, 0xC0)  # sub rsp, 0x30; push r12
            unw2 += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw2 += struct.pack(
                "<IIII",
                a.labels["try_worker_gp_begin"],
                a.labels["try_worker_gp_end"],
                1,
                a.labels["except_worker_gp"],
            )

            return bytes(unw1 + unw2), [
                (a.labels["fn_begin"], a.labels["fn_end"], unw_rva),
                (a.labels["worker_fn_begin"], a.labels["worker_fn_end"], unw2_rva),
            ]

        sys_bytes = build_synthetic_sys(
            imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind
        )
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--intel"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 6, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [], json.dumps(summary, indent=2))

    def test_process_notify_veto_rollback_and_snapshot_restored_callbacks(self) -> None:
        imports = [
            "PsSetCreateProcessNotifyRoutine",
            "PsSetCreateProcessNotifyRoutineEx",
            "PsSetCreateProcessNotifyRoutineEx2",
            "PsSetCreateThreadNotifyRoutineEx",
            "PsRemoveCreateThreadNotifyRoutine",
            "PsSetLoadImageNotifyRoutineEx",
            "PsRemoveLoadImageNotifyRoutine",
            "DbgSetDebugPrintCallback",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "KeWaitForSingleObject",
            "ObfDereferenceObject",
            "ZwClose",
            "DbgPrint",
        ]

        data_init = bytearray(0x600)
        _put_astr(data_init, 0x040, "PRE_UNLOAD_PING\n")
        _put_astr(data_init, 0x080, "SNAPSHOT_CALLBACKS_AND_VETO_VERIFIED\n")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            # Set DriverObject->DriverUnload (+0x68)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x48\x89\x41\x68")

            # 1) Register 3 process notify routines in order:
            #    cb1_legacy -> cb2_veto_ex -> cb3_after_ex
            a.lea_reg_label(RCX, "cb1_legacy")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutine"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_label(RCX, "cb2_veto_ex")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.xor_reg_reg(RCX)  # PsCreateProcessNotifySubsystems == 0
            a.lea_reg_label(RDX, "cb3_after_ex")
            a.xor_reg_reg(R8)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx2"])
            a.fail_if_nonzero_eax(3, "epilog")

            # 2) Register PsCreateThreadNotifyNonSystem (NotifyType=0), LoadImageEx, and DbgPrint callbacks
            a.xor_reg_reg(RCX)  # PsCreateThreadNotifyNonSystem == 0
            a.lea_reg_label(RDX, "thread_nonsys_cb")
            a.call_iat(iat["PsSetCreateThreadNotifyRoutineEx"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.lea_reg_label(RCX, "image_ex_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetLoadImageNotifyRoutineEx"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.lea_reg_label(RCX, "dbg_cb")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["DbgSetDebugPrintCallback"])
            a.fail_if_nonzero_eax(6, "epilog")

            # 3) Spawn a system thread via PsCreateSystemThread -> verify thread_nonsys_cb stays 0!
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3210)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "sys_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.mov_rax_rva64(0x3200)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3220)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x3220)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_rax_rva64(0x3220)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # System worker thread must NOT have triggered PsCreateThreadNotifyNonSystem!
            a.mov_rax_rva64(0x3160)
            a.test_rax_rax()
            a.jz("nonsys_filtered_ok")
            a.mov_reg_imm64(RAX, 0xC0000D51)
            a.jmp_label("epilog")
            a.label("nonsys_filtered_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("sys_worker")
            a.sub_rsp(0x28)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            # cb1_legacy(ParentId [RCX], ProcessId [RDX], Create [R8B])
            a.label("cb1_legacy")
            a.emit(b"\x45\x84\xC0")  # test r8b, r8b
            a.jz("cb1_exit")
            a.mov_rax_rva64(0x3100)
            a.emit(b"\x48\xFF\xC0")  # inc rax
            a.mov_rva64_rax(0x3100)
            a.ret()
            a.label("cb1_exit")
            a.mov_rax_rva64(0x3108)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3108)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3110)  # rollback exit PID
            a.ret()

            # cb2_veto_ex(Process [RCX], ProcessId [RDX], CreateInfo [R8])
            a.label("cb2_veto_ex")
            a.emit(b"\x4D\x85\xC0")  # test r8, r8
            a.jz("cb2_exit")
            a.mov_rax_rva64(0x3120)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3120)
            a.mov_reg_imm64(RAX, 0xBAD0)
            a.emit(b"\x48\x39\xC2")  # cmp rdx, rax
            a.jnz("cb2_allow")
            a.emit(b"\x41\xC7\x40\x40\x22\x00\x00\xC0")  # mov dword ptr [r8+0x40], 0xC0000022
            a.label("cb2_allow")
            a.ret()
            a.label("cb2_exit")
            a.mov_rax_rva64(0x3128)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3128)
            a.ret()

            # cb3_after_ex(Process [RCX], ProcessId [RDX], CreateInfo [R8])
            a.label("cb3_after_ex")
            a.emit(b"\x4D\x85\xC0")
            a.jz("cb3_exit")
            a.mov_rax_rva64(0x3140)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3140)
            a.ret()
            a.label("cb3_exit")
            a.mov_rax_rva64(0x3148)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3148)
            a.ret()

            # thread_nonsys_cb(ProcessId [RCX], ThreadId [RDX], Create [R8B])
            a.label("thread_nonsys_cb")
            a.mov_rax_rva64(0x3160)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3160)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3168)
            a.ret()

            # image_ex_cb(FullImageName [RCX], ProcessId [RDX], ImageInfo [R8])
            a.label("image_ex_cb")
            a.mov_rax_rva64(0x3170)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3170)
            a.emit(b"\x49\x8B\x40\x08")  # mov rax, [r8+8] (ImageBase)
            a.mov_rva64_rax(0x3178)
            a.ret()

            # dbg_cb(Output [RCX], ComponentId [EDX], Level [R8D])
            a.label("dbg_cb")
            a.mov_rax_rva64(0x3180)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3180)
            a.ret()

            # DriverUnload: runs in the --load-snapshot process after replayed notifications!
            a.label("driver_unload")
            a.sub_rsp(0x38)

            a.lea_reg_rva(RCX, 0x3040)
            a.call_iat(iat["DbgPrint"])

            # Verify veto rollback + allowed notify + non-system thread + image + dbgprint counters:
            # cb1_create == 2, cb1_exit == 1 (from veto rollback of 0xBAD0!), cb1_rollback_pid == 0xBAD0
            a.mov_rax_rva64(0x3100)
            a.cmp_eax_imm32(2)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3108)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3110)
            a.cmp_eax_imm32(0xBAD0)
            a.jnz("unload_fail")

            # cb2_create == 2, cb2_exit == 0 (vetoing routine itself is NOT called with Create=FALSE!)
            a.mov_rax_rva64(0x3120)
            a.cmp_eax_imm32(2)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3128)
            a.test_rax_rax()
            a.jnz("unload_fail")

            # cb3_create == 1 (skipped on vetoed 0xBAD0, invoked on 5555!), cb3_exit == 0
            a.mov_rax_rva64(0x3140)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3148)
            a.test_rax_rax()
            a.jnz("unload_fail")

            # thread_nonsys_cb: count == 1, tid == 5560
            a.mov_rax_rva64(0x3160)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3168)
            a.cmp_eax_imm32(5560)
            a.jnz("unload_fail")

            # image_ex_cb: count == 1, base == 0x7ff612340000
            a.mov_rax_rva64(0x3170)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3178)
            a.mov_reg_imm64(RCX, 0x00007FF612340000)
            a.cmp_rax_reg(RCX)
            a.jnz("unload_fail")

            # dbg_cb: count >= 1 after snapshot restore
            a.mov_rax_rva64(0x3180)
            a.test_rax_rax()
            a.jz("unload_fail")

            # Remove all 6 snapshot-restored callbacks and assert every removal returns STATUS_SUCCESS!
            a.lea_reg_label(RCX, "dbg_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["DbgSetDebugPrintCallback"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "image_ex_cb")
            a.call_iat(iat["PsRemoveLoadImageNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "thread_nonsys_cb")
            a.call_iat(iat["PsRemoveCreateThreadNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.xor_reg_reg(RCX)
            a.lea_reg_label(RDX, "cb3_after_ex")
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx2"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "cb2_veto_ex")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "cb1_legacy")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["DbgPrint"])

            a.label("unload_fail")
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(
                save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)]
            )
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))
            self.assertTrue((snap_dir / "callbacks.tsv").is_file(), "Snapshot missing callbacks.tsv")

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "fire_process_notify", "pid": 0xBAD0, "parent_pid": 4, "create": True},
                            {"op": "fire_process_notify", "pid": 5555, "parent_pid": 4, "create": True},
                            {
                                "op": "fire_thread_notify",
                                "pid": 5555,
                                "tid": 5560,
                                "create": True,
                                "system_thread": False,
                            },
                            {
                                "op": "fire_thread_notify",
                                "pid": 4,
                                "tid": 6600,
                                "create": True,
                                "system_thread": True,
                            },
                            {
                                "op": "fire_image_notify",
                                "pid": 5555,
                                "image_base": "0x7ff612340000",
                                "image_size": "0x25000",
                                "image_name": "\\Device\\HarddiskVolume3\\App\\client.exe",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            load_dir = tpath / "load_run"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir,
                sys_bytes,
                extra_args=[
                    "--load-snapshot",
                    str(snap_dir),
                    "--replay-ioctl",
                    str(replay_path),
                    "--test-unload",
                ],
            )
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load["seh_count"], 0, json.dumps(sum_load, indent=2))
            replays = sum_load.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 5, json.dumps(sum_load, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0xC0000022, json.dumps(replays, indent=2))
            self.assertEqual(int(replays[1]["status"], 16), 0, json.dumps(replays, indent=2))
            self.assertIn(
                "SNAPSHOT_CALLBACKS_AND_VETO_VERIFIED",
                cp_load.stdout,
                cp_load.stdout[-2500:],
            )


if __name__ == "__main__":
    unittest.main()
