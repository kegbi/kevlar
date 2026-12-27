#!/usr/bin/env python3
"""Adversarial regression tests for KEVLAR IRP cancellation, async FSD buffer lifecycle, APC unmasking/timeouts, 1 GB huge-page persistence, PML4E.PS=1 faults, and process VM isolation."""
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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarIrpCancelAndPagingIsolation(KevlarTestBase):
    def test_huge1gb_canonical_persistence_pml4e_swap_rsvd_pf_and_process_vm_isolation(self) -> None:
        """Verify 1 GB PDPTE.PS=1 overrides survive subsequent PTE/IPI syncs over canonical pages, PML4E swap & PS=1 reserved-bit #PF work, and user VAs stay isolated per process."""
        imports = [
            "__C_specific_handler",
            "MmPpeBase",
            "MmPxeBase",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmFreeContiguousMemory",
            "MmGetPhysicalAddress",
            "MmIsAddressValid",
            "KeIpiGenericCall",
            "ZwAllocateVirtualMemory",
            "ZwReadVirtualMemory",
            "PsLookupProcessByProcessId",
            "KeStackAttachProcess",
            "KeUnstackDetachProcess",
            "KeInitializeApc",
            "ObfDereferenceObject",
        ]

        # .data layout (0x3000..0x33FF):
        # 0x3000 : CanonBase = 0x0000000040205000 (inside 1 GB PDPTE[1] = 0x40000000..0x7FFFFFFF)
        # 0x3008 : CanonSize = 0x1000
        # 0x3010 : ProcAPtr (PID 0x1234)
        # 0x3018 : ProcBPtr (PID 0x1238)
        # 0x3020..0x305F : KAPC_STATE
        # 0x3060 : ProcABase = 0x0000000028000000
        # 0x3068 : ProcASize = 0x1000
        # 0x3070 : ReadScratch (8 B)
        # 0x3078 : ReadBytes (8 B)
        # 0x3080..0x30DF : _KAPC (0x58 B)
        data_init = bytearray(0x400)
        struct.pack_into("<QQ", data_init, 0x000, 0x0000000040205000, 0x1000)
        struct.pack_into("<QQ", data_init, 0x060, 0x0000000028000000, 0x1000)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)
            a.label("prolog_end")

            # 1) Allocate canonical user page at 0x40205000 and seed it with 0x1111111122222222
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)  # NtCurrentProcess()
            a.lea_reg_rva(RDX, 0x3000)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3008)
            a.mov_reg_imm64(RAX, 0x3000)  # MEM_COMMIT | MEM_RESERVE
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_reg_imm64(R13, 0x0000000040205000)
            a.mov_reg_imm64(RAX, 0x1111111122222222)
            a.emit(b"\x49\x89\x45\x00")  # [0x40205000] = canonical value

            # Seed physical page 0x100205000 (inside 1 GB frame 0x100000000) with 0xCAFEBABE88776655
            a.mov_reg_imm64(RCX, 0x0000000100205000)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.mov_reg_imm64(RAX, 0xCAFEBABE88776655)
            a.emit(b"\x49\x89\x06")  # [r14] = huge physical sentinel
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x1000)
            a.call_iat(iat["MmUnmapIoSpace"])

            # Overlay 1 GB huge page (PDPTE.PS = 1) at PDPTE[1] (VA 0x40000000..0x7FFFFFFF) -> PA 0x100000000 | 0xE7
            a.mov_rax_rva64(iat["MmPpeBase"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R12, RAX)  # R12 = MmPpeBase
            a.mov_reg_imm64(RAX, 0x00000001000000E7)
            a.emit(b"\x49\x89\x44\x24\x08")  # [MmPpeBase + 1*8] = 0x1000000E7

            # Touch [0x40205000] -> must read 0xCAFEBABE88776655 (populates gEngineAppliedOverrides)
            a.emit(b"\x49\x8B\x45\x00")
            a.mov_reg_imm64(RCX, 0xCAFEBABE88776655)
            a.cmp_rax_reg(RCX)
            a.jz("huge_initial_ok")
            a.mov_reg_imm64(RAX, 0xC0000F10)
            a.jmp_label("epilog")
            a.label("huge_initial_ok")

            # Force RequestGlobalTlbShootdown + SyncEngineCr3Overrides via KeIpiGenericCall!
            a.lea_reg_label(RCX, "ipi_noop_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeIpiGenericCall"])

            # Re-read [0x40205000] -> MUST STILL BE 0xCAFEBABE88776655 (NOT reverted to canonical 0x1111111122222222!)
            a.emit(b"\x49\x8B\x45\x00")
            a.mov_reg_imm64(RCX, 0xCAFEBABE88776655)
            a.cmp_rax_reg(RCX)
            a.jz("huge_after_sync_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("huge_after_sync_ok")

            # 2) Valid PML4E 512 GB subtree swap via [MmPxeBase + 2*8] (VA 0x0000010000000000) without MOV CR3
            a.mov_reg_imm64(RCX, 0x1000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R14, RAX)  # R14 = custom PDPT VA

            # Zero custom PDPT (512 qwords) and set PDPT[0] = 0x1000000E7 (1 GB huge page)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 512)
            a.xor_reg_reg(RAX)
            a.label("zero_pdpt")
            a.emit(b"\x48\x89\x01")
            a.emit(b"\x48\x83\xC1\x08")
            a.emit(b"\x48\xFF\xCA")
            a.jnz("zero_pdpt")

            a.mov_reg_imm64(RAX, 0x00000001000000E7)
            a.emit(b"\x49\x89\x06")  # CustomPdpt[0] = 0x1000000E7

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(RBX, RAX)  # RBX = CustomPdpt PA

            a.mov_rax_rva64(iat["MmPxeBase"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R15, RAX)  # R15 = MmPxeBase

            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x83\xC8\x67")  # CustomPdptPa | P|RW|US|A|D (PS=0)
            a.emit(b"\x49\x89\x47\x10")  # [MmPxeBase + 2*8] = valid PML4E

            a.mov_reg_imm64(R13, 0x0000010000205000)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jnz("pml4_swap_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("pml4_swap_valid_ok")

            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [0x0000010000205000]
            a.mov_reg_imm64(RCX, 0xCAFEBABE88776655)
            a.cmp_rax_reg(RCX)
            a.jz("pml4_swap_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000F13)
            a.jmp_label("epilog")
            a.label("pml4_swap_read_ok")

            # Unpopulated PDPT[1] under swapped PML4E (0x0000010040000000) MUST report MmIsAddressValid == FALSE
            a.mov_reg_imm64(RCX, 0x0000010040000000)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("pml4_unpop_blocked_ok")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label("pml4_unpop_blocked_ok")

            # 3) Set PML4E reserved bit 7 (PS=1, 0x80): [MmPxeBase + 2*8] = CustomPdptPa | 0xE7 -> MUST fault (#PF) & MmIsAddressValid == FALSE!
            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\xE7\x00\x00\x00")  # or rax, 0xE7 (bit 7 = 1!)
            a.emit(b"\x49\x89\x47\x10")  # [MmPxeBase + 2*8]

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("pml4_rsvd_invalid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label("pml4_rsvd_invalid_ok")

            a.label("try_pml4_rsvd_begin")
            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [r13] -> #PF caught by SEH scope 0!
            a.label("try_pml4_rsvd_end")
            a.mov_reg_imm64(RAX, 0xC0000F16)
            a.jmp_label("epilog")

            a.label("pml4_rsvd_caught")
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmFreeContiguousMemory"])

            # 4) Cross-process private user-VA isolation (ProcA PID 0x400 vs System & ProcB PID 0x800)
            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_reg_imm64(RCX, 0x800)
            a.lea_reg_rva(RDX, 0x3018)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(5, "epilog")

            # Attach to ProcA, allocate 0x28000000, write 0xAABBCCDDEEFF0011, and check CurrentApcEnvironment (2) -> ApcStateIndex == 1
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3020)
            a.call_iat(iat["KeStackAttachProcess"])

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3060)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3068)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_reg_imm64(R13, 0x0000000028000000)
            a.mov_reg_imm64(RAX, 0xAABBCCDDEEFF0011)
            a.emit(b"\x49\x89\x45\x00")

            # KeInitializeApc(&Apc, NULL /*current*/, CurrentApcEnvironment=2, kr, NULL, NULL, 0, NULL) -> Apc.ApcStateIndex (+0x50) == 1
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 2)  # CurrentApcEnvironment
            a.lea_reg_label(R9, "ipi_noop_cb")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])
            a.lea_reg_rva(RCX, 0x3080)
            a.emit(b"\x80\x79\x50\x01")  # cmp byte ptr [rcx+0x50], 1
            a.jz("apc_env_attached_ok")
            a.mov_reg_imm64(RAX, 0xC0000F17)
            a.jmp_label("epilog")
            a.label("apc_env_attached_ok")

            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["KeUnstackDetachProcess"])

            # Back in System (PID 4): 0x28000000 MUST NOT leak from ProcA!
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("sys_isolated_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F18)
            a.jmp_label("epilog")
            a.label("sys_isolated_valid_ok")

            a.label("try_sys_iso_begin")
            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [0x28000000] in System -> MUST #PF!
            a.label("try_sys_iso_end")
            a.mov_reg_imm64(RAX, 0xC0000F19)
            a.jmp_label("epilog")

            a.label("sys_iso_caught")
            # Attach to ProcB (PID 0x1238): 0x28000000 MUST also be unmapped and ZwReadVirtualMemory MUST fail!
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3020)
            a.call_iat(iat["KeStackAttachProcess"])

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("procb_isolated_ok")
            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["KeUnstackDetachProcess"])
            a.mov_reg_imm64(RAX, 0xC0000F1A)
            a.jmp_label("epilog")
            a.label("procb_isolated_ok")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_reg(RDX, R13)
            a.lea_reg_rva(R8, 0x3070)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3078)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwReadVirtualMemory"])
            a.emit(b"\x85\xC0")
            a.jnz("procb_zwread_denied_ok")
            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["KeUnstackDetachProcess"])
            a.mov_reg_imm64(RAX, 0xC0000F1B)
            a.jmp_label("epilog")
            a.label("procb_zwread_denied_ok")

            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["KeUnstackDetachProcess"])

            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            a.label("ipi_noop_cb")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("cspec_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unw_base_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            hdr = struct.pack("<BBBB", 0x09, prolog_size, 6, 0)
            codes = struct.pack(
                "<BBBBBBBBBBBB",
                prolog_size, 0x92,
                9, 0xF0,
                7, 0xE0,
                5, 0xD0,
                3, 0xC0,
                1, 0x30,
            )
            scopes = struct.pack(
                "<IIIIIIIII",
                2,
                a.labels["try_pml4_rsvd_begin"],
                a.labels["try_pml4_rsvd_end"],
                1,
                a.labels["pml4_rsvd_caught"],
                a.labels["try_sys_iso_begin"],
                a.labels["try_sys_iso_end"],
                1,
                a.labels["sys_iso_caught"],
            )
            unw = hdr + codes + struct.pack("<I", a.labels["cspec_thunk"]) + scopes
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_base_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_spinlock_apc_drain_reentrant_requeue_cross_thread_unmask_and_multiwait_timeout(self) -> None:
        """Verify ExReleaseSpinLockExclusive APC drain, KernelRoutine re-entrant _KAPC requeue, synthetic thread ApcQueueable, cross-thread KeLeaveCriticalRegionThread wakeup, and non-premature KeWaitForMultipleObjects timeout under burst APCs."""
        imports = [
            "ExAcquireSpinLockExclusive",
            "ExReleaseSpinLockExclusive",
            "KeGetCurrentThread",
            "KeInitializeApc",
            "KeInsertQueueApc",
            "KeRemoveQueueApc",
            "PsLookupThreadByThreadId",
            "ObfDereferenceObject",
            "ObReferenceObjectByHandle",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "KeWaitForMultipleObjects",
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegionThread",
            "KeDelayExecutionThread",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ZwClose",
        ]

        # .data layout (0x3000..0x34FF):
        # 0x3000 : EX_SPIN_LOCK (4 B)
        # 0x3008 : SpinApcCount (8 B)
        # 0x3010..0x3067 : SpinApc (_KAPC, 0x58 B)
        # 0x3070 : SynthThreadPtr (TID 8)
        # 0x3080..0x30D7 : SynthApc (_KAPC)
        # 0x30E0..0x30F7 : ReadyEv (_KEVENT, 24 B)
        # 0x3100..0x3117 : DoneEv (_KEVENT, 24 B)
        # 0x3120..0x3137 : ExtraEv (_KEVENT, 24 B)
        # 0x3140..0x314F : ObjArray[2] = { &DoneEv, &ExtraEv }
        # 0x3150 : WorkerHandle
        # 0x3158 : WorkerEthreadPtr
        # 0x3160 : WorkerNormalApcCount
        # 0x3168 : WorkerBurstApcCount
        # 0x3170 : WorkerWaitResult (initialized to 0xFFFFFFFF)
        # 0x3178 : ShortSleep2ms (-20,000 = 2 ms)
        # 0x3180 : WaitTimeout240ms (-2,400,000 = 240 ms)
        # 0x3190..0x31E7 : WorkerNormalApc (_KAPC)
        # 0x3200..0x33FF : 5x WorkerBurstApcs (5 * 0x60 B)
        data_init = bytearray(0x500)
        struct.pack_into("<Q", data_init, 0x170, 0xFFFFFFFFFFFFFFFF)
        struct.pack_into("<q", data_init, 0x178, -20000)
        struct.pack_into("<q", data_init, 0x180, -2400000)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x58)

            # Part A: ExAcquireSpinLockExclusive -> queue Special APC -> ExReleaseSpinLockExclusive drains & re-entrantly requeues!
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExAcquireSpinLockExclusive"])
            a.mov_reg_reg(R12, RAX)  # R12 = OldIrql (0)

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(RCX, 0x3010)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "reentrant_spin_kr")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3010)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("spin_apc_queued")
            a.mov_reg_imm64(RAX, 0xC0000F20)
            a.jmp_label("epilog")
            a.label("spin_apc_queued")

            # Must still be masked while spinlock holds DISPATCH_LEVEL!
            a.mov_rax_rva64(0x3008)
            a.test_rax_rax()
            a.jz("spin_apc_still_masked")
            a.mov_reg_imm64(RAX, 0xC0000F21)
            a.jmp_label("epilog")
            a.label("spin_apc_still_masked")

            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ExReleaseSpinLockExclusive"])

            # Must have run twice (initial + re-entrant requeue inside KernelRoutine)!
            a.mov_rax_rva64(0x3008)
            a.cmp_eax_imm32(2)
            a.jz("spin_apc_drained_twice")
            a.mov_reg_imm64(RAX, 0xC0000F22)
            a.jmp_label("epilog")
            a.label("spin_apc_drained_twice")

            # Part B: PsLookupThreadByThreadId(8) synthetic thread must have ApcQueueable (0x4000)
            a.mov_reg_imm64(RCX, 8)
            a.lea_reg_rva(RDX, 0x3070)
            a.call_iat(iat["PsLookupThreadByThreadId"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.lea_reg_rva(RCX, 0x3080)
            a.mov_rax_rva64(0x3070)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "burst_apc_kr")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("synth_tid8_queue_ok")
            a.mov_reg_imm64(RAX, 0xC0000F23)
            a.jmp_label("epilog")
            a.label("synth_tid8_queue_ok")

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["KeRemoveQueueApc"])
            a.mov_rax_rva64(0x3070)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            # Part C: Cross-thread KeLeaveCriticalRegionThread wakeup + 5 burst APCs during 240 ms KeWaitForMultipleObjects
            for ev_rva in (0x30E0, 0x3100, 0x3120):
                a.lea_reg_rva(RCX, ev_rva)
                a.xor_reg_reg(RDX)  # NotificationEvent
                a.xor_reg_reg(R8)
                a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rva64_rax(0x3140)
            a.lea_reg_rva(RAX, 0x3120)
            a.mov_rva64_rax(0x3148)

            a.lea_reg_rva(RCX, 0x3150)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_proc")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3150)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3158)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(5, "epilog")

            # Wait for ReadyEv (worker entered critical region & is entering 240 ms multi-wait)
            a.lea_reg_rva(RCX, 0x30E0)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Sleep 2 ms so worker is parked inside WaitForMultipleObjects
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3178)
            a.call_iat(iat["KeDelayExecutionThread"])

            # Queue Normal Kernel APC to worker (masked by worker's KernelApcDisable == -1)
            a.lea_reg_rva(RCX, 0x3190)
            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "worker_norm_kr")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_norm_nr")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)  # KernelMode
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3190)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3178)
            a.call_iat(iat["KeDelayExecutionThread"])

            # Must still be 0 while masked!
            a.mov_rax_rva64(0x3160)
            a.test_rax_rax()
            a.jz("worker_norm_still_masked")
            a.mov_reg_imm64(RAX, 0xC0000F24)
            a.jmp_label("epilog")
            a.label("worker_norm_still_masked")

            # Unmask worker remotely via KeLeaveCriticalRegionThread(WorkerEthreadPtr)!
            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["KeLeaveCriticalRegionThread"])

            # Fire 5 rapid Special Kernel APCs spaced 2 ms apart (would burn 6*50ms = 300ms > 240ms if StepMultiWait rounded!)
            a.xor_reg_reg(R13)
            a.lea_reg_rva(R14, 0x3200)
            a.label("burst_loop")
            a.mov_reg_reg(RCX, R14)
            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "burst_apc_kr")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3178)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.emit(b"\x49\x83\xC6\x60")  # r14 += 0x60
            a.emit(b"\x49\xFF\xC5")      # inc r13
            a.emit(b"\x49\x83\xFD\x05")  # cmp r13, 5
            a.jb("burst_loop")

            # Now signal DoneEv well before 240 ms and join worker thread!
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Verify WorkerWaitResult == STATUS_WAIT_0 (0), NormalApcCount == 1, BurstApcCount == 5!
            a.mov_rax_rva64(0x3170)
            a.test_rax_rax()
            a.jz("worker_wait0_ok")
            a.mov_reg_imm64(RAX, 0xC0000F25)
            a.jmp_label("epilog")
            a.label("worker_wait0_ok")

            a.mov_rax_rva64(0x3160)
            a.cmp_eax_imm32(1)
            a.jz("worker_norm_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000F26)
            a.jmp_label("epilog")
            a.label("worker_norm_ran_ok")

            a.mov_rax_rva64(0x3168)
            a.cmp_eax_imm32(5)
            a.jz("worker_burst_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000F27)
            a.jmp_label("epilog")
            a.label("worker_burst_ran_ok")

            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3150)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # KernelRoutine(Apc=RCX, ...): verify Apc->Inserted (+0x52) == 0, bump SpinApcCount, and re-queue once!
            a.label("reentrant_spin_kr")
            a.sub_rsp(0x28)
            a.emit(b"\x80\x79\x52\x00")  # cmp byte ptr [rcx+0x52], 0
            a.jnz("reent_skip")
            a.mov_rax_rva64(0x3008)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3008)
            a.cmp_eax_imm32(1)
            a.jnz("reent_skip")
            # Re-queue the exact same _KAPC (RCX)!
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.label("reent_skip")
            a.add_rsp(0x28)
            a.ret()

            a.label("worker_norm_kr")
            a.ret()

            a.label("worker_norm_nr")
            a.lea_reg_rva(RAX, 0x3160)
            a.emit(b"\xF0\x48\xFF\x00")  # lock inc qword [0x3160]
            a.ret()

            a.label("burst_apc_kr")
            a.lea_reg_rva(RAX, 0x3168)
            a.emit(b"\xF0\x48\xFF\x00")  # lock inc qword [0x3168]
            a.ret()

            # Worker thread: enter critical region, signal ReadyEv, wait 240 ms on [DoneEv, ExtraEv]
            a.label("worker_proc")
            a.sub_rsp(0x48)
            a.call_iat(iat["KeEnterCriticalRegion"])
            a.lea_reg_rva(RCX, 0x30E0)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_reg_imm64(RCX, 2)
            a.lea_reg_rva(RDX, 0x3140)
            a.mov_reg_imm64(R8, 1)  # WaitAny
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # KernelMode
            a.mov_rsp_off_reg(0x28, RAX)  # Alertable = FALSE
            a.lea_reg_rva(RAX, 0x3180)    # 240 ms timeout
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeWaitForMultipleObjects"])
            a.emit(b"\x48\x63\xC0")  # movsxd rax, eax
            a.mov_rva64_rax(0x3170)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x48)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == '__main__':
    unittest.main()
