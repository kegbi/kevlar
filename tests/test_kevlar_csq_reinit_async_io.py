#!/usr/bin/env python3
"""Regression tests for KEVLAR _IO_CSQ cancel-safe IRP queues, IoRegister[Boot]DriverReinitialization lifecycle, and 64-bit async guest-device I/O (Event + ApcRoutine + ApcContext)."""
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
class TestKevlarCsqReinitAsyncIo(KevlarTestBase):
    def test_io_csq_cancel_safe_queue_and_filtered_peek(self) -> None:
        """Verify IoCsqInitializeEx, IoCsqInsertIrpEx (veto + Context + NULL-Context), IoCancelIrp -> IopCsqCancelRoutine, IoCsqRemoveIrp, and IoCsqRemoveNextIrp(PeekContext)."""
        imports = [
            "KeInitializeSpinLock",
            "KeAcquireSpinLockRaiseToDpc",
            "KeReleaseSpinLock",
            "KeGetCurrentIrql",
            "IoCsqInitializeEx",
            "IoCsqInsertIrp",
            "IoCsqInsertIrpEx",
            "IoCsqRemoveIrp",
            "IoCsqRemoveNextIrp",
            "IoAllocateIrp",
            "IoFreeIrp",
            "IoCancelIrp",
            "IofCompleteRequest",
        ]

        # .data layout (0x3000..0x3FFF):
        # 0x3000: IO_CSQ (0x40 B)
        # 0x3040: LIST_ENTRY QueueHead (0x10 B)
        # 0x3050: KSPIN_LOCK QueueLock (8 B)
        # 0x3060: IO_CSQ_IRP_CONTEXT Ctx1 (0x18 B)
        # 0x3080: IO_CSQ_IRP_CONTEXT Ctx2 (0x18 B)
        # 0x30A0: CanceledCompleteCount (8 B)
        # 0x30A8: LockIrqlMismatchCount (8 B)
        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)

            # Initialize QueueHead circular LIST_ENTRY at 0x3040 and QueueLock at 0x3050
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3040)
            a.mov_rva64_rax(0x3048)
            a.lea_reg_rva(RCX, 0x3050)
            a.call_iat(iat["KeInitializeSpinLock"])

            # IoCsqInitializeEx(&Csq, csq_insert_ex, csq_remove, csq_peek_next, csq_acquire, csq_release, csq_complete_canceled)
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_label(RDX, "csq_insert_ex")
            a.lea_reg_label(R8, "csq_remove")
            a.lea_reg_label(R9, "csq_peek_next")
            a.lea_reg_label(RAX, "csq_acquire")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "csq_release")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_label(RAX, "csq_complete_canceled")
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCsqInitializeEx"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Allocate 3 IRPs (R12=IRP1, R13=IRP2, R14=IRP3)
            for reg_dst, tag_val in ((R12, 0x11), (R13, 0x22), (R14, 0x33)):
                a.mov_reg_imm64(RCX, 1)
                a.xor_reg_reg(RDX)
                a.call_iat(iat["IoAllocateIrp"])
                a.fail_if_zero(2, "epilog")
                a.mov_reg_reg(reg_dst, RAX)
                # Set Irp->Tail.Overlay.DriverContext[0] (+0x78) = tag_val
                a.mov_reg_imm64(RCX, tag_val)
                a.emit(b"\x48\x89\x48\x78")

            # 1) Test CsqInsertIrpEx rejection when InsertContext == 0xDEAD -> returns 0xC00000A3
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, 0x3060)
            a.mov_reg_imm64(R9, 0xDEAD)
            a.call_iat(iat["IoCsqInsertIrpEx"])
            a.cmp_eax_imm32(0xC00000A3)
            a.jz("veto_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("veto_ok")

            # 2) Enqueue IRP1 (with Ctx1), IRP2 (with Ctx2), and IRP3 (Context == NULL via IoCsqInsertIrp!)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, 0x3060)
            a.mov_reg_imm64(R9, 0x11)
            a.call_iat(iat["IoCsqInsertIrpEx"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R13)
            a.lea_reg_rva(R8, 0x3080)
            a.mov_reg_imm64(R9, 0x22)
            a.call_iat(iat["IoCsqInsertIrpEx"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R14)
            a.xor_reg_reg(R8)  # Context == NULL
            a.call_iat(iat["IoCsqInsertIrp"])

            # 3) Cancel IRP1 via IoCancelIrp(R12) -> must return TRUE, invoke csq_complete_canceled,
            #    set IRP1->IoStatus.Status == 0xC0000120, and make IoCsqRemoveIrp(&Csq, &Ctx1) return NULL!
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["IoCancelIrp"])
            a.cmp_eax_imm32(1)
            a.jz("csq_cancel_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("csq_cancel_ok")

            a.mov_rax_rva64(0x30A0)
            a.cmp_eax_imm32(1)
            a.jz("csq_canceled_cb_ran")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("csq_canceled_cb_ran")

            a.emit(b"\x41\x8B\x44\x24\x30")  # mov eax, [r12+0x30]
            a.cmp_eax_imm32(0xC0000120)
            a.jz("csq_cancel_status_ok")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("csq_cancel_status_ok")

            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3060)
            a.call_iat(iat["IoCsqRemoveIrp"])
            a.test_rax_rax()
            a.jz("remove_cancelled_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("remove_cancelled_null_ok")

            # 4) Filtered dequeue: IoCsqRemoveNextIrp(&Csq, PeekContext=0x33) -> must skip IRP2 (0x22) and return IRP3 (R14)!
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x33)
            a.call_iat(iat["IoCsqRemoveNextIrp"])
            a.cmp_rax_reg(R14)
            a.jz("peek_filtered_irp3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label("peek_filtered_irp3_ok")

            # 5) Context dequeue: IoCsqRemoveIrp(&Csq, &Ctx2) -> must return IRP2 (R13)!
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["IoCsqRemoveIrp"])
            a.cmp_rax_reg(R13)
            a.jz("remove_ctx2_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("remove_ctx2_ok")

            # 6) Queue is now empty -> IoCsqRemoveNextIrp(&Csq, NULL) returns NULL, and zero IRQL mismatches occurred!
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoCsqRemoveNextIrp"])
            a.test_rax_rax()
            a.jz("empty_queue_ok")
            a.mov_reg_imm64(RAX, 0xC0000E08)
            a.jmp_label("epilog")
            a.label("empty_queue_ok")

            a.mov_rax_rva64(0x30A8)
            a.test_rax_rax()
            a.jz("lock_irql_all_ok")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("lock_irql_all_ok")

            for reg_free in (R12, R13, R14):
                a.mov_reg_reg(RCX, reg_free)
                a.call_iat(iat["IoFreeIrp"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # VOID csq_acquire(PIO_CSQ Csq, PKIRQL Irql)
            a.label("csq_acquire")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)  # PKIRQL
            a.lea_reg_rva(RCX, 0x3050)
            a.call_iat(iat["KeAcquireSpinLockRaiseToDpc"])
            a.emit(b"\x88\x03")  # mov [rbx], al
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # VOID csq_release(PIO_CSQ Csq, KIRQL Irql)
            a.label("csq_release")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3050)
            # RDX already holds KIRQL Irql
            a.call_iat(iat["KeReleaseSpinLock"])
            a.add_rsp(0x28)
            a.ret()

            # NTSTATUS csq_insert_ex(PIO_CSQ Csq, PIRP Irp, PVOID InsertContext)
            a.label("csq_insert_ex")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RBX, RDX)  # Irp
            a.mov_reg_reg(R12, R8)   # InsertContext
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jz("ins_irql_ok")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x30A8)
            a.label("ins_irql_ok")
            a.mov_reg_imm64(RAX, 0xDEAD)
            a.cmp_rax_reg(R12)
            a.jnz("ins_do_link")
            a.mov_reg_imm64(RAX, 0xC00000A3)
            a.jmp_label("ins_done")
            a.label("ins_do_link")
            # InsertTailList(&QueueHead[0x3040], &Irp->Tail.Overlay.ListEntry[+0xA8])
            a.lea_reg_rva(RCX, 0x3040)       # Head
            a.emit(b"\x48\x8D\x93\xA8\x00\x00\x00")  # lea rdx, [rbx+0xA8] (Entry)
            a.emit(b"\x48\x8B\x41\x08")      # mov rax, [rcx+8] (Blink)
            a.emit(b"\x48\x89\x0A")          # mov [rdx], rcx (Entry->Flink = Head)
            a.emit(b"\x48\x89\x42\x08")      # mov [rdx+8], rax (Entry->Blink = Blink)
            a.emit(b"\x48\x89\x10")          # mov [rax], rdx (Blink->Flink = Entry)
            a.emit(b"\x48\x89\x51\x08")      # mov [rcx+8], rdx (Head->Blink = Entry)
            a.xor_reg_reg(RAX)
            a.label("ins_done")
            a.add_rsp(0x28)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # VOID csq_remove(PIO_CSQ Csq, PIRP Irp)
            a.label("csq_remove")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jz("rem_irql_ok")
            a.mov_reg_imm64(RAX, 2)
            a.mov_rva64_rax(0x30A8)
            a.label("rem_irql_ok")
            # RemoveEntryList(&Irp->Tail.Overlay.ListEntry[+0xA8])
            a.emit(b"\x48\x8D\x93\xA8\x00\x00\x00")  # lea rdx, [rbx+0xA8]
            a.emit(b"\x48\x8B\x02")                  # mov rax, [rdx] (Flink)
            a.emit(b"\x48\x8B\x4A\x08")              # mov rcx, [rdx+8] (Blink)
            a.emit(b"\x48\x89\x01")                  # mov [rcx], rax (Blink->Flink = Flink)
            a.emit(b"\x48\x89\x48\x08")              # mov [rax+8], rcx (Flink->Blink = Blink)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # PIRP csq_peek_next(PIO_CSQ Csq, PIRP Irp, PVOID PeekContext)
            a.label("csq_peek_next")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RBX, RDX)  # StartAfterIrp
            a.mov_reg_reg(R12, R8)   # PeekContext (0 = any, nonzero = match DriverContext[0])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jz("peek_irql_ok")
            a.mov_reg_imm64(RAX, 3)
            a.mov_rva64_rax(0x30A8)
            a.label("peek_irql_ok")
            a.lea_reg_rva(RCX, 0x3040)  # Head
            a.emit(b"\x48\x85\xDB")     # test rbx, rbx
            a.jnz("peek_from_irp")
            a.emit(b"\x48\x8B\x11")     # mov rdx, [rcx] (Head->Flink)
            a.jmp_label("peek_loop")
            a.label("peek_from_irp")
            a.emit(b"\x48\x8B\x93\xA8\x00\x00\x00")  # mov rdx, [rbx+0xA8] (Irp->ListEntry.Flink)
            a.label("peek_loop")
            a.emit(b"\x48\x39\xCA")     # cmp rdx, rcx (End of list?)
            a.jz("peek_none")
            a.emit(b"\x48\x8D\x82\x58\xFF\xFF\xFF")  # lea rax, [rdx-0xA8] (CONTAINING_RECORD _IRP)
            a.emit(b"\x4D\x85\xE4")     # test r12, r12 (PeekContext == NULL?)
            a.jz("peek_found")
            a.emit(b"\x4C\x39\x60\x78")  # cmp [rax+0x78], r12 (DriverContext[0] == PeekContext?)
            a.jz("peek_found")
            a.emit(b"\x48\x8B\x12")     # mov rdx, [rdx] (Next Flink)
            a.jmp_label("peek_loop")
            a.label("peek_none")
            a.xor_reg_reg(RAX)
            a.label("peek_found")
            a.add_rsp(0x28)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # VOID csq_complete_canceled(PIO_CSQ Csq, PIRP Irp)
            a.label("csq_complete_canceled")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x30A0)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x30A0)
            a.emit(b"\xC7\x42\x30\x20\x01\x00\xC0")       # Irp->IoStatus.Status = STATUS_CANCELLED
            a.emit(b"\x48\xC7\x42\x38\x00\x00\x00\x00")   # Irp->IoStatus.Information = 0
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_driver_reinit_lifecycle_and_guest_device_64bit_async_io(self) -> None:
        """Verify IoRegisterDriverReinitialization (Count=1 -> Count=2) executes BEFORE IoRegisterBootDriverReinitialization (Count=1) with DriverExtension->Count populated, plus 64-bit ByteOffset & Key propagation, CurrentByteOffset advance, Event Header.SignalState, and Kernel-APC-masked PIO_APC_ROUTINE delivery."""
        imports = [
            "RtlInitUnicodeString",
            "IoRegisterDriverReinitialization",
            "IoRegisterBootDriverReinitialization",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "ZwCreateFile",
            "ZwCreateEvent",
            "ZwClearEvent",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "KeReadStateEvent",
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegion",
            "ZwWriteFile",
            "ZwReadFile",
            "ZwDeviceIoControlFile",
            "ZwClose",
            "IofCompleteRequest",
            "DbgPrint",
        ]

        data_init = bytearray(0x800)
        _put_wstr(data_init, 0x000, "\\Device\\KevlarAsync64")
        _put_wstr(data_init, 0x060, "\\DosDevices\\KevlarAsync64")
        _put_wstr(data_init, 0x0C0, "\\??\\KevlarAsync64")
        msg = b"REINIT_AND_64BIT_ASYNC_IO_ALL_VERIFIED\n\x00"
        data_init[0x140 : 0x140 + len(msg)] = msg
        # 64-bit write offset = 0x0000000512345678 (> 20 GB, proving zero 32-bit ULONG truncation!)
        struct.pack_into("<Q", data_init, 0x1A0, 0x0000000512345678)
        struct.pack_into("<I", data_init, 0x1A8, 0xA55A1234)  # Key
        struct.pack_into("<Q", data_init, 0x1B0, 0x1122334455667788)  # Write payload

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3200)

            # Install IRP_MJ_CREATE(0), CLOSE(2), READ(3), WRITE(4), DEVICE_CONTROL(0xE), CLEANUP(0x12)
            a.lea_reg_label(RAX, "dev_dispatch")
            for mj in (0x00, 0x02, 0x03, 0x04, 0x0E, 0x12):
                off = 0x70 + mj * 8
                a.emit(b"\x49\x89\x84\x24" + struct.pack("<I", off))

            # Register BootDriverReinitialization FIRST, then regular DriverReinitialization SECOND:
            # Windows NT (IopCallDriverReinitializationRoutines -> IopCallBootDriverReinitializationRoutines)
            # MUST still execute DriverReinitialization (Pass 1 & Pass 2) BEFORE BootDriverReinitialization!
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_label(RDX, "boot_reinit_cb")
            a.mov_reg_imm64(R8, 0xB007)
            a.call_iat(iat["IoRegisterBootDriverReinitialization"])

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_label(RDX, "drv_reinit_cb")
            a.mov_reg_imm64(R8, 0xD111)
            a.call_iat(iat["IoRegisterDriverReinitialization"])

            a.xor_reg_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()

            # VOID drv_reinit_cb(PDRIVER_OBJECT DriverObject, PVOID Context, ULONG Count)
            a.label("drv_reinit_cb")
            a.push_reg(R12)
            a.sub_rsp(0x20)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            a.mov_reg_imm64(RAX, 0xD111)
            a.cmp_rax_reg(RDX)
            a.jnz("drv_reinit_out")

            # Verify DriverObject->DriverExtension->Count (+0x30 -> +0x10) == R8 (Count)!
            a.emit(b"\x49\x8B\x44\x24\x30")  # mov rax, [r12+0x30] (DriverExtension)
            a.emit(b"\x8B\x40\x10")          # mov eax, [rax+0x10] (DriverExtension->Count)
            a.cmp_rax_reg(R8)
            a.jnz("drv_reinit_out")

            a.mov_reg_imm64(RAX, 1)
            a.cmp_rax_reg(R8)
            a.jnz("drv_reinit_pass2")

            # Pass 1 (Count == 1): must run BEFORE boot_reinit_cb (Seq == 0 -> 1), then self-requeue!
            a.mov_rax_rva64(0x3210)
            a.test_rax_rax()
            a.jnz("drv_reinit_out")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3210)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_label(RDX, "drv_reinit_cb")
            a.mov_reg_imm64(R8, 0xD111)
            a.call_iat(iat["IoRegisterDriverReinitialization"])
            a.jmp_label("drv_reinit_out")

            a.label("drv_reinit_pass2")
            a.mov_reg_imm64(RAX, 2)
            a.cmp_rax_reg(R8)
            a.jnz("drv_reinit_out")
            a.mov_rax_rva64(0x3210)
            a.cmp_eax_imm32(1)
            a.jnz("drv_reinit_out")
            a.mov_reg_imm64(RAX, 2)
            a.mov_rva64_rax(0x3210)  # Seq = 2

            a.label("drv_reinit_out")
            a.add_rsp(0x20)
            a.pop_reg(R12)
            a.ret()

            # VOID boot_reinit_cb(PDRIVER_OBJECT DriverObject, PVOID Context, ULONG Count)
            a.label("boot_reinit_cb")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x70)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            a.mov_reg_imm64(RAX, 0xB007)
            a.cmp_rax_reg(RDX)
            a.jnz("reinit_done")
            a.mov_reg_imm64(RAX, 1)
            a.cmp_rax_reg(R8)
            a.jnz("reinit_done")
            # Must run AFTER both passes of drv_reinit_cb (Seq == 2)!
            a.mov_rax_rva64(0x3210)
            a.cmp_eax_imm32(2)
            a.jnz("reinit_done")

            for us_rva, str_rva in ((0x3220, 0x3000), (0x3230, 0x3060), (0x3240, 0x30C0)):
                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3220)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3250)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            a.lea_reg_rva(RCX, 0x3230)
            a.lea_reg_rva(RDX, 0x3220)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            # OBJECT_ATTRIBUTES at 0x3260 for "\\??\\KevlarAsync64"
            a.mov_reg_imm64(RAX, 0x30)
            a.mov_rva64_rax(0x3260)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rva64_rax(0x3270)
            a.mov_reg_imm64(RAX, 0x40)  # OBJ_CASE_INSENSITIVE
            a.mov_rva64_rax(0x3278)

            # ZwCreateFile(&DevHandle[0x32A0], GENERIC_READ|GENERIC_WRITE, &OA, &Iosb[0x32B0], ...)
            a.lea_reg_rva(RCX, 0x32A0)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, 0x3260)
            a.lea_reg_rva(R9, 0x32B0)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)  # FILE_OPEN
            a.mov_rsp_off_reg(0x38, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            # ZwCreateEvent(&EvHandle[0x32A8], EVENT_ALL_ACCESS, NULL, NotificationEvent(0), FALSE)
            a.lea_reg_rva(RCX, 0x32A8)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwCreateEvent"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            # Resolve guest _KEVENT* object pointer via ObReferenceObjectByHandle -> R13
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x32C0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x32C0)
            a.mov_reg_reg(R13, RAX)

            # Enter critical region so Normal Kernel I/O completion APC is MASKED during ZwWriteFile!
            a.call_iat(iat["KeEnterCriticalRegion"])

            # ZwWriteFile(DevHandle, EvHandle, io_apc_cb, 0xCAFE7777, &Iosb[0x32D0], &Payload[0x31B0], 8, &Off64[0x31A0], &Key[0x31A8])
            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_imm64(R9, 0xCAFE7777)
            a.lea_reg_rva(RAX, 0x32D0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x31B0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x31A0)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x31A8)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwWriteFile"])
            a.emit(b"\x85\xC0")
            a.jnz("leave_crit_fail")

            # Verify Event Header.SignalState == 1 EVEN while APC is still masked!
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeReadStateEvent"])
            a.test_eax_ok = "ev_write_sig_ok"
            a.emit(b"\x85\xC0")
            a.jnz("ev_write_sig_ok")
            a.jmp_label("leave_crit_fail")
            a.label("ev_write_sig_ok")

            # Verify io_apc_cb has NOT run yet while inside critical region ([0x3300] == 0)!
            a.mov_rax_rva64(0x3300)
            a.test_rax_rax()
            a.jnz("leave_crit_fail")

            # Leave critical region -> MUST immediately drain Normal Kernel I/O APC!
            a.call_iat(iat["KeLeaveCriticalRegion"])

            a.mov_rax_rva64(0x3300)
            a.cmp_eax_imm32(1)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3308)
            a.mov_reg_imm64(RCX, 0xCAFE7777)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3310)
            a.lea_reg_rva(RCX, 0x32D0)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")

            # Verify IRP_MJ_WRITE saw full 64-bit ByteOffset == 0x0000000512345678 and Key == 0xA55A1234!
            a.mov_rax_rva64(0x3320)
            a.mov_reg_imm64(RCX, 0x0000000512345678)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3328)
            a.cmp_eax_imm32(0xA55A1234)
            a.jnz("reinit_done")

            # Now call ZwReadFile with ByteOffset == NULL -> must use advanced CurrentByteOffset == 0x0000000512345680,
            # signal Event, and run io_apc_cb (#2)!
            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_imm64(R9, 0xCAFE8888)
            a.lea_reg_rva(RAX, 0x32E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3340)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)  # ByteOffset == NULL (CurrentByteOffset)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwReadFile"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            a.mov_rax_rva64(0x3330)
            a.mov_reg_imm64(RCX, 0x0000000512345680)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3340)
            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3300)
            a.cmp_eax_imm32(2)
            a.jnz("reinit_done")

            # Clear event, then call ZwDeviceIoControlFile with Event + ApcRoutine + ApcContext=0xBEEF9999!
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClearEvent"])

            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_imm64(R9, 0xBEEF9999)
            a.lea_reg_rva(RAX, 0x32F0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3348)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.emit(b"\x85\xC0")
            a.jnz("reinit_done")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeReadStateEvent"])
            a.emit(b"\x85\xC0")
            a.jz("reinit_done")

            a.mov_rax_rva64(0x3300)
            a.cmp_eax_imm32(3)
            a.jnz("reinit_done")
            a.mov_rax_rva64(0x3308)
            a.mov_reg_imm64(RCX, 0xBEEF9999)
            a.cmp_rax_reg(RCX)
            a.jnz("reinit_done")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x32A8)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, 0x3140)
            a.call_iat(iat["DbgPrint"])
            a.jmp_label("reinit_done")

            a.label("leave_crit_fail")
            a.call_iat(iat["KeLeaveCriticalRegion"])
            a.label("reinit_done")
            a.add_rsp(0x70)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # VOID io_apc_cb(PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, ULONG Reserved)
            a.label("io_apc_cb")
            a.mov_rax_rva64(0x3300)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3300)
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3308)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3310)
            a.ret()

            # NTSTATUS dev_dispatch(PDEVICE_OBJECT DevObj, PIRP Irp)
            a.label("dev_dispatch")
            a.sub_rsp(0x28)
            a.emit(b"\x4C\x8B\x82\xB8\x00\x00\x00")  # mov r8, [rdx+0xB8] (CurrentStackLocation)
            a.emit(b"\x41\x0F\xB6\x00")              # movzx eax, byte ptr [r8]
            a.cmp_eax_imm32(0x04)
            a.jz("mj_write")
            a.cmp_eax_imm32(0x03)
            a.jz("mj_read")
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x00\x00\x00\x00")
            a.jmp_label("mj_complete")

            a.label("mj_write")
            a.emit(b"\x49\x8B\x40\x18")  # mov rax, [r8+0x18] (Write.ByteOffset.QuadPart)
            a.mov_rva64_rax(0x3320)
            a.emit(b"\x41\x8B\x40\x10")  # mov eax, [r8+0x10] (Write.Key)
            a.mov_rva64_rax(0x3328)
            a.emit(b"\x48\x8B\x4A\x18")  # mov rcx, [rdx+0x18] (SystemBuffer)
            a.emit(b"\x48\x8B\x01")
            a.mov_rva64_rax(0x3338)
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")
            a.jmp_label("mj_complete")

            a.label("mj_read")
            a.emit(b"\x49\x8B\x40\x18")  # mov rax, [r8+0x18] (Read.ByteOffset.QuadPart)
            a.mov_rva64_rax(0x3330)
            a.emit(b"\x48\x8B\x4A\x18")  # mov rcx, [rdx+0x18] (SystemBuffer)
            a.mov_rax_rva64(0x3338)
            a.emit(b"\x48\x89\x01")
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")

            a.label("mj_complete")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            self.assertIn("REINIT_AND_64BIT_ASYNC_IO_ALL_VERIFIED", cp.stdout, cp.stdout[-2500:])

        # Negative control: failed DriverEntry MUST NOT execute registered reinitialization routines!
        neg_imports = ["IoRegisterDriverReinitialization", "DbgPrint"]
        neg_data = bytearray(0x100)
        neg_data[0:25] = b"SHOULD_NEVER_RUN_REINIT!\n"

        def build_neg(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_label(RDX, "bad_reinit")
            a.xor_reg_reg(R8)
            a.call_iat(iat["IoRegisterDriverReinitialization"])
            a.mov_reg_imm64(RAX, 0xC0000001)
            a.add_rsp(0x28)
            a.ret()

            a.label("bad_reinit")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["DbgPrint"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        neg_sys = build_synthetic_sys(neg_imports, build_neg, data_blob=bytes(neg_data))
        with tempfile.TemporaryDirectory() as tmp2:
            cp_neg, sum_neg = self.run_kevlar(Path(tmp2), neg_sys)
            self.assertEqual(sum_neg["driver_entry_status"].lower(), "0xc0000001")
            self.assertNotIn("SHOULD_NEVER_RUN_REINIT", cp_neg.stdout)


if __name__ == "__main__":
    unittest.main()
