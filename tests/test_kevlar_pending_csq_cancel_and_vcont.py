#!/usr/bin/env python3
"""Adversarial regression tests for true STATUS_PENDING _IO_CSQ guest-device async I/O, ZwCancelIoFile[Ex], legacy IoCsqInitialize, WDK ExTimer/BoundCallback/NLS contracts, InvokeGuestFunction affinity persistence, and GDB vCont pause-scope release."""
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
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _rsp_pack(payload: str) -> bytes:
    raw = payload.encode("ascii")
    csum = sum(raw) & 0xFF
    return b"$" + raw + f"#{csum:02x}".encode("ascii")


def _rsp_recv_packet(sock: socket.socket) -> str:
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF waiting for '$'")
        if ch == b"$":
            break
    body = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF inside packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPendingCsqCancelAndVcont(KevlarTestBase):
    def test_async_pending_csq_worker_completion_and_zw_cancel_io_file(self) -> None:
        """Verify legacy 2-arg IoCsqInitialize, non-blocking STATUS_PENDING (0x103) return on non-FO_SYNCHRONOUS_IO handles, ZwCancelIoFileEx, PsCreateSystemThread worker completion routing PIO_APC_ROUTINE to originating ETHREAD, and FO_SYNCHRONOUS_IO wait."""
        imports = [
            "RtlInitUnicodeString",
            "KeInitializeSpinLock",
            "KeAcquireSpinLockRaiseToDpc",
            "KeReleaseSpinLock",
            "IoCsqInitialize",
            "IoCsqInsertIrp",
            "IoCsqRemoveNextIrp",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "ZwCreateFile",
            "ZwCreateEvent",
            "ZwClearEvent",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "KeReadStateEvent",
            "KeWaitForSingleObject",
            "KeDelayExecutionThread",
            "KeGetCurrentThread",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ZwDeviceIoControlFile",
            "ZwCancelIoFileEx",
            "ZwClose",
            "IofCompleteRequest",
        ]

        data_init = bytearray(0x600)
        _put_wstr(data_init, 0x000, "\\Device\\KevlarPendingCsq")
        _put_wstr(data_init, 0x060, "\\DosDevices\\KevlarPendingCsq")
        _put_wstr(data_init, 0x0C0, "\\??\\KevlarPendingCsq")
        struct.pack_into("<q", data_init, 0x140, -10_000)  # -1.0 ms relative sleep

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x70)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(R15, RAX)  # PrimaryEthread

            # Initialize circular QueueHead at 0x3180 and QueueLock at 0x3190
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rva64_rax(0x3180)
            a.mov_rva64_rax(0x3188)
            a.lea_reg_rva(RCX, 0x3190)
            a.call_iat(iat["KeInitializeSpinLock"])

            # Legacy v1 IoCsqInitialize(&Csq[0x31A0], csq_insert_v1, csq_remove, csq_peek, csq_acquire, csq_release, csq_complete_canceled)
            a.lea_reg_rva(RCX, 0x31A0)
            a.lea_reg_label(RDX, "csq_insert_v1")
            a.lea_reg_label(R8, "csq_remove")
            a.lea_reg_label(R9, "csq_peek")
            a.lea_reg_label(RAX, "csq_acquire")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "csq_release")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_label(RAX, "csq_complete_canceled")
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCsqInitialize"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Install dispatch table
            a.lea_reg_label(RAX, "dev_dispatch")
            for mj in (0x00, 0x02, 0x0E, 0x12):
                off = 0x70 + mj * 8
                a.emit(b"\x49\x89\x84\x24" + struct.pack("<I", off))

            for us_rva, str_rva in ((0x3200, 0x3000), (0x3210, 0x3060), (0x3220, 0x30C0)):
                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3200)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3230)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_rva(RCX, 0x3210)
            a.lea_reg_rva(RDX, 0x3200)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(3, "epilog")

            # OBJECT_ATTRIBUTES at 0x3240 for "\\??\\KevlarPendingCsq"
            a.mov_reg_imm64(RAX, 0x30)
            a.mov_rva64_rax(0x3240)
            a.lea_reg_rva(RAX, 0x3220)
            a.mov_rva64_rax(0x3250)
            a.mov_reg_imm64(RAX, 0x40)
            a.mov_rva64_rax(0x3258)

            # Open ASYNC handle (CreateOptions == 0 -> NO FO_SYNCHRONOUS_IO!) at [0x3280]
            a.lea_reg_rva(RCX, 0x3280)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, 0x3240)
            a.lea_reg_rva(R9, 0x3290)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)  # FILE_OPEN
            a.mov_rsp_off_reg(0x38, RAX)
            a.xor_reg_reg(RAX)  # CreateOptions = 0 (overlapped / asynchronous!)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(4, "epilog")

            # Create NotificationEvent -> [0x3288], resolve _KEVENT* -> R13
            a.lea_reg_rva(RCX, 0x3288)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwCreateEvent"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3288)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x32A0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x32A0)
            a.mov_reg_reg(R13, RAX)

            # --- Scenario A: Enqueue pending IOCTL -> MUST return STATUS_PENDING (0x103) immediately with Event == 0 & Apc == 0! ---
            a.mov_rax_rva64(0x3280)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3288)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_imm64(R9, 0xC44C1111)
            a.lea_reg_rva(RAX, 0x32B0)  # Iosb1
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3340)  # Out1
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.cmp_eax_imm32(0x00000103)  # STATUS_PENDING!
            a.jz("p1_pending_ok")
            a.mov_reg_imm64(RAX, 0xC0000D01)
            a.jmp_label("epilog")
            a.label("p1_pending_ok")

            # Event MUST still be unsignaled (0) and ApcCount ([0x3300]) MUST still be 0!
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeReadStateEvent"])
            a.emit(b"\x85\xC0")
            a.jz("p1_ev_still_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000D02)
            a.jmp_label("epilog")
            a.label("p1_ev_still_zero_ok")

            a.mov_rax_rva64(0x3300)
            a.test_rax_rax()
            a.jz("p1_apc_still_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000D03)
            a.jmp_label("epilog")
            a.label("p1_apc_still_zero_ok")

            # ZwCancelIoFileEx with non-matching IoRequestToCancel -> STATUS_NOT_FOUND (0xC0000225)
            a.mov_rax_rva64(0x3280)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3390)  # unmatched IOSB
            a.lea_reg_rva(R8, 0x3380)   # CancelIosb
            a.call_iat(iat["ZwCancelIoFileEx"])
            a.cmp_eax_imm32(0xC0000225)
            a.jz("p1_cancel_miss_ok")
            a.mov_reg_imm64(RAX, 0xC0000D04)
            a.jmp_label("epilog")
            a.label("p1_cancel_miss_ok")

            # ZwCancelIoFileEx matching &Iosb1[0x32B0] -> STATUS_SUCCESS, Iosb1.Status == STATUS_CANCELLED (0xC0000120), Event == 1, APC delivered!
            a.mov_rax_rva64(0x3280)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x32B0)
            a.lea_reg_rva(R8, 0x3380)
            a.call_iat(iat["ZwCancelIoFileEx"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.emit(b"\x8B\x05" + struct.pack("<i", 0x32B0 - (a.rva + 6)))
            a.cmp_eax_imm32(0xC0000120)
            a.jz("p1_cancelled_iosb_ok")
            a.mov_reg_imm64(RAX, 0xC0000D05)
            a.jmp_label("epilog")
            a.label("p1_cancelled_iosb_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeReadStateEvent"])
            a.emit(b"\x85\xC0")
            a.jnz("p1_ev_signaled_ok")
            a.mov_reg_imm64(RAX, 0xC0000D06)
            a.jmp_label("epilog")
            a.label("p1_ev_signaled_ok")

            a.mov_rax_rva64(0x3300)
            a.cmp_eax_imm32(1)
            a.jz("p1_apc_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000D07)
            a.jmp_label("epilog")
            a.label("p1_apc_ran_ok")

            # --- Scenario B: Enqueue pending IOCTL, then complete from a PsCreateSystemThread worker! ---
            a.mov_rax_rva64(0x3288)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClearEvent"])

            a.mov_rax_rva64(0x3280)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3288)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_imm64(R9, 0x55AA2222)
            a.lea_reg_rva(RAX, 0x32C0)  # Iosb2
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3348)  # Out2
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.cmp_eax_imm32(0x00000103)
            a.jz("p2_pending_ok")
            a.mov_reg_imm64(RAX, 0xC0000D08)
            a.jmp_label("epilog")
            a.label("p2_pending_ok")

            # Spawn worker thread to dequeue from CSQ and complete with 0xCAFEBABEDEADC0DE
            a.lea_reg_rva(RCX, 0x32E0)  # ThreadHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "csq_worker_thread")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 0xCAFEBABEDEADC0DE)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(8, "epilog")

            # Wait alertably on R13 (_KEVENT*) so worker completion wakes us and drains our Kernel APC!
            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 1)  # Alertable = TRUE
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.mov_rax_rva64(0x32E0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(0x3348)
            a.mov_reg_imm64(RCX, 0xCAFEBABEDEADC0DE)
            a.cmp_rax_reg(RCX)
            a.jz("p2_out_payload_ok")
            a.mov_reg_imm64(RAX, 0xC0000D09)
            a.jmp_label("epilog")
            a.label("p2_out_payload_ok")

            a.mov_rax_rva64(0x3300)
            a.cmp_eax_imm32(2)
            a.jz("p2_apc_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0A)
            a.jmp_label("epilog")
            a.label("p2_apc_cnt_ok")

            # Verify PIO_APC_ROUTINE executed on PrimaryEthread (R15), NOT on the worker's ETHREAD!
            a.mov_rax_rva64(0x3318)
            a.cmp_rax_reg(R15)
            a.jz("p2_apc_origin_thread_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0B)
            a.jmp_label("epilog")
            a.label("p2_apc_origin_thread_ok")

            # --- Scenario C: FO_SYNCHRONOUS_IO handle (CreateOptions = FILE_SYNCHRONOUS_IO_NONALERT 0x20) waits synchronously for CSQ worker! ---
            a.lea_reg_rva(RCX, 0x32E8)  # SyncHandle
            a.mov_reg_imm64(RDX, 0xC0100000)
            a.lea_reg_rva(R8, 0x3240)
            a.lea_reg_rva(R9, 0x3290)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)  # FILE_SYNCHRONOUS_IO_NONALERT -> sets FO_SYNCHRONOUS_IO!
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.lea_reg_rva(RCX, 0x32E0)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "csq_worker_thread")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 0x778899AABBCCDDEE)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.mov_rax_rva64(0x32E8)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x32D0)  # Iosb3
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3350)  # Out3
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            # Must block until worker completes and return STATUS_SUCCESS (0x0), NOT STATUS_PENDING!
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_rax_rva64(0x3350)
            a.mov_reg_imm64(RCX, 0x778899AABBCCDDEE)
            a.cmp_rax_reg(RCX)
            a.jz("p3_sync_payload_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0C)
            a.jmp_label("epilog")
            a.label("p3_sync_payload_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])
            for h_rva in (0x32E0, 0x32E8, 0x3288, 0x3280):
                a.mov_rax_rva64(h_rva)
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

            # VOID io_apc_cb(PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, ULONG Reserved)
            a.label("io_apc_cb")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            a.mov_rax_rva64(0x3300)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3300)
            a.mov_reg_reg(RAX, RBX)
            a.mov_rva64_rax(0x3308)
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_rva64_rax(0x3318)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # VOID csq_worker_thread(PVOID PayloadValue)
            a.label("csq_worker_thread")
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x28)
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_imm64(R13, 80)
            a.label("worker_poll")
            a.lea_reg_rva(RCX, 0x31A0)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoCsqRemoveNextIrp"])
            a.test_rax_rax()
            a.jnz("worker_got_irp")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3140)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\x49\xFF\xCD")  # dec r13
            a.jnz("worker_poll")
            a.jmp_label("worker_exit")
            a.label("worker_got_irp")
            a.emit(b"\x48\x8B\x48\x18")              # mov rcx, [rax+0x18] (SystemBuffer)
            a.emit(b"\x4C\x89\x21")                  # mov [rcx], r12
            a.emit(b"\xC7\x40\x30\x00\x00\x00\x00")  # Irp->IoStatus.Status = STATUS_SUCCESS
            a.emit(b"\x48\xC7\x40\x38\x08\x00\x00\x00")
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.label("worker_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()

            # NTSTATUS dev_dispatch(PDEVICE_OBJECT DevObj, PIRP Irp)
            a.label("dev_dispatch")
            a.sub_rsp(0x28)
            a.emit(b"\x4C\x8B\x82\xB8\x00\x00\x00")  # mov r8, [rdx+0xB8]
            a.emit(b"\x41\x0F\xB6\x00")              # movzx eax, byte ptr [r8]
            a.cmp_eax_imm32(0x0E)
            a.jz("mj_ioctl_pending")
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()
            a.label("mj_ioctl_pending")
            a.lea_reg_rva(RCX, 0x31A0)
            # RDX is already Irp; R8 = Context == NULL
            a.xor_reg_reg(R8)
            a.call_iat(iat["IoCsqInsertIrp"])
            a.mov_reg_imm64(RAX, 0x00000103)  # STATUS_PENDING
            a.add_rsp(0x28)
            a.ret()

            # Legacy 2-parameter VOID csq_insert_v1(PIO_CSQ Csq, PIRP Irp)
            a.label("csq_insert_v1")
            a.lea_reg_rva(RCX, 0x3180)
            a.emit(b"\x48\x8D\x82\xA8\x00\x00\x00")  # lea rax, [rdx+0xA8] (Entry)
            a.emit(b"\x4C\x8B\x41\x08")              # mov r8, [rcx+8] (Blink)
            a.emit(b"\x48\x89\x08")                  # Entry->Flink = Head
            a.emit(b"\x4C\x89\x40\x08")              # Entry->Blink = Blink
            a.emit(b"\x49\x89\x00")                  # Blink->Flink = Entry
            a.emit(b"\x48\x89\x41\x08")              # Head->Blink = Entry
            a.ret()

            a.label("csq_remove")
            a.emit(b"\x48\x8D\x92\xA8\x00\x00\x00")
            a.emit(b"\x48\x8B\x02")
            a.emit(b"\x48\x8B\x4A\x08")
            a.emit(b"\x48\x89\x01")
            a.emit(b"\x48\x89\x48\x08")
            a.ret()

            a.label("csq_peek")
            a.lea_reg_rva(RCX, 0x3180)
            a.emit(b"\x48\x85\xD2")
            a.jnz("pk_from_irp")
            a.emit(b"\x48\x8B\x01")
            a.jmp_label("pk_chk")
            a.label("pk_from_irp")
            a.emit(b"\x48\x8B\x82\xA8\x00\x00\x00")
            a.label("pk_chk")
            a.emit(b"\x48\x39\xC8")
            a.jz("pk_empty")
            a.emit(b"\x48\x8D\x80\x58\xFF\xFF\xFF")
            a.ret()
            a.label("pk_empty")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("csq_acquire")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.lea_reg_rva(RCX, 0x3190)
            a.call_iat(iat["KeAcquireSpinLockRaiseToDpc"])
            a.emit(b"\x88\x03")
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            a.label("csq_release")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3190)
            a.call_iat(iat["KeReleaseSpinLock"])
            a.add_rsp(0x28)
            a.ret()

            a.label("csq_complete_canceled")
            a.sub_rsp(0x28)
            a.emit(b"\xC7\x42\x30\x20\x01\x00\xC0")
            a.emit(b"\x48\xC7\x42\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_bound_deregister_status_extimer_highres_nls_and_reinit_affinity(self) -> None:
        """Verify KeDeregisterBoundCallback -> STATUS_INVALID_HANDLE (0xC0000008), ExSetTimer high-res positive DueTime rejection, ExDeleteTimer(Wait && !Cancel) rejection, ObGetObjectType(ExTimer) == *ExTimerObjectType, hermetic NlsAnsiCodePage/RtlGetDefaultCodePage (1252/437), complete 5-type RelationAll (0x6B), and InvokeGuestFunction affinity persistence."""
        imports = [
            "KeRegisterBoundCallback",
            "KeDeregisterBoundCallback",
            "ExAllocateTimer",
            "ExSetTimer",
            "ExDeleteTimer",
            "ExTimerObjectType",
            "ObGetObjectType",
            "RtlGetDefaultCodePage",
            "NlsAnsiCodePage",
            "NlsOemCodePage",
            "NtQuerySystemInformation",
            "IoRegisterDriverReinitialization",
            "IoRegisterBootDriverReinitialization",
            "KeSetSystemAffinityThreadEx",
            "KeRevertToUserAffinityThreadEx",
            "KeGetCurrentProcessorNumber",
            "DbgPrint",
        ]

        data_init = bytearray(0x200)
        ok_msg = b"ROUND9_ADVERSARIAL_PARITY_OK\n\x00"
        data_init[0x00 : len(ok_msg)] = ok_msg

        def build_code_clean(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RCX)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeDeregisterBoundCallback"])
            a.cmp_eax_imm32(0xC0000008)
            a.jz("bnd_null_08_ok")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("out")
            a.label("bnd_null_08_ok")

            a.lea_reg_label(RCX, "dummy_bound_cb")
            a.call_iat(iat["KeRegisterBoundCallback"])
            a.fail_if_zero(1, "out")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeDeregisterBoundCallback"])
            a.fail_if_nonzero_eax(2, "out")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["KeDeregisterBoundCallback"])
            a.cmp_eax_imm32(0xC0000008)
            a.jz("bnd_double_08_ok")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("out")
            a.label("bnd_double_08_ok")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x4)
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(3, "out")
            a.mov_reg_reg(R14, RAX)

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ObGetObjectType"])
            a.mov_reg_reg(R13, RAX)
            a.mov_rax_rva64(iat["ExTimerObjectType"])
            a.emit(b"\x48\x8B\x00")
            a.cmp_rax_reg(R13)
            a.jz("ext_obj_type_ok")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("out")
            a.label("ext_obj_type_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 500_000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExSetTimer"])
            a.test_rax_rax()
            a.jz("highres_pos_due_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000E14)
            a.jmp_label("out")
            a.label("highres_pos_due_rejected_ok")

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExDeleteTimer"])
            a.test_rax_rax()
            a.jz("wait_without_cancel_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000E15)
            a.jmp_label("out")
            a.label("wait_without_cancel_rejected_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExDeleteTimer"])

            a.mov_rax_rva64(iat["NlsAnsiCodePage"])
            a.emit(b"\x0F\xB7\x00")
            a.cmp_eax_imm32(1252)
            a.jz("nls_acp_ok")
            a.mov_reg_imm64(RAX, 0xC0000E16)
            a.jmp_label("out")
            a.label("nls_acp_ok")

            a.mov_rax_rva64(iat["NlsOemCodePage"])
            a.emit(b"\x0F\xB7\x00")
            a.cmp_eax_imm32(437)
            a.jz("nls_oem_ok")
            a.mov_reg_imm64(RAX, 0xC0000E17)
            a.jmp_label("out")
            a.label("nls_oem_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3102)
            a.call_iat(iat["RtlGetDefaultCodePage"])
            a.emit(b"\x0F\xB7\x05" + struct.pack("<i", 0x3100 - (a.rva + 7)))
            a.cmp_eax_imm32(1252)
            a.jz("rtl_cp_ok")
            a.mov_reg_imm64(RAX, 0xC0000E18)
            a.jmp_label("out")
            a.label("rtl_cp_ok")

            a.mov_reg_imm64(RCX, 0x6B)
            a.lea_reg_rva(RDX, 0x3200)
            a.mov_reg_imm64(R8, 0x200)
            a.lea_reg_rva(R9, 0x3110)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(4, "out")

            a.lea_reg_rva(RBX, 0x3200)
            a.emit(b"\x8B\x15" + struct.pack("<i", 0x3110 - (a.rva + 6)))
            a.emit(b"\x48\x01\xDA")  # rdx = rbx + RetLen
            a.xor_reg_reg(R8)
            a.label("walk_6b")
            a.emit(b"\x48\x39\xD3")  # cmp rbx, rdx
            a.jae("walk_6b_done")
            a.emit(b"\x8B\x0B")      # mov ecx, [rbx] (Relationship)
            a.mov_reg_imm64(RAX, 1)
            a.emit(b"\x48\xD3\xE0")  # shl rax, cl
            a.emit(b"\x49\x09\xC0")  # or r8, rax
            a.emit(b"\x8B\x43\x04")  # mov eax, [rbx+4] (Size)
            a.emit(b"\x48\x01\xC3")  # add rbx, rax
            a.jmp_label("walk_6b")
            a.label("walk_6b_done")
            a.mov_reg_reg(RAX, R8)
            a.cmp_eax_imm32(0x1F)
            a.jz("rel_all_5_ok")
            a.mov_reg_imm64(RAX, 0xC0000E19)
            a.jmp_label("out")
            a.label("rel_all_5_ok")

            # 5) Register DriverReinit (pins CPU -> 3) and BootDriverReinit (verifies CPU == 3 persisted across InvokeGuestFunction!)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_label(RDX, "reinit_pin_cpu3")
            a.xor_reg_reg(R8)
            a.call_iat(iat["IoRegisterDriverReinitialization"])

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_label(RDX, "boot_reinit_check_cpu3")
            a.xor_reg_reg(R8)
            a.call_iat(iat["IoRegisterBootDriverReinitialization"])

            a.xor_reg_reg(RAX)
            a.label("out")
            a.add_rsp(0x38)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("dummy_bound_cb")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("reinit_pin_cpu3")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RCX, 1 << 3)
            a.call_iat(iat["KeSetSystemAffinityThreadEx"])
            a.add_rsp(0x28)
            a.ret()

            a.label("boot_reinit_check_cpu3")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentProcessorNumber"])
            a.cmp_eax_imm32(3)
            a.jnz("boot_cpu_fail")
            a.emit(b"\x0F\x01\xF9")  # rdtscp -> ecx == 3
            a.mov_reg_reg(RAX, RCX)
            a.cmp_eax_imm32(3)
            a.jnz("boot_cpu_fail")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeRevertToUserAffinityThreadEx"])
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["DbgPrint"])
            a.label("boot_cpu_fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code_clean, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "6"])
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            self.assertIn("ROUND9_ADVERSARIAL_PARITY_OK", cp.stdout, cp.stdout[-2000:])

    def test_gdb_vcont_peer_step_advances_clock_without_pause_leak(self) -> None:
        """Verify GDB vCont resuming a worker thread while holding the trap thread stopped releases HostPauseScope so the virtual clock advances while the worker executes."""
        imports = ["PsCreateSystemThread", "PsTerminateSystemThread", "KeDelayExecutionThread", "ZwClose"]
        rvas: dict[str, int] = {}

        data_init = bytearray(0x100)
        struct.pack_into("<q", data_init, 0x00, -25_000)  # -2.5 ms sleep

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x48)
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "vcont_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])

            # Wait until worker marks ready ([0x3030] == 1)
            a.label("wait_worker_ready")
            a.mov_rax_rva64(0x3030)
            a.test_rax_rax()
            a.jnz("worker_is_ready")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.jmp_label("wait_worker_ready")

            a.label("worker_is_ready")
            a.emit(b"\x90")  # nop for Z0 breakpoint
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x48)
            a.ret()

            a.label("vcont_worker")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3030)
            a.label("worker_loop_head")
            a.mov_rax_rva64(0x3038)
            a.test_rax_rax()
            a.jnz("worker_done")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)  # -2.5 ms virtual sleep
            a.call_iat(iat["KeDelayExecutionThread"])
            a.label("worker_post_delay")
            a.mov_rax_rva64(0x3040)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3040)
            a.jmp_label("worker_loop_head")
            a.label("worker_done")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()
            rvas["worker_is_ready"] = a.labels["worker_is_ready"]
            rvas["worker_post_delay"] = a.labels["worker_post_delay"]
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv = tdir / "synth_vcont_pause.sys"
            drv.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir()
            sum_path = tdir / "summary.json"
            log_fh = (tdir / "gdb_vcont.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [str(self.kevlar_exe), str(drv), "--offline", "--max-seconds", "10", "--gdb", str(port), "--out-dir", str(out_dir), "--summary-json", str(sum_path)],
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
                    sock.sendall(_rsp_pack("qSupported:multiprocess+;xmlRegisters=i386"))
                    _ = _rsp_recv_packet(sock)
                    sock.sendall(_rsp_pack("qOffsets"))
                    off_pkt = _rsp_recv_packet(sock)
                    drv_base = int(off_pkt.split("Text=")[1].split(";")[0], 16)

                    primary_bp_va = drv_base + rvas["worker_is_ready"]
                    sock.sendall(_rsp_pack(f"Z0,{primary_bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    stop1 = _rsp_recv_packet(sock)
                    self.assertTrue(stop1.startswith("T05"), stop1)
                    sock.sendall(_rsp_pack(f"z0,{primary_bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("qfThreadInfo"))
                    tinfo = _rsp_recv_packet(sock)
                    tids = [int(x, 16) for x in tinfo[1:].split(",") if x]
                    worker_tids = [t for t in tids if t != 1]
                    self.assertTrue(len(worker_tids) >= 1, f"Expected worker TID in {tinfo}")
                    wtid = worker_tids[0]

                    sock.sendall(_rsp_pack("m7ffe0008,8"))
                    kusd0 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    time.sleep(0.25)
                    sock.sendall(_rsp_pack("m7ffe0008,8"))
                    kusd_paused = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(kusd_paused, kusd0)

                    bp_va = drv_base + rvas["worker_post_delay"]
                    sock.sendall(_rsp_pack(f"Z0,{bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack(f"vCont;c:{wtid:x}"))
                    stop2 = _rsp_recv_packet(sock)
                    self.assertTrue(stop2.startswith("T05"), stop2)
                    sock.sendall(_rsp_pack(f"vCont;c:{wtid:x}"))
                    stop3 = _rsp_recv_packet(sock)
                    self.assertTrue(stop3.startswith("T05"), stop3)

                    sock.sendall(_rsp_pack("m7ffe0008,8"))
                    kusd_after_vcont = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertGreaterEqual(kusd_after_vcont - kusd0, 25_000)

                    sock.sendall(_rsp_pack(f"z0,{bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    stop_flag_va = drv_base + 0x3038
                    sock.sendall(_rsp_pack(f"M{stop_flag_va:x},8:0100000000000000"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("vCont;c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                rc = proc.wait(timeout=15)
                self.assertEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                log_fh.close()

            summary = json.loads(sum_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
