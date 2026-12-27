#!/usr/bin/env python3
"""Unit tests for KEVLAR multi-layer WDM device stacks, IRP builders, shutdown notifications, IOCTL access checks, 1 GB huge pages, and worker TLB shootdowns."""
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
            raise ConnectionError("EOF inside RSP packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarDevStackAndIrpBuilders(KevlarTestBase):
    def test_three_layer_device_stack_irp_builders_po_and_shutdown_notify(self) -> None:
        """Verify 3-layer WDM device attachment chain, _DEVOBJ_EXTENSION::AttachedTo, IoBuildDeviceIoControlRequest, PoCallDriver, ErrorLog, and IRP_MJ_SHUTDOWN."""
        imports = [
            "RtlInitUnicodeString",
            "IoCreateDevice",
            "IoDeleteDevice",
            "IoAttachDeviceToDeviceStackSafe",
            "IoAttachDevice",
            "IoDetachDevice",
            "IoGetAttachedDeviceReference",
            "IoGetLowerDeviceObject",
            "IoGetDeviceAttachmentBaseRef",
            "ObfDereferenceObject",
            "KeInitializeEvent",
            "KeReadStateEvent",
            "KeWaitForSingleObject",
            "IoBuildDeviceIoControlRequest",
            "IoBuildSynchronousFsdRequest",
            "IoCallDriver",
            "PoCallDriver",
            "IofCompleteRequest",
            "IoAllocateErrorLogEntry",
            "IoWriteErrorLogEntry",
            "IoRegisterShutdownNotification",
        ]

        # .data layout (0x3000..0x33FF):
        # 0x3000..0x303F : L"\\Device\\R8StackBase"
        # 0x3060..0x306F : UNICODE_STRING BaseDevName
        # 0x3080         : BaseDevPtr
        # 0x3088         : MidFilterDevPtr
        # 0x3090         : TopFilterDevPtr
        # 0x3098         : AttachedToOut1
        # 0x30A0         : AttachedToOut2
        # 0x30B0..0x30CF : SyncEvent (_KEVENT)
        # 0x30E0..0x30EF : IoStatusBlock (16 B)
        # 0x3100         : InPayload  (0x0102030405060708)
        # 0x3108         : OutPayload (expect InPayload ^ 0x5555555555555555)
        # 0x3110         : ReadOutBuf
        # 0x3118         : ZeroOffset (0)
        # 0x3120         : TopFilterHits
        # 0x3128         : MidFilterHits
        # 0x3130         : BaseDispatchHits
        # 0x3138         : CompletionOrderMask (Mid sets bit 0 -> 1, Top shifts left & sets bit 1 -> 0x12)
        # 0x3140         : ShutdownIrpHits
        data_init = bytearray(0x400)
        _put_wstr(data_init, 0x000, "\\Device\\R8StackBase")
        struct.pack_into("<Q", data_init, 0x100, 0x0102030405060708)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x68)

            a.mov_reg_reg(R12, RCX)  # R12 = DriverObject

            # Populate DriverUnload (+0x68) and MajorFunction[IRP_MJ_READ=0x03, IRP_MJ_DEVICE_CONTROL=0x0E, IRP_MJ_SHUTDOWN=0x10]
            a.lea_reg_label(RAX, "drv_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # mov [r12+0x68], rax

            a.lea_reg_label(RAX, "stack_dispatch")
            for mj in (0x03, 0x0E, 0x10):
                off = 0x70 + mj * 8
                a.emit(b"\x49\x89\x84\x24" + struct.pack("<I", off))  # mov [r12+off], rax

            # RtlInitUnicodeString(&BaseDevName, L"\\Device\\R8StackBase")
            a.lea_reg_rva(RCX, 0x3060)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])

            # Create BaseDev (named, DO_BUFFERED_IO = 0x04)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x20)
            a.lea_reg_rva(R8, 0x3060)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3080)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(R13, RAX)  # R13 = BaseDev
            a.emit(b"\x41\x83\x4D\x30\x04")  # or dword ptr [r13+0x30], 4 (Flags |= DO_BUFFERED_IO)

            # Create MidFilterDev (unnamed) and attach via IoAttachDeviceToDeviceStackSafe(Mid, Base, &AttachedToOut1)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x20)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3088)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.mov_rax_rva64(0x3088)
            a.mov_reg_reg(R14, RAX)  # R14 = MidFilterDev

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_reg(RDX, R13)
            a.lea_reg_rva(R8, 0x3098)
            a.call_iat(iat["IoAttachDeviceToDeviceStackSafe"])
            a.fail_if_nonzero_eax(3, "epilog")

            # Create TopFilterDev (unnamed) and attach by name via IoAttachDevice(Top, &BaseDevName, &AttachedToOut2) -> attaches on top of Mid!
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x20)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3090)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(R15, RAX)  # R15 = TopFilterDev

            a.mov_reg_reg(RCX, R15)
            a.lea_reg_rva(RDX, 0x3060)
            a.lea_reg_rva(R8, 0x30A0)
            a.call_iat(iat["IoAttachDevice"])
            a.fail_if_nonzero_eax(5, "epilog")

            # AttachedToOut2 MUST equal MidFilterDev (R14), and TopFilterDev->StackSize (+0x4C) MUST be 3!
            a.mov_rax_rva64(0x30A0)
            a.cmp_rax_reg(R14)
            a.jz("top_attached_to_mid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("top_attached_to_mid_ok")

            a.emit(b"\x41\x0F\xBE\x47\x4C")  # movsx eax, byte ptr [r15+0x4C] (StackSize)
            a.cmp_eax_imm32(3)
            a.jz("stack_size_3_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("stack_size_3_ok")

            # Raw _DEVOBJ_EXTENSION::AttachedTo check: TopFilterDev->DeviceObjectExtension (+0x138)->AttachedTo (+0x30) == MidFilterDev!
            a.emit(b"\x49\x8B\x87\x38\x01\x00\x00")  # mov rax, [r15+0x138]
            a.test_rax_rax()
            a.jnz("devext_nonnull")
            a.mov_reg_imm64(RAX, 0xC0000F13)
            a.jmp_label("epilog")
            a.label("devext_nonnull")
            a.emit(b"\x48\x8B\x40\x30")  # mov rax, [rax+0x30]
            a.cmp_rax_reg(R14)
            a.jz("raw_attached_to_ok")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label("raw_attached_to_ok")

            # Multi-hop IoGetAttachedDeviceReference(BaseDev) -> TopFilterDev, ReferenceCount (+0x04) == 2 -> ObfDereferenceObject -> 1
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoGetAttachedDeviceReference"])
            a.cmp_rax_reg(R15)
            a.jz("multi_hop_top_ok")
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label("multi_hop_top_ok")

            a.emit(b"\x41\x8B\x47\x04")  # mov eax, [r15+0x04] (ReferenceCount)
            a.cmp_eax_imm32(2)
            a.jz("refcnt_inc_ok")
            a.mov_reg_imm64(RAX, 0xC0000F16)
            a.jmp_label("epilog")
            a.label("refcnt_inc_ok")

            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["ObfDereferenceObject"])
            a.emit(b"\x41\x8B\x47\x04")
            a.cmp_eax_imm32(1)
            a.jz("refcnt_dec_ok")
            a.mov_reg_imm64(RAX, 0xC0000F17)
            a.jmp_label("epilog")
            a.label("refcnt_dec_ok")

            # IoGetLowerDeviceObject(Top) == Mid, IoGetDeviceAttachmentBaseRef(Top) == Base
            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["IoGetLowerDeviceObject"])
            a.cmp_rax_reg(R14)
            a.jz("lower_ok")
            a.mov_reg_imm64(RAX, 0xC0000F18)
            a.jmp_label("epilog")
            a.label("lower_ok")
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ObfDereferenceObject"])

            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["IoGetDeviceAttachmentBaseRef"])
            a.cmp_rax_reg(R13)
            a.jz("baseref_ok")
            a.mov_reg_imm64(RAX, 0xC0000F19)
            a.jmp_label("epilog")
            a.label("baseref_ok")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])

            # ErrorLog bounds check: EntrySize=0x10 -> NULL, EntrySize=0x40 -> valid -> IoWriteErrorLogEntry
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x10)
            a.call_iat(iat["IoAllocateErrorLogEntry"])
            a.test_rax_rax()
            a.jz("errlog_small_rejected")
            a.mov_reg_imm64(RAX, 0xC0000F1A)
            a.jmp_label("epilog")
            a.label("errlog_small_rejected")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x40)
            a.call_iat(iat["IoAllocateErrorLogEntry"])
            a.fail_if_zero(0x1B, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoWriteErrorLogEntry"])

            # Build & send secondary IOCTL IRP down the 3-layer stack via IoBuildDeviceIoControlRequest + PoCallDriver!
            a.lea_reg_rva(RCX, 0x30B0)
            a.xor_reg_reg(RDX)  # NotificationEvent
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.mov_reg_imm64(RCX, 0x00222000)  # METHOD_BUFFERED
            a.mov_reg_reg(RDX, R15)           # TopFilterDev
            a.lea_reg_rva(R8, 0x3100)         # InputBuffer
            a.mov_reg_imm64(R9, 8)            # InputBufferLength = 8
            a.lea_reg_rva(RAX, 0x3108)
            a.mov_rsp_off_reg(0x20, RAX)      # OutputBuffer
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x28, RAX)      # OutputBufferLength = 8
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)      # InternalDeviceIoControl = FALSE
            a.lea_reg_rva(RAX, 0x30B0)
            a.mov_rsp_off_reg(0x38, RAX)      # Event
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x40, RAX)      # IoStatusBlock
            a.call_iat(iat["IoBuildDeviceIoControlRequest"])
            a.fail_if_zero(0x1C, "epilog")

            a.mov_reg_reg(RCX, R15)
            a.mov_reg_reg(RDX, RAX)
            a.call_iat(iat["PoCallDriver"])
            a.fail_if_nonzero_eax(0x1D, "epilog")

            # Verify SyncEvent was signaled in guest memory (KeReadStateEvent == 1), OutPayload transformed, and completion order == 0x12!
            a.lea_reg_rva(RCX, 0x30B0)
            a.call_iat(iat["KeReadStateEvent"])
            a.cmp_eax_imm32(1)
            a.jz("user_ev_signaled_ok")
            a.mov_reg_imm64(RAX, 0xC0000F1E)
            a.jmp_label("epilog")
            a.label("user_ev_signaled_ok")

            a.mov_rax_rva64(0x3108)
            a.mov_reg_imm64(RCX, 0x0102030405060708 ^ 0x5555555555555555)
            a.cmp_rax_reg(RCX)
            a.jz("ioctl_out_ok")
            a.mov_reg_imm64(RAX, 0xC0000F1F)
            a.jmp_label("epilog")
            a.label("ioctl_out_ok")

            a.mov_rax_rva64(0x3138)
            a.cmp_eax_imm32(0x12)
            a.jz("comp_order_ok")
            a.mov_reg_imm64(RAX, 0xC0000F20)
            a.jmp_label("epilog")
            a.label("comp_order_ok")

            # Also verify IoBuildSynchronousFsdRequest(IRP_MJ_READ=0x03, TopFilterDev, &ReadOutBuf, 8, &ZeroOffset, &SyncEvent, &Iosb)
            a.mov_reg_imm64(RCX, 0x03)
            a.mov_reg_reg(RDX, R15)
            a.lea_reg_rva(R8, 0x3110)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3118)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x30B0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoBuildSynchronousFsdRequest"])
            a.fail_if_zero(0x21, "epilog")

            a.mov_reg_reg(RCX, R15)
            a.mov_reg_reg(RDX, RAX)
            a.call_iat(iat["IoCallDriver"])
            a.fail_if_nonzero_eax(0x22, "epilog")

            a.mov_rax_rva64(0x3110)
            a.mov_reg_imm64(RCX, 0x524541445F4F4B21)  # "READ_OK!"
            a.cmp_rax_reg(RCX)
            a.jz("fsd_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000F23)
            a.jmp_label("epilog")
            a.label("fsd_read_ok")

            # Register BaseDev for IRP_MJ_SHUTDOWN notification
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoRegisterShutdownNotification"])
            a.fail_if_nonzero_eax(0x24, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x68)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Unified stack dispatch routine (DeviceObject=RCX, Irp=RDX)
            a.label("stack_dispatch")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)  # DevObj
            a.mov_reg_reg(R13, RDX)  # Irp
            # RBX = CurrentStackLocation = [Irp + 0xB8]
            a.emit(b"\x49\x8B\x9D\xB8\x00\x00\x00")

            # Check if DevObj == TopFilterDev
            a.mov_rax_rva64(0x3090)
            a.cmp_rax_reg(R12)
            a.jnz("check_mid_dev")
            a.mov_rax_rva64(0x3120)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3120)
            # Copy current stack location (0x48 B = 9 qwords) to NextSp (RBX - 0x48), install top_comp, forward to MidFilterDev
            a.lea_reg_label(R8, "top_comp")
            a.mov_rax_rva64(0x3088)
            a.mov_reg_reg(RCX, RAX)
            a.jmp_label("forward_to_lower")

            a.label("check_mid_dev")
            a.mov_rax_rva64(0x3088)
            a.cmp_rax_reg(R12)
            a.jnz("handle_base_dev")
            a.mov_rax_rva64(0x3128)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3128)
            a.lea_reg_label(R8, "mid_comp")
            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(RCX, RAX)

            # Forward helper: RCX = LowerDev, R8 = CompRoutine, RBX = CurSp, R13 = Irp
            a.label("forward_to_lower")
            for qoff in range(0, 0x38, 8):
                disp_src = qoff
                disp_dst = qoff - 0x48
                a.emit(b"\x48\x8B\x43" + struct.pack("<b", disp_src))
                a.emit(b"\x48\x89\x43" + struct.pack("<b", disp_dst))
            # NextSp->CompletionRoutine (+0x38 - 0x48 = -0x10) = R8; NextSp->Context (-0x08) = 0; NextSp->Control (-0x45) = 0xE0
            a.emit(b"\x4C\x89\x43\xF0")        # mov [rbx-0x10], r8
            a.emit(b"\x48\xC7\x43\xF8\x00\x00\x00\x00")
            a.emit(b"\xC6\x43\xBB\xE0")        # mov byte ptr [rbx-0x45], 0xE0 (SL_INVOKE_ON_SUCCESS|ERROR|CANCEL)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["IoCallDriver"])
            a.jmp_label("disp_done")

            a.label("handle_base_dev")
            a.mov_rax_rva64(0x3130)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3130)
            # MajorFunction = byte ptr [rbx]
            a.emit(b"\x0F\xB6\x03")
            a.cmp_eax_imm32(0x10)  # IRP_MJ_SHUTDOWN
            a.jnz("check_base_read")
            a.mov_rax_rva64(0x3140)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3140)
            a.xor_reg_reg(RAX)
            a.jmp_label("complete_base_irp")

            a.label("check_base_read")
            a.cmp_eax_imm32(0x03)  # IRP_MJ_READ
            a.jnz("handle_base_ioctl")
            # SystemBuffer = [Irp + 0x18]
            a.emit(b"\x49\x8B\x4D\x18")
            a.mov_reg_imm64(RAX, 0x524541445F4F4B21)
            a.emit(b"\x48\x89\x01")
            a.mov_reg_imm64(RAX, 8)
            a.jmp_label("complete_base_irp")

            a.label("handle_base_ioctl")
            a.emit(b"\x49\x8B\x4D\x18")  # RCX = Irp->AssociatedIrp.SystemBuffer
            a.emit(b"\x48\x8B\x01")      # RAX = [RCX]
            a.mov_reg_imm64(RDX, 0x5555555555555555)
            a.emit(b"\x48\x31\xD0")      # xor rax, rdx
            a.emit(b"\x48\x89\x01")      # [RCX] = transformed
            a.mov_reg_imm64(RAX, 8)

            a.label("complete_base_irp")
            # Irp->IoStatus.Status (+0x30) = 0; Irp->IoStatus.Information (+0x38) = RAX
            a.emit(b"\x41\xC7\x45\x30\x00\x00\x00\x00")
            a.emit(b"\x49\x89\x45\x38")
            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)

            a.label("disp_done")
            a.add_rsp(0x30)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Mid completion runs FIRST -> sets [0x3138] = 0x01, returns STATUS_SUCCESS (0)
            a.label("mid_comp")
            a.mov_reg_imm64(RAX, 0x01)
            a.mov_rva64_rax(0x3138)
            a.xor_reg_reg(RAX)
            a.ret()

            # Top completion runs SECOND -> [0x3138] = ([0x3138] << 4) | 2 == 0x12, returns STATUS_SUCCESS (0)
            a.label("top_comp")
            a.mov_rax_rva64(0x3138)
            a.emit(b"\x48\xC1\xE0\x04")  # shl rax, 4
            a.emit(b"\x48\x83\xC8\x02")  # or rax, 2
            a.mov_rva64_rax(0x3138)
            a.xor_reg_reg(RAX)
            a.ret()

            # DriverUnload: verify IRP_MJ_SHUTDOWN already ran through all 3 layers ([0x3140] == 1), detach & delete devices!
            a.label("drv_unload")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x3140)
            a.cmp_eax_imm32(1)
            a.jz("shutdown_verified")
            # Intentionally crash if IRP_MJ_SHUTDOWN did not run before DriverUnload!
            a.xor_reg_reg(RAX)
            a.emit(b"\x48\x8B\x00")
            a.label("shutdown_verified")
            a.mov_rax_rva64(0x3088)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDetachDevice"])
            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDetachDevice"])
            for dev_rva in (0x3090, 0x3088, 0x3080):
                a.mov_rax_rva64(dev_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["IoDeleteDevice"])
            a.add_rsp(0x28)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            snap_dir = tdir / "snap"
            _, sum_save = self.run_kevlar(tdir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            # Reload from snapshot with --test-unload -> must fire persisted IRP_MJ_SHUTDOWN before DriverUnload!
            tdir2 = tdir / "reload"
            tdir2.mkdir()
            _, sum_load = self.run_kevlar(
                tdir2,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--test-unload"],
            )
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load["seh_count"], 0, json.dumps(sum_load, indent=2))
            cb_kinds = {c["kind"] for c in sum_load.get("registrations", {}).get("callbacks", [])}
            self.assertIn("IRP_MJ_SHUTDOWN", cb_kinds)

    def test_ioctl_access_validation_and_cross_process_mm_copy_virtual_memory(self) -> None:
        """Verify IoValidateDeviceIoControlAccess + ZwDeviceIoControlFile handle access checks and per-process MmCopyVirtualMemory."""
        imports = [
            "RtlInitUnicodeString",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "IofCompleteRequest",
            "IoValidateDeviceIoControlAccess",
            "ZwCreateFile",
            "ZwDeviceIoControlFile",
            "ZwClose",
            "PsLookupProcessByProcessId",
            "KeStackAttachProcess",
            "KeUnstackDetachProcess",
            "ZwAllocateVirtualMemory",
            "MmCopyVirtualMemory",
            "ObfDereferenceObject",
        ]

        # .data layout:
        # 0x3000..0x303F : L"\\Device\\R8AccDev"
        # 0x3040..0x307F : L"\\DosDevices\\R8AccDev"
        # 0x3080..0x308F : UNICODE_STRING DevName
        # 0x3090..0x309F : UNICODE_STRING SymName
        # 0x30A0..0x30CF : OBJECT_ATTRIBUTES (48 B)
        # 0x30E0..0x30EF : IO_STATUS_BLOCK
        # 0x3100         : DevObjPtr
        # 0x3108         : FileHandle
        # 0x3110         : ProcAPtr (PID 0x400)
        # 0x3118         : ProcBPtr (PID 0x800)
        # 0x3120..0x315F : KAPC_STATE
        # 0x3160         : AllocBase
        # 0x3168         : AllocSize
        # 0x3170         : CopiedBytes
        # 0x3180         : IoBuf
        data_init = bytearray(0x400)
        _put_wstr(data_init, 0x000, "\\Device\\R8AccDev")
        _put_wstr(data_init, 0x040, "\\DosDevices\\R8AccDev")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x78)
            a.mov_reg_reg(R12, RCX)

            a.lea_reg_label(RAX, "acc_create_close")
            a.emit(b"\x49\x89\x44\x24\x70")        # MajorFunction[IRP_MJ_CREATE = 0x00]
            a.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")  # MajorFunction[IRP_MJ_CLOSE = 0x02]
            a.lea_reg_label(RAX, "acc_ioctl_dispatch")
            a.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")  # MajorFunction[IRP_MJ_DEVICE_CONTROL = 0x0E]

            a.lea_reg_rva(RCX, 0x3080)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3090)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3080)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_rva(RCX, 0x3090)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Build OBJECT_ATTRIBUTES at 0x30A0 pointing to &SymName (0x3090)
            a.lea_reg_rva(RBX, 0x30A0)
            a.emit(b"\xC7\x03\x30\x00\x00\x00")  # Length = 0x30
            a.lea_reg_rva(RAX, 0x3090)
            a.emit(b"\x48\x89\x43\x10")          # ObjectName = &SymName
            a.emit(b"\xC7\x43\x18\x40\x02\x00\x00")  # OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE

            # 1) Open handle with GENERIC_READ ONLY (0x80000000)
            a.lea_reg_rva(RCX, 0x3108)
            a.mov_reg_imm64(RDX, 0x80000000)
            a.lea_reg_rva(R8, 0x30A0)
            a.lea_reg_rva(R9, 0x30E0)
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
            a.fail_if_nonzero_eax(3, "epilog")

            # Send FILE_WRITE_ACCESS IOCTL (0x0022A008) on read-only handle -> MUST fail 0xC0000022!
            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x0022A008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("ro_write_ioctl_denied_ok")
            a.mov_reg_imm64(RAX, 0xC0000F31)
            a.jmp_label("epilog")
            a.label("ro_write_ioctl_denied_ok")

            # Send FILE_ANY_ACCESS IOCTL (0x00222004) where dispatch calls IoValidateDeviceIoControlAccess(Irp, FILE_WRITE_ACCESS=2) -> MUST fail 0xC0000022!
            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222004)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("ro_upgraded_any_denied_ok")
            a.mov_reg_imm64(RAX, 0xC0000F32)
            a.jmp_label("epilog")
            a.label("ro_upgraded_any_denied_ok")

            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 2) Open handle with GENERIC_READ | GENERIC_WRITE (0xC0000000) -> IOCTL 0x00222004 MUST succeed!
            a.lea_reg_rva(RCX, 0x3108)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, 0x30A0)
            a.lea_reg_rva(R9, 0x30E0)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222004)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 3) Cross-process MmCopyVirtualMemory between ProcA (PID 0x400) and ProcB (PID 0x800) at identical user VA 0x25000000!
            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3110)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_reg_imm64(RCX, 0x800)
            a.lea_reg_rva(RDX, 0x3118)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.mov_rax_rva64(0x3110)
            a.mov_reg_reg(R13, RAX)  # ProcA
            a.mov_rax_rva64(0x3118)
            a.mov_reg_reg(R14, RAX)  # ProcB

            # Attach ProcA, alloc 0x25000000, write 0xA1A2A3A4B1B2B3B4, detach
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3120)
            a.call_iat(iat["KeStackAttachProcess"])

            a.mov_reg_imm64(RAX, 0x25000000)
            a.mov_rva64_rax(0x3160)
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3168)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3160)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3168)
            a.mov_reg_imm64(RAX, 0x3000)  # MEM_COMMIT | MEM_RESERVE
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)    # PAGE_READWRITE
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_reg_imm64(RCX, 0x25000000)
            a.mov_reg_imm64(RAX, 0xA1A2A3A4B1B2B3B4)
            a.emit(b"\x48\x89\x01")
            a.lea_reg_rva(RCX, 0x3120)
            a.call_iat(iat["KeUnstackDetachProcess"])

            # Attach ProcB, alloc SAME VA 0x25000000, write 0x1111111122222222, detach
            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3120)
            a.call_iat(iat["KeStackAttachProcess"])

            a.mov_reg_imm64(RAX, 0x25000000)
            a.mov_rva64_rax(0x3160)
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3168)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3160)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3168)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_reg_imm64(RCX, 0x25000000)
            a.mov_reg_imm64(RAX, 0x1111111122222222)
            a.emit(b"\x48\x89\x01")
            a.lea_reg_rva(RCX, 0x3120)
            a.call_iat(iat["KeUnstackDetachProcess"])

            # While detached in System (PID 4), copy ProcA:0x25000000 -> ProcB:0x25000000!
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x25000000)
            a.mov_reg_reg(R8, R14)
            a.mov_reg_imm64(R9, 0x25000000)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)  # PreviousMode = KernelMode
            a.lea_reg_rva(RAX, 0x3170)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["MmCopyVirtualMemory"])
            a.fail_if_nonzero_eax(10, "epilog")

            # Re-attach ProcB and verify [0x25000000] == 0xA1A2A3A4B1B2B3B4!
            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3120)
            a.call_iat(iat["KeStackAttachProcess"])
            a.mov_reg_imm64(RCX, 0x25000000)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RDX, 0xA1A2A3A4B1B2B3B4)
            a.cmp_rax_reg(RDX)
            a.jz("xproc_copy_ok")
            a.lea_reg_rva(RCX, 0x3120)
            a.call_iat(iat["KeUnstackDetachProcess"])
            a.mov_reg_imm64(RAX, 0xC0000F33)
            a.jmp_label("epilog")
            a.label("xproc_copy_ok")
            a.lea_reg_rva(RCX, 0x3120)
            a.call_iat(iat["KeUnstackDetachProcess"])

            # Verify PreviousMode=UserMode (1) probing kernel VA fails with STATUS_ACCESS_VIOLATION (0xC0000005)!
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3180)  # Kernel driver VA!
            a.mov_reg_reg(R8, R14)
            a.mov_reg_imm64(R9, 0x25000000)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 1)     # PreviousMode = UserMode
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3170)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["MmCopyVirtualMemory"])
            a.cmp_eax_imm32(0xC0000005)
            a.jz("usermode_kva_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000F34)
            a.jmp_label("epilog")
            a.label("usermode_kva_rejected_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ObfDereferenceObject"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x78)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("acc_create_close")
            a.sub_rsp(0x28)
            a.emit(b"\x48\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("acc_ioctl_dispatch")
            a.push_reg(R12)
            a.sub_rsp(0x20)
            a.mov_reg_reg(R12, RDX)  # Irp
            # Validate FILE_WRITE_ACCESS (2) via IoValidateDeviceIoControlAccess(Irp, 2)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 2)
            a.call_iat(iat["IoValidateDeviceIoControlAccess"])
            a.emit(b"\x41\x89\x44\x24\x30")  # Irp->IoStatus.Status = EAX
            a.emit(b"\x49\xC7\x44\x24\x38\x00\x00\x00\x00")
            a.push_reg(RAX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x20)
            a.pop_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(R12)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))



if __name__ == '__main__':
    unittest.main()
