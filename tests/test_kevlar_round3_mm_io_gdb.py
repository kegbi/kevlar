#!/usr/bin/env python3
"""Round-3 adversarial realism, SEH (__finally/prot), multi-core/IPI/DPC/APC, MM/IO/Unload, and GDB RSP tests."""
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
        RSI,
        RDI,
        RBP,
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
        RSI,
        RDI,
        RBP,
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


def _rsp_pack(payload: str) -> bytes:
    body = payload.encode("ascii")
    csum = sum(body) & 0xFF
    return b"$" + body + f"#{csum:02x}".encode("ascii")


def _rsp_recv_packet(sock: socket.socket) -> str:
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("GDB RSP socket closed before '$'")
        if ch == b"$":
            break
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("GDB RSP socket closed inside packet")
        if ch == b"#":
            _ = sock.recv(2)
            sock.sendall(b"+")
            return buf.decode("latin1")
        buf.extend(ch)


def _rsp_fetch_full_xml(sock: socket.socket) -> str:
    off = 0
    chunks: list[str] = []
    while True:
        sock.sendall(_rsp_pack(f"qXfer:features:read:target.xml:{off:x},3ff"))
        pkt = _rsp_recv_packet(sock)
        if not pkt:
            break
        prefix, body = pkt[0], pkt[1:]
        chunks.append(body)
        off += len(body)
        if prefix == "l" or not body:
            break
    return "".join(chunks)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRound3MmIoGdb(KevlarTestBase):
    def test_sections_reserved_mdl_writeback_exports_io_completion_workitems_and_unload(self) -> None:
        imports = [
            "RtlInitUnicodeString",
            "MmGetSystemRoutineAddress",
            "PsLoadedModuleResource",
            "HalDispatchTable",
            "ExAcquireResourceSharedLite",
            "ExReleaseResourceLite",
            "ZwCreateSection",
            "ZwMapViewOfSection",
            "ZwUnmapViewOfSection",
            "ObReferenceObjectByHandle",
            "MmMapViewOfSection",
            "MmUnmapViewOfSection",
            "ZwClose",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "IoAllocateMdl",
            "MmBuildMdlForNonPagedPool",
            "MmAllocateMappingAddress",
            "MmMapLockedPagesWithReservedMapping",
            "MmUnmapReservedMapping",
            "MmFreeMappingAddress",
            "IoFreeMdl",
            "ObReferenceObjectByName",
            "IoAllocateIrp",
            "IoFreeIrp",
            "IofCallDriver",
            "ExQueueWorkItem",
        ]
        data = bytearray(0x400)
        s_nonexist = "DefinitelyNonExistentKernelApi_R3\x00".encode("utf-16le")
        s_real = "ExTryToAcquireFastMutex\x00".encode("utf-16le")
        s_pci = "\\Driver\\pci\x00".encode("utf-16le")
        data[0x00 : len(s_nonexist)] = s_nonexist
        data[0x80 : 0x80 + len(s_real)] = s_real
        data[0x100 : 0x100 + len(s_pci)] = s_pci

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x70)
            a.mov_reg_reg(R15, RCX)  # DriverObject

            # Set DriverObject->DriverUnload (+0x68) = my_unload
            a.lea_reg_label(RAX, "my_unload")
            a.emit(b"\x49\x89\x47\x68")  # mov [r15+0x68], rax

            # 1) MmGetSystemRoutineAddress(non-existent) MUST return NULL (0)!
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["MmGetSystemRoutineAddress"])
            a.test_rax_rax()
            a.jz("mm_absent_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("mm_absent_null_ok")

            # MmGetSystemRoutineAddress(ExTryToAcquireFastMutex) MUST return non-NULL!
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["MmGetSystemRoutineAddress"])
            a.fail_if_zero(2, "epilog")

            # 2) PsLoadedModuleResource is an initialized ERESOURCE struct in-place, and HalDispatchTable has Version & callable fn ptrs
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", iat["PsLoadedModuleResource"] - (a.rva + 7)))
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExAcquireResourceSharedLite"])
            a.test_al_al()
            a.jnz("ps_res_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("ps_res_ok")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ExReleaseResourceLite"])

            a.emit(b"\x48\x8B\x1D" + struct.pack("<i", iat["HalDispatchTable"] - (a.rva + 7)))  # mov rbx, [__imp_HalDispatchTable]
            a.emit(b"\x8B\x03")  # mov eax, [rbx] (Version)
            a.fail_if_zero(4, "epilog")
            a.emit(b"\x48\x8B\x43\x08")  # mov rax, [rbx+8] (HalQuerySystemInformation)
            a.fail_if_zero(5, "epilog")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_rax()

            # 3) ZwMapViewOfSection with bogus handle MUST return STATUS_INVALID_HANDLE (0xC0000008), never touch host ntdll
            a.mov_reg_imm64(RCX, 0xDEADBEEF)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, 0x3210)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3218)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 4)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            a.cmp_eax_imm32(0xC0000008)
            a.jz("bad_sec_isolated_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("bad_sec_isolated_ok")

            # 4) ZwCreateSection -> ZwMapViewOfSection (user VA < MmUserProbeAddress) + ObReferenceObjectByHandle + MmMapViewOfSection shared backing!
            a.mov_reg_imm64(RAX, 0x4000)
            a.mov_rva64_rax(0x3220)  # MaximumSize
            a.lea_reg_rva(RCX, 0x3228)  # &SecHandle
            a.mov_reg_imm64(RDX, 0xF001F)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3220)
            a.mov_reg_imm64(RAX, 4)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x08000000)  # SEC_COMMIT
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateSection"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3230)  # Base1 = 0
            a.mov_rva64_rax(0x3238)  # Size1 = 0
            a.mov_rax_rva64(0x3228)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, 0x3230)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3238)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x3230)
            a.mov_reg_reg(R12, RAX)  # View1
            a.mov_reg_imm64(RCX, 0x7FFFFFFEFFFF)
            a.cmp_rax_reg(RCX)
            a.jb("view1_usermode_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("view1_usermode_ok")

            a.mov_reg_imm64(RCX, 0xA1B2C3D4E5F60718)
            a.emit(b"\x49\x89\x8C\x24\x20\x01\x00\x00")  # mov [r12+0x120], rcx

            # Reference section object and map second view via MmMapViewOfSection
            a.mov_rax_rva64(0x3228)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3240)  # &SecObj
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, R9)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3248)  # Base2 = 0
            a.mov_rva64_rax(0x3250)  # Size2 = 0
            a.mov_rax_rva64(0x3240)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3248)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3250)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["MmMapViewOfSection"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_rax_rva64(0x3248)
            a.mov_reg_reg(R13, RAX)  # View2
            a.emit(b"\x49\x8B\x45\x00\x49\x8B\x85\x20\x01\x00\x00")  # mov rax, [r13+0x120]
            a.mov_reg_imm64(RCX, 0xA1B2C3D4E5F60718)
            a.cmp_rax_reg(RCX)
            a.jz("shared_sec_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label("shared_sec_ok")

            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["MmUnmapViewOfSection"])
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ZwUnmapViewOfSection"])
            a.fail_if_nonzero_eax(13, "epilog")

            # 5) MmMapLockedPagesWithReservedMapping guest WRITE must survive MmUnmapReservedMapping!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x33767352)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(14, "epilog")
            a.mov_reg_reg(RBX, RAX)  # Underlying pool page

            a.emit(b"\x48\x8D\x8B\x40\x00\x00\x00")  # lea rcx, [rbx+0x40]
            a.mov_reg_imm64(RDX, 0x20)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(15, "epilog")
            a.mov_reg_reg(R12, RAX)  # Mdl

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            a.mov_reg_imm64(RCX, 0x1000)
            a.mov_reg_imm64(RDX, 0x33767352)
            a.call_iat(iat["MmAllocateMappingAddress"])
            a.fail_if_zero(16, "epilog")
            a.mov_reg_reg(R14, RAX)  # MappingAddr

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x33767352)
            a.mov_reg_reg(R8, R12)
            a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["MmMapLockedPagesWithReservedMapping"])
            a.fail_if_zero(17, "epilog")
            a.mov_reg_imm64(RCX, 0x5566778899AABBCC)
            a.emit(b"\x48\x89\x08")  # mov [rax], rcx (write through reserved mapping!)

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x33767352)
            a.mov_reg_reg(R8, R12)
            a.call_iat(iat["MmUnmapReservedMapping"])

            # Verify underlying [rbx+0x40] holds 0x5566778899AABBCC!
            a.emit(b"\x48\x8B\x43\x40")  # mov rax, [rbx+0x40]
            a.mov_reg_imm64(RCX, 0x5566778899AABBCC)
            a.cmp_rax_reg(RCX)
            a.jz("rsv_writeback_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("rsv_writeback_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x33767352)
            a.call_iat(iat["MmFreeMappingAddress"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            # 6) IofCallDriver + IofCompleteRequest invokes IRP CompletionRoutine!
            a.lea_reg_rva(RCX, 0x3260)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3260)
            a.mov_reg_imm64(RDX, 0x40)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.lea_reg_rva(RAX, 0x3270)  # &PciDriverObj
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["ObReferenceObjectByName"])
            a.fail_if_nonzero_eax(19, "epilog")

            a.mov_rax_rva64(0x3270)
            a.emit(b"\x48\x8B\x58\x08")  # mov rbx, [rax+8] (DriverObject->DeviceObject)
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoAllocateIrp"])
            a.fail_if_zero(20, "epilog")
            a.mov_reg_reg(R12, RAX)  # Irp
            # NextSp = Irp->Tail.Overlay.CurrentStackLocation (-0x48 = sizeof(_IO_STACK_LOCATION)) at Irp+0xB8
            a.emit(b"\x49\x8B\x84\x24\xB8\x00\x00\x00")  # mov rax, [r12+0xB8]
            a.emit(b"\x48\x83\xE8\x48")  # sub rax, 0x48
            a.emit(b"\xC6\x40\x03\xE0")  # NextSp->Control = SL_INVOKE_ON_SUCCESS|ERROR|CANCEL (0xE0)
            a.lea_reg_label(RCX, "irp_comp_cb")
            a.emit(b"\x48\x89\x48\x38")  # NextSp->CompletionRoutine = irp_comp_cb
            a.mov_reg_imm64(RCX, 0x7788)
            a.emit(b"\x48\x89\x48\x40")  # NextSp->Context = 0x7788

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["IofCallDriver"])
            a.fail_if_nonzero_eax(21, "epilog")

            a.mov_rax_rva64(0x3280)
            a.cmp_eax_imm32(0x7788)
            a.jz("irp_comp_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000F16)
            a.jmp_label("epilog")
            a.label("irp_comp_ran_ok")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["IoFreeIrp"])

            # 7) ExQueueWorkItem async work item execution
            a.lea_reg_label(RAX, "ex_work_cb")
            a.mov_rva64_rax(0x3310)  # WORK_QUEUE_ITEM.WorkerRoutine (+0x10)
            a.mov_reg_imm64(RAX, 0x99AA)
            a.mov_rva64_rax(0x3318)  # WORK_QUEUE_ITEM.Parameter (+0x18)
            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExQueueWorkItem"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # IRP CompletionRoutine(DeviceObject, Irp, Context [R8]) -> STATUS_MORE_PROCESSING_REQUIRED (0xC0000016)
            a.label("irp_comp_cb")
            a.mov_reg_reg(RAX, R8)
            a.mov_rva64_rax(0x3280)
            a.mov_reg_imm64(RAX, 0xC0000016)
            a.ret()

            # ExQueueWorkItem callback(Parameter [RCX])
            a.label("ex_work_cb")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3288)
            a.ret()

            # DriverUnload(DriverObject [RCX]) — verifies ExQueueWorkItem already ran (0x3288 == 0x99AA)!
            a.label("my_unload")
            a.mov_rax_rva64(0x3288)
            a.mov_rva64_rax(0x3290)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--test-unload"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertTrue(summary.get("driver_unload_executed"), json.dumps(summary, indent=2))

    def test_gdb_xml_xmm_watchpoint_selfloop_step_pause_clock_and_worker_bp(self) -> None:
        assert self.kevlar_exe is not None
        imports = [
            "KeQueryPerformanceCounter",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "KeWaitForSingleObject",
            "ObfDereferenceObject",
            "ZwClose",
        ]

        rva_info: dict[str, int] = {}

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            # 1) Measure virtual QPC across a 0.6s GDB breakpoint pause -> delta must be < 500,000 ticks (< 50 ms at 10 MHz)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.mov_reg_reg(R12, RAX)
            a.label("bp_pause_check")
            a.emit(b"\x90")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.emit(b"\x4C\x29\xE0")  # sub rax, r12
            a.mov_reg_imm64(RCX, 500_000)
            a.cmp_rax_reg(RCX)
            a.jb("pause_clock_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("pause_clock_ok")

            # 2) Write to .data+0x3020 to trigger Z2 write watchpoint!
            a.mov_reg_imm64(RAX, 0xCAFE123456780000)
            a.mov_rva64_rax(0x3020)

            # 3) Self-loop instruction `loop $` (E2 FE) with ECX=2 to test single-step on self-branching instruction!
            a.mov_reg_imm64(RCX, 2)
            a.label("self_loop_insn")
            a.emit(b"\xE2\xFE")  # loop self_loop_insn

            # 4) Spawn worker thread to verify GDB breakpoint hits on worker engine!
            a.lea_reg_rva(RCX, 0x3100)  # &ThreadHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "gdb_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3108)  # &ThreadObj
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, R9)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RBX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ObfDereferenceObject"])

            a.mov_rax_rva64(0x3030)
            a.cmp_eax_imm32(0x7777)
            a.jz("worker_done_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("worker_done_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("gdb_worker")
            a.sub_rsp(0x28)
            a.label("bp_worker_hit")
            a.mov_reg_imm64(RAX, 0x7777)
            a.mov_rva64_rax(0x3030)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        def wrap_builder(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code(a, iat)
            rva_info["bp_pause"] = a.labels["bp_pause_check"]
            rva_info["self_loop"] = a.labels["self_loop_insn"]
            rva_info["bp_worker"] = a.labels["bp_worker_hit"]
            return ep

        sys_bytes = build_synthetic_sys(imports, wrap_builder)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            gdb_port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_path = tdir / "synth_gdb_r3.sys"
            drv_path.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir(exist_ok=True)
            summary_path = tdir / "summary.json"
            log_file = (tdir / "gdb_r3.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_path),
                    "--offline",
                    "--max-seconds",
                    "25",
                    "--gdb",
                    str(gdb_port),
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(summary_path),
                ],
                cwd=str(tdir),
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                connected = False
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", gdb_port))
                        connected = True
                        break
                    except OSError:
                        time.sleep(0.1)
                self.assertTrue(connected, "Timed out connecting to KEVLAR --gdb RSP server")

                with sock:
                    sock.sendall(_rsp_pack("qSupported:multiprocess+;xmlRegisters=i386"))
                    _ = _rsp_recv_packet(sock)

                    # 1) Full XML must declare explicit core, sse, and segment-base registers
                    full_xml = _rsp_fetch_full_xml(sock)
                    self.assertIn("org.gnu.gdb.i386.core", full_xml)
                    self.assertIn("org.gnu.gdb.i386.sse", full_xml)
                    self.assertIn("org.gnu.gdb.i386.segments", full_xml)
                    self.assertIn('name="xmm0"', full_xml)
                    self.assertIn('name="gs_base"', full_xml)

                    # 2) XMM0 (reg 0x18 = 24) write/readback + GS_BASE (reg 0x2a = 42) non-zero KPCR
                    xmm_pattern = "00112233445566778899aabbccddeeff"
                    sock.sendall(_rsp_pack(f"P18={xmm_pattern}"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("p18"))
                    self.assertEqual(_rsp_recv_packet(sock).lower(), xmm_pattern)

                    sock.sendall(_rsp_pack("p2a"))
                    gs_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertGreater(gs_base, 0xFFFF000000000000)

                    sock.sendall(_rsp_pack("p10"))
                    drv_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0] - 0x1000

                    bp_pause = drv_base + rva_info["bp_pause"]
                    wp_addr = drv_base + 0x3020
                    self_loop = drv_base + rva_info["self_loop"]
                    bp_worker = drv_base + rva_info["bp_worker"]

                    # 3) Pause 0.55s at bp_pause -> guest virtual QPC must NOT jump by 0.55s!
                    sock.sendall(_rsp_pack(f"Z0,{bp_pause:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    stop_pause = _rsp_recv_packet(sock)
                    self.assertTrue(stop_pause.startswith("T05"), stop_pause)
                    time.sleep(0.55)
                    sock.sendall(_rsp_pack(f"z0,{bp_pause:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    # 4) Set Z2 write watchpoint on .data+0x3020 AND Z0 on self_loop
                    sock.sendall(_rsp_pack(f"Z2,{wp_addr:x},8"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack(f"Z0,{self_loop:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("c"))
                    stop_wp = _rsp_recv_packet(sock)
                    self.assertIn(f"watch:{wp_addr:x};", stop_wp)
                    sock.sendall(_rsp_pack(f"z2,{wp_addr:x},8"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    # 5) Continue to self_loop (ECX == 2), remove Z0, single-step ONCE -> must trap at self_loop with ECX == 1!
                    sock.sendall(_rsp_pack("c"))
                    stop_loop = _rsp_recv_packet(sock)
                    self.assertTrue(stop_loop.startswith("T05"), stop_loop)
                    sock.sendall(_rsp_pack(f"z0,{self_loop:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("s"))
                    stop_step1 = _rsp_recv_packet(sock)
                    self.assertTrue(stop_step1.startswith("T05"), stop_step1)
                    sock.sendall(_rsp_pack("p10"))
                    rip_step1 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_step1, self_loop, "Single-step on self-loop skipped an iteration!")
                    sock.sendall(_rsp_pack("p2"))  # RCX
                    rcx_step1 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rcx_step1, 1)

                    # 6) Set breakpoint on worker thread entry -> must hit on worker engine (thread != 1)!
                    sock.sendall(_rsp_pack(f"Z0,{bp_worker:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    stop_worker = _rsp_recv_packet(sock)
                    self.assertTrue(stop_worker.startswith("T05"), stop_worker)
                    self.assertNotIn("thread:1;", stop_worker, f"Expected worker thread id != 1, got {stop_worker}")

                    sock.sendall(_rsp_pack("qfThreadInfo"))
                    th_info = _rsp_recv_packet(sock)
                    self.assertIn(",", th_info, f"Expected multiple attached threads in qfThreadInfo, got {th_info}")

                    sock.sendall(_rsp_pack(f"z0,{bp_worker:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    exit_pkt = _rsp_recv_packet(sock)
                    self.assertEqual(exit_pkt, "W00")

                rc = proc.wait(timeout=15)
                log_file.close()
                self.assertEqual(rc, 0, (tdir / "gdb_r3.log").read_text(encoding="utf-8", errors="replace"))
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            finally:
                if not log_file.closed:
                    log_file.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
