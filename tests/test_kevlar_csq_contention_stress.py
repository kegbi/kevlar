#!/usr/bin/env python3
"""Multi-thread contention stress test exercising concurrent worker IoCsqRemoveNextIrp + IofCompleteRequest racing against worker ZwCancelIoFileEx, primary async ZwDeviceIoControlFile, IoCancelIrp, and DriverUnload teardown."""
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
class TestKevlarCsqContentionStress(KevlarTestBase):
    def test_multithread_csq_cancel_worker_unload_contention_stress(self) -> None:
        """Multi-thread contention stress test: concurrent worker IoCsqRemoveNextIrp + IofCompleteRequest racing against concurrent worker ZwCancelIoFileEx + primary async ZwDeviceIoControlFile + IoCancelIrp + DriverUnload teardown."""
        imports = [
            "RtlInitUnicodeString",
            "KeInitializeSpinLock",
            "KeAcquireSpinLockRaiseToDpc",
            "KeReleaseSpinLock",
            "IoCsqInitializeEx",
            "IoCsqInsertIrpEx",
            "IoCsqRemoveNextIrp",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "IoDeleteSymbolicLink",
            "IoDeleteDevice",
            "IoAllocateIrp",
            "IoFreeIrp",
            "IoCancelIrp",
            "ZwCreateFile",
            "ZwDeviceIoControlFile",
            "ZwCancelIoFileEx",
            "ZwClose",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "KeWaitForSingleObject",
            "KeDelayExecutionThread",
            "IofCompleteRequest",
        ]

        num_async_ioctls = 12
        num_secondary_irps = 8

        data_init = bytearray(0x1000)
        _put_wstr(data_init, 0x000, "\\Device\\KevlarCsqRace")
        _put_wstr(data_init, 0x040, "\\DosDevices\\KevlarCsqRace")
        _put_wstr(data_init, 0x080, "\\??\\KevlarCsqRace")
        struct.pack_into("<q", data_init, 0x0C0, -25_000)  # -2.5 ms idle backoff
        struct.pack_into("<q", data_init, 0x0C8, -20_000)  # -2.0 ms APC drain
        for i in range(num_async_ioctls):
            struct.pack_into("<QQ", data_init, 0x400 + i * 16, 0x103, 0)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x80)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            for us_rva, str_rva in ((0x3100, 0x3000), (0x3110, 0x3040), (0x3120, 0x3080)):
                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])

            # Circular CSQ QueueHead at 0x3140 and SpinLock at 0x3150
            a.lea_reg_rva(RAX, 0x3140)
            a.mov_rva64_rax(0x3140)
            a.mov_rva64_rax(0x3148)
            a.lea_reg_rva(RCX, 0x3150)
            a.call_iat(iat["KeInitializeSpinLock"])

            a.lea_reg_rva(RCX, 0x3160)
            a.lea_reg_label(RDX, "csq_ins_ex")
            a.lea_reg_label(R8, "csq_rem")
            a.lea_reg_label(R9, "csq_peek")
            a.lea_reg_label(RAX, "csq_acq")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "csq_rel")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_label(RAX, "csq_comp_cancel")
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCsqInitializeEx"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_label(RAX, "mj_ok")
            a.emit(b"\x49\x89\x44\x24\x70")  # CREATE
            a.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")  # CLOSE
            a.emit(b"\x49\x89\x84\x24\x00\x01\x00\x00")  # CLEANUP
            a.lea_reg_label(RAX, "mj_csq_ioctl")
            a.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")  # DEVICE_CONTROL
            a.lea_reg_label(RAX, "drv_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # DriverUnload

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3100)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3200)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_rva(RCX, 0x3110)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(3, "epilog")

            # Open async guest device handle (CreateOptions = 0 => non-FO_SYNCHRONOUS_IO) -> [0x3208]
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3220)
            a.lea_reg_rva(RAX, 0x3120)
            a.mov_rva64_rax(0x3230)
            a.mov_reg_imm64(RAX, 0x240)
            a.mov_rva64_rax(0x3238)

            a.lea_reg_rva(RCX, 0x3208)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, 0x3220)
            a.lea_reg_rva(R9, 0x3260)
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

            # Spawn Worker 1 (dequeue & complete) and Worker 2 (concurrent ZwCancelIoFileEx racer)
            for thr_h_rva, thr_obj_rva, start_lbl in (
                (0x3270, 0x3280, "worker_dequeue"),
                (0x3278, 0x3288, "worker_cancel"),
            ):
                a.lea_reg_rva(RCX, thr_h_rva)
                a.mov_reg_imm64(RDX, 0x1FFFFF)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.lea_reg_label(RAX, start_lbl)
                a.mov_rsp_off_reg(0x28, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat["PsCreateSystemThread"])
                a.fail_if_nonzero_eax(5, "epilog")

                # Pass ObjectType = NULL (standard WDM pattern!) to verify thread object resolution + real wait
                a.mov_rax_rva64(thr_h_rva)
                a.mov_reg_reg(RCX, RAX)
                a.mov_reg_imm64(RDX, 0x1FFFFF)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(RAX, thr_obj_rva)
                a.mov_rsp_off_reg(0x20, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ObReferenceObjectByHandle"])
                a.fail_if_nonzero_eax(6, "epilog")

                a.mov_rax_rva64(thr_h_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ZwClose"])

            # Submit async ZwDeviceIoControlFile IRPs while Worker 1 & Worker 2 race
            a.xor_reg_reg(R14)
            a.label("submit_async_loop")
            a.lea_reg_rva(R15, 0x3400)
            a.mov_reg_reg(RAX, R14)
            a.emit(b"\x48\xC1\xE0\x04")
            a.emit(b"\x49\x01\xC7")

            a.mov_rax_rva64(0x3208)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_label(R8, "io_apc_cb")
            a.mov_reg_reg(R9, R15)
            a.mov_rsp_off_reg(0x20, R15)
            a.mov_reg_imm64(RAX, 0x222008)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3800)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])

            a.emit(b"\x49\xFF\xC6")
            a.emit(b"\x49\x83\xFE" + bytes([num_async_ioctls]))
            a.jb("submit_async_loop")

            # Race secondary IoAllocateIrp + IoCsqInsertIrpEx + IoCancelIrp against Worker 1
            a.xor_reg_reg(R14)
            a.label("sec_irp_loop")
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoAllocateIrp"])
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_imm64(RAX, 0x5EC00001)
            a.emit(b"\x49\x89\x45\x78")

            a.lea_reg_rva(R8, 0x3900)
            a.mov_reg_reg(RAX, R14)
            a.emit(b"\x48\xC1\xE0\x05")
            a.emit(b"\x49\x01\xC0")
            a.lea_reg_rva(RCX, 0x3160)
            a.mov_reg_reg(RDX, R13)
            a.xor_reg_reg(R9)
            a.call_iat(iat["IoCsqInsertIrpEx"])

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoCancelIrp"])

            a.emit(b"\x49\xFF\xC6")
            a.emit(b"\x49\x83\xFE" + bytes([num_secondary_irps]))
            a.jb("sec_irp_loop")

            # Close DevHandle (cancels any remaining async IRPs on FileObject before IRP_MJ_CLEANUP/CLOSE)
            a.mov_rax_rva64(0x3208)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Signal workers to stop ([0x3318] = 1) and join both worker ETHREADs
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3318)

            for thr_obj_rva in (0x3280, 0x3288):
                a.mov_rax_rva64(thr_obj_rva)
                a.mov_reg_reg(RCX, RAX)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.call_iat(iat["KeWaitForSingleObject"])

                a.mov_rax_rva64(thr_obj_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ObfDereferenceObject"])

            # Alertable kernel sleep to ensure all queued completion Kernel APCs on Primary drain
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x30C8)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x80)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("mj_ok")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x41\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("mj_csq_ioctl")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3160)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["IoCsqInsertIrpEx"])
            a.mov_reg_imm64(RAX, 0x00000103)
            a.add_rsp(0x28)
            a.ret()

            a.label("io_apc_cb")
            a.lea_reg_rva(RAX, 0x3310)
            a.emit(b"\xF0\x48\xFF\x00")
            a.ret()

            a.label("complete_or_free_irp")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            a.emit(b"\x89\x53\x30")
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_imm64(RAX, 0x5EC00001)
            a.emit(b"\x48\x39\x43\x78")
            a.jz("is_sec_free")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            a.label("is_sec_free")
            a.emit(b"\x48\xC7\x43\x78\x00\x00\x00\x00")
            a.call_iat(iat["IoFreeIrp"])
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_dequeue")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.label("w1_loop")
            a.lea_reg_rva(RCX, 0x3160)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoCsqRemoveNextIrp"])
            a.test_rax_rax()
            a.jz("w1_empty")
            a.mov_reg_reg(RBX, RAX)
            a.lea_reg_rva(RAX, 0x3300)
            a.emit(b"\xF0\x48\xFF\x00")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "complete_or_free_irp", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.jmp_label("w1_loop")
            a.label("w1_empty")
            a.mov_rax_rva64(0x3318)
            a.test_rax_rax()
            a.jnz("w1_exit")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x30C0)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.jmp_label("w1_loop")
            a.label("w1_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_cancel")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.xor_reg_reg(RBX)
            a.label("w2_loop")
            a.mov_rax_rva64(0x3318)
            a.test_rax_rax()
            a.jnz("w2_exit")
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\xC1\xE0\x04")
            a.emit(b"\x48\x01\xC2")
            a.mov_rax_rva64(0x3208)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(R8, 0x3290)
            a.call_iat(iat["ZwCancelIoFileEx"])
            a.emit(b"\x48\xFF\xC3")
            a.emit(b"\x48\x83\xFB" + bytes([num_async_ioctls]))
            a.jb("w2_loop")
            a.xor_reg_reg(RBX)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x30C0)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.jmp_label("w2_loop")
            a.label("w2_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()

            a.label("drv_unload")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.label("unload_drain")
            a.lea_reg_rva(RCX, 0x3160)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoCsqRemoveNextIrp"])
            a.test_rax_rax()
            a.jz("unload_cleanup")
            a.mov_reg_reg(RBX, RAX)
            a.lea_reg_rva(RAX, 0x3300)
            a.emit(b"\xF0\x48\xFF\x00")
            a.lea_reg_rva(RAX, 0x3320)
            a.emit(b"\xF0\x48\xFF\x00")
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0xC0000120)
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "complete_or_free_irp", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.jmp_label("unload_drain")
            a.label("unload_cleanup")
            a.lea_reg_rva(RCX, 0x3110)
            a.call_iat(iat["IoDeleteSymbolicLink"])
            a.mov_rax_rva64(0x3200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()

            a.label("csq_ins_ex")
            a.lea_reg_rva(RAX, 0x3140)
            a.emit(b"\x48\x8D\x8A\xA8\x00\x00\x00")
            a.emit(b"\x4C\x8B\x40\x08")
            a.emit(b"\x48\x89\x01")
            a.emit(b"\x4C\x89\x41\x08")
            a.emit(b"\x49\x89\x08")
            a.emit(b"\x48\x89\x48\x08")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("csq_rem")
            a.emit(b"\x48\x8D\x8A\xA8\x00\x00\x00")
            a.emit(b"\x48\x8B\x01")
            a.emit(b"\x4C\x8B\x41\x08")
            a.emit(b"\x49\x89\x00")
            a.emit(b"\x4C\x89\x40\x08")
            a.emit(b"\x48\x89\x09\x48\x89\x49\x08")
            a.ret()

            a.label("csq_peek")
            a.lea_reg_rva(R9, 0x3140)
            a.emit(b"\x48\x85\xD2")
            a.jnz("peek_from_irp")
            a.emit(b"\x49\x8B\x01")
            a.jmp_label("peek_check")
            a.label("peek_from_irp")
            a.emit(b"\x48\x8B\x82\xA8\x00\x00\x00")
            a.label("peek_check")
            a.cmp_rax_reg(R9)
            a.jz("peek_end")
            a.emit(b"\x48\x2D\xA8\x00\x00\x00")
            a.ret()
            a.label("peek_end")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("csq_acq")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.lea_reg_rva(RCX, 0x3150)
            a.call_iat(iat["KeAcquireSpinLockRaiseToDpc"])
            a.emit(b"\x88\x03")
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            a.label("csq_rel")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3150)
            a.call_iat(iat["KeReleaseSpinLock"])
            a.add_rsp(0x28)
            a.ret()

            a.label("csq_comp_cancel")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RAX, 0x3308)
            a.emit(b"\xF0\x48\xFF\x00")
            a.mov_reg_reg(RCX, RDX)
            a.mov_reg_imm64(RDX, 0xC0000120)
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "complete_or_free_irp", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.add_rsp(0x28)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        with tempfile.TemporaryDirectory(prefix="kevlar_r10_csq_stress_") as td:
            work = Path(td)
            dump_counters = work / "counters.bin"
            dump_iosbs = work / "iosbs.bin"
            replay_json = work / "replay.json"
            replay_json.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "unload"},
                            {"op": "dump_mem", "addr": "0xFFFFF80100003300", "size": 0x30, "out_file": str(dump_counters)},
                            {
                                "op": "dump_mem",
                                "addr": "0xFFFFF80100003400",
                                "size": num_async_ioctls * 16,
                                "out_file": str(dump_iosbs),
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            _, summary = self.run_kevlar(
                work,
                sys_bytes,
                extra_args=["--max-seconds", "60", "--cpus", "4", "--replay-ioctl", str(replay_json)],
                timeout_sec=90,
            )
            self.assertTrue(summary["driver_entry_completed"], f"Summary: {summary}")
            self.assertEqual(summary["driver_entry_status"], "0x0", f"DriverEntry failed: {summary}")
            self.assertTrue(summary["driver_unload_executed"])
            self.assertEqual(summary["seh_count"], 0)
            self.assertEqual(summary["unimplemented_stubs"], [])

            ctrs = dump_counters.read_bytes()
            completed_ok, canceled_cb, apc_cnt, stop_flag, unload_drained = struct.unpack_from("<QQQQQ", ctrs, 0)
            total_expected = num_async_ioctls + num_secondary_irps
            self.assertEqual(
                completed_ok + canceled_cb,
                total_expected,
                f"IRP conservation violated: completed_ok={completed_ok} canceled_cb={canceled_cb} != {total_expected}",
            )
            self.assertEqual(apc_cnt, num_async_ioctls, f"Expected {num_async_ioctls} completion APCs, got {apc_cnt}")
            self.assertEqual(stop_flag, 1)
            self.assertEqual(unload_drained, 0)

            iosb_raw = dump_iosbs.read_bytes()
            for i in range(num_async_ioctls):
                st_u32 = struct.unpack_from("<I", iosb_raw, i * 16)[0]
                self.assertIn(
                    st_u32,
                    (0x00000000, 0xC0000120),
                    f"IOSB[{i}] left in invalid terminal status {st_u32:#010x}",
                )


if __name__ == "__main__":
    unittest.main()
