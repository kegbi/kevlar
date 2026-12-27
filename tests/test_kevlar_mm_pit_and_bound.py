#!/usr/bin/env python3
"""Regression tests for Mm pageable section locking/driver paging/Verifier queries, WDM _CONTROLLER_OBJECT/_KDEVICE_QUEUE lifecycle, 8254 PIT ports 0x40/0x42/0x43/0x61, and INT 5 BoundExceptionError bugcheck 0x138."""
from __future__ import annotations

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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarMmPitAndBound(KevlarTestBase):
    def test_mm_pagable_verifier_controller_and_pit_8254(self) -> None:
        """Verify MmLockPagable*, MmPageEntireDriver, MmResetDriverPaging, MmIsDriverVerifying*, MmIsVerifierEnabled, VfIsVerificationEnabled, IoCreateController/IoAllocateController/IoFreeController/IoDeleteController, and 8254 PIT 0x40/0x42/0x43/0x61 realism."""
        imports = [
            "MmLockPagableDataSection",
            "MmLockPagableSectionByHandle",
            "MmUnlockPagableImageSection",
            "MmPageEntireDriver",
            "MmResetDriverPaging",
            "MmIsDriverVerifying",
            "MmIsDriverVerifyingByAddress",
            "MmIsVerifierEnabled",
            "VfIsVerificationEnabled",
            "IoCreateDevice",
            "IoDeleteDevice",
            "IoCreateController",
            "IoAllocateController",
            "IoFreeController",
            "IoDeleteController",
            "KeGetCurrentIrql",
            "KeDelayExecutionThread",
        ]

        data_init = bytearray(0x400)
        struct.pack_into("<q", data_init, 0x000, -20_000)  # -2.0 ms
        struct.pack_into("<q", data_init, 0x008, -50_000)  # -5.0 ms
        struct.pack_into("<I", data_init, 0x010, 0xDEADBEEF)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) Pageable section locking & driver paging
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["MmLockPagableDataSection"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.lea_reg_rva(RDX, 0x0000)
            a.cmp_rax_reg(RDX)
            a.jb("bad_sechdr")
            a.lea_reg_rva(RDX, 0x1000)
            a.cmp_rax_reg(RDX)
            a.jae("bad_sechdr")
            a.jmp_label("sechdr_ok")
            a.label("bad_sechdr")
            a.mov_reg_imm64(RAX, 0xC0000D01)
            a.jmp_label("epilog")
            a.label("sechdr_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmLockPagableSectionByHandle"])
            a.mov_reg_imm64(RCX, 1)
            a.call_iat(iat["MmLockPagableSectionByHandle"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmUnlockPagableImageSection"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmUnlockPagableImageSection"])
            a.mov_reg_imm64(RCX, 1)
            a.call_iat(iat["MmUnlockPagableImageSection"])

            a.lea_reg_label(RCX, "sechdr_ok")
            a.call_iat(iat["MmPageEntireDriver"])
            a.lea_reg_rva(RDX, 0x0000)
            a.cmp_rax_reg(RDX)
            a.jz("page_drv_ok")
            a.mov_reg_imm64(RAX, 0xC0000D02)
            a.jmp_label("epilog")
            a.label("page_drv_ok")

            a.lea_reg_label(RCX, "sechdr_ok")
            a.call_iat(iat["MmResetDriverPaging"])

            # 2) Driver Verifier queries
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsDriverVerifying"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_label(RCX, "sechdr_ok")
            a.call_iat(iat["MmIsDriverVerifyingByAddress"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["MmIsVerifierEnabled"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("vf_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000D03)
            a.jmp_label("epilog")
            a.label("vf_null_ok")

            a.lea_reg_rva(RCX, 0x3010)
            a.call_iat(iat["MmIsVerifierEnabled"])
            a.cmp_eax_imm32(0xC00000BB)
            a.jz("vf_dis_ok")
            a.mov_reg_imm64(RAX, 0xC0000D04)
            a.jmp_label("epilog")
            a.label("vf_dis_ok")
            a.emit(b"\x8B\x05" + struct.pack("<i", 0x3010 - (a.rva + 6)))
            a.fail_if_nonzero_eax(4, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["VfIsVerificationEnabled"])
            a.test_al_al()
            a.jz("vf_obj_ok")
            a.mov_reg_imm64(RAX, 0xC0000D05)
            a.jmp_label("epilog")
            a.label("vf_obj_ok")

            # 3) WDM _CONTROLLER_OBJECT & _KDEVICE_QUEUE lifecycle
            for dev_slot in (0x3100, 0x3108):
                a.mov_reg_reg(RCX, R12)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.mov_reg_imm64(R9, 0x22)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, dev_slot)
                a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat["IoCreateDevice"])
                a.fail_if_nonzero_eax(5, "epilog")

            a.mov_reg_imm64(RCX, 0x20)
            a.call_iat(iat["IoCreateController"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.emit(b"\x41\x0F\xB7\x06")  # movzx eax, word ptr [r14]
            a.cmp_eax_imm32(2)
            a.jnz("ctrl_bad")
            a.emit(b"\x49\x8D\x56\x48")
            a.emit(b"\x49\x3B\x56\x08")
            a.jnz("ctrl_bad")
            a.emit(b"\x41\x0F\xB7\x46\x10")
            a.cmp_eax_imm32(0x14)
            a.jz("ctrl_hdr_ok")
            a.label("ctrl_bad")
            a.mov_reg_imm64(RAX, 0xC0000D06)
            a.jmp_label("epilog")
            a.label("ctrl_hdr_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "ctrl_keep")
            a.mov_reg_imm64(R9, 0xA1)
            a.call_iat(iat["IoAllocateController"])

            a.mov_reg_reg(RCX, R14)
            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "ctrl_dealloc")
            a.mov_reg_imm64(R9, 0xB2)
            a.call_iat(iat["IoAllocateController"])
            a.mov_rax_rva64(0x3120)
            a.cmp_eax_imm32(1)
            a.jz("ctrl_queued_ok")
            a.mov_reg_imm64(RAX, 0xC0000D07)
            a.jmp_label("epilog")
            a.label("ctrl_queued_ok")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoFreeController"])
            a.mov_rax_rva64(0x3120)
            a.cmp_eax_imm32(2)
            a.jz("ctrl_freed_ok")
            a.mov_reg_imm64(RAX, 0xC0000D08)
            a.jmp_label("epilog")
            a.label("ctrl_freed_ok")
            a.emit(b"\x41\x80\x7E\x30\x00")
            a.jz("ctrl_idle_ok")
            a.mov_reg_imm64(RAX, 0xC0000D09)
            a.jmp_label("epilog")
            a.label("ctrl_idle_ok")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoDeleteController"])
            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])
            a.mov_rax_rva64(0x3108)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            # 4) 8254 PIT Channels 0 & 2 + Port 0x43 Latch/Read-Back + Port 0x61 Gate & OUT2
            a.emit(b"\xB0\x02\xE6\x61")
            a.emit(b"\xE4\x61\x24\x0F\x3C\x02")
            a.jz("p61_low_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0A)
            a.jmp_label("epilog")
            a.label("p61_low_ok")

            a.emit(b"\xB0\xB0\xE6\x43")
            a.emit(b"\xB0\xE8\xE6\x42")
            a.emit(b"\xB0\x03\xE6\x42")

            a.emit(b"\xE4\x61\xA8\x20")
            a.jz("out2_init_low")
            a.mov_reg_imm64(RAX, 0xC0000D0B)
            a.jmp_label("epilog")
            a.label("out2_init_low")

            a.emit(b"\xB0\x00\xE6\x43")
            a.emit(b"\x31\xDB\xE4\x40\x88\xC3")
            a.emit(b"\xE4\x42\x3C\xE8")
            a.jz("ch2_lo_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0C)
            a.jmp_label("epilog")
            a.label("ch2_lo_ok")
            a.emit(b"\xE4\x42\x3C\x03")
            a.jz("ch2_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0D)
            a.jmp_label("epilog")
            a.label("ch2_hi_ok")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\xB0\x00\xE6\x43")
            a.emit(b"\xE4\x40\x88\xC7")

            a.emit(b"\xE4\x42\x3C\xE8")
            a.jnz("ch2_not_frozen")
            a.emit(b"\xE4\x42\x3C\x03")
            a.jnz("ch2_not_frozen")
            a.emit(b"\xE4\x61\xA8\x20")
            a.jz("ch2_frozen_ok")
            a.label("ch2_not_frozen")
            a.mov_reg_imm64(RAX, 0xC0000D0E)
            a.jmp_label("epilog")
            a.label("ch2_frozen_ok")

            a.emit(b"\xB0\x03\xE6\x61")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3008)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\xE4\x61")
            a.emit(b"\x88\xC2\x80\xE2\x0F\x80\xFA\x03")
            a.jnz("out2_fail")
            a.emit(b"\xA8\x20")
            a.jnz("out2_high_ok")
            a.label("out2_fail")
            a.mov_reg_imm64(RAX, 0xC0000D0F)
            a.jmp_label("epilog")
            a.label("out2_high_ok")

            a.emit(b"\xB0\xE8\xE6\x43")
            a.emit(b"\xE4\x42\x3C\xB0")
            a.jz("readback_ok")
            a.mov_reg_imm64(RAX, 0xC0000D10)
            a.jmp_label("epilog")
            a.label("readback_ok")

            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("ctrl_keep")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 0xA1)
            a.emit(b"\x49\x39\xC1")
            a.jnz("ck_bad")
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jnz("ck_bad")
            a.mov_rax_rva64(0x3120)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3120)
            a.mov_reg_imm64(RAX, 1)
            a.add_rsp(0x28)
            a.ret()
            a.label("ck_bad")
            a.mov_reg_imm64(RAX, 2)
            a.add_rsp(0x28)
            a.ret()

            a.label("ctrl_dealloc")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 0xB2)
            a.emit(b"\x49\x39\xC1")
            a.jnz("cd_out")
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jnz("cd_out")
            a.mov_rax_rva64(0x3120)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3120)
            a.label("cd_out")
            a.mov_reg_imm64(RAX, 2)
            a.add_rsp(0x28)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        with tempfile.TemporaryDirectory(prefix="kevlar_r10_mm_pit_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(summary["driver_entry_status"], "0x0", f"DriverEntry failed: {summary}")
            self.assertEqual(summary["seh_count"], 0)
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_bound_exception_error_bugcheck_0x138_subprocess(self) -> None:
        """Automated subprocess verification of KeRegisterBoundCallback returning BoundExceptionError (2) on INT 5 -> KeBugCheckEx(0x138, FaultRip, 0, 0, 0) + bugcheck callback execution."""
        imports = [
            "KeRegisterBugCheckCallback",
            "KeRegisterBoundCallback",
        ]

        data_init = bytearray(0x200)
        data_init[0x000:0x007] = b"R10BND\x00"

        int5_rva_holder: list[int] = []

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)

            a.lea_reg_rva(RCX, 0x3080)
            a.lea_reg_label(RDX, "bc_cb")
            a.lea_reg_rva(R8, 0x3100)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeRegisterBugCheckCallback"])

            a.lea_reg_label(RCX, "bound_err_cb")
            a.call_iat(iat["KeRegisterBoundCallback"])
            a.fail_if_zero(1, "epilog")

            int5_rva_holder.append(a.label("int5_fault_site"))
            a.emit(b"\xCD\x05")  # INT 5 -> BoundExceptionError (2) -> KeBugCheckEx(0x138, FaultRip, ...)

            a.mov_reg_imm64(RAX, 0xC0000BAD)

            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("bound_err_cb")
            a.mov_reg_imm64(RAX, 2)
            a.ret()

            a.label("bc_cb")
            a.mov_reg_imm64(RAX, 0xB00D0138CAFEBEEF)
            a.emit(b"\x48\x89\x01")
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        expected_fault_va = 0xFFFFF80100000000 + int5_rva_holder[0]

        with tempfile.TemporaryDirectory(prefix="kevlar_r10_int5_bc_") as td:
            cp, summary = self.run_kevlar(Path(td), sys_bytes)
            self.assertEqual(summary["stop_reason"], "bugcheck", f"Expected bugcheck stop_reason: {summary}")
            self.assertEqual(summary["unimplemented_stubs"], [])
            self.assertIn("STOP: 0x00000138", cp.stdout)
            self.assertIn(f"0x{expected_fault_va:016X}", cp.stdout)
            cb_kinds = [c.get("kind") for c in summary.get("registrations", {}).get("callbacks", [])]
            self.assertIn("BoundCallback", cb_kinds)
            self.assertIn("KeRegisterBugCheckCallback", cb_kinds)

    def test_pit_bcd_gate_resume_verifier_by_addr_and_device_queue(self) -> None:
        """Verify MmLockPagableImageSection, MmIsDriverVerifyingByAddress LDRP_IMAGE_VERIFYING, IoCreateDevice DeviceQueue + KeRemoveByKeyDeviceQueueIfBusy, 8254 PIT BCD unarmed count, simultaneous status+count read-back (0xC8), BCD Mode 4 10,000-modulus wrap, and Mode 0 Gate-2 level resume."""
        imports = [
            "MmLockPagableImageSection",
            "MmUnlockPagableImageSection",
            "MmIsDriverVerifying",
            "MmIsDriverVerifyingByAddress",
            "IoCreateDevice",
            "IoDeleteDevice",
            "KeInsertByKeyDeviceQueue",
            "KeRemoveByKeyDeviceQueueIfBusy",
            "KeDelayExecutionThread",
        ]

        data_init = bytearray(0x400)
        struct.pack_into("<q", data_init, 0x000, -5_000)   # -0.5 ms (~596 PIT ticks)
        struct.pack_into("<q", data_init, 0x008, -50_000)  # -5.0 ms (~5,966 PIT ticks)
        struct.pack_into("<q", data_init, 0x010, -30_000)  # -3.0 ms

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) MmLockPagableImageSection export alias -> valid PIMAGE_SECTION_HEADER
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["MmLockPagableImageSection"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["MmUnlockPagableImageSection"])

            # 2) Toggle LDRP_IMAGE_VERIFYING (0x02000000) on DriverObject->DriverSection (+0x28) -> Flags (+0x68)
            a.emit(b"\x49\x8B\x5C\x24\x28")  # mov rbx, [r12+0x28] (DriverSection)
            a.emit(b"\x81\x4B\x68\x00\x00\x00\x02")  # or dword ptr [rbx+0x68], 0x02000000
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsDriverVerifying"])
            a.cmp_eax_imm32(1)
            a.jz("vf_drv_on")
            a.mov_reg_imm64(RAX, 0xC0000D31)
            a.jmp_label("epilog")
            a.label("vf_drv_on")

            a.lea_reg_label(RCX, "vf_drv_on")
            a.call_iat(iat["MmIsDriverVerifyingByAddress"])
            a.cmp_eax_imm32(1)
            a.jz("vf_addr_on")
            a.mov_reg_imm64(RAX, 0xC0000D32)
            a.jmp_label("epilog")
            a.label("vf_addr_on")

            a.emit(b"\x81\x63\x68\xFF\xFF\xFF\xFD")  # and dword ptr [rbx+0x68], ~0x02000000
            a.lea_reg_label(RCX, "vf_drv_on")
            a.call_iat(iat["MmIsDriverVerifyingByAddress"])
            a.fail_if_nonzero_eax(2, "epilog")

            # 3) IoCreateDevice pre-initializes DevObj->DeviceQueue (+0xA0) + KeRemoveByKeyDeviceQueueIfBusy
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x4D\x8D\xB5\xA0\x00\x00\x00")  # lea r14, [r13+0xA0] (&DevObj->DeviceQueue)
            a.emit(b"\x41\x0F\xB7\x06")  # movzx eax, word ptr [r14] (Type == 0x14)
            a.cmp_eax_imm32(0x14)
            a.jz("devq_init_ok")
            a.mov_reg_imm64(RAX, 0xC0000D33)
            a.jmp_label("epilog")
            a.label("devq_init_ok")

            # When not busy, KeRemoveByKeyDeviceQueueIfBusy returns NULL
            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeRemoveByKeyDeviceQueueIfBusy"])
            a.fail_if_nonzero_eax(4, "epilog")

            # First insert marks Busy=TRUE and returns FALSE; next two inserts queue sorted [key=10 at 0x3140, key=20 at 0x3120]
            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3110)
            a.mov_reg_imm64(R8, 5)
            a.call_iat(iat["KeInsertByKeyDeviceQueue"])
            a.test_al_al()
            a.jz("dq_first_busy_ok")
            a.mov_reg_imm64(RAX, 0xC0000D34)
            a.jmp_label("epilog")
            a.label("dq_first_busy_ok")

            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3120)
            a.mov_reg_imm64(R8, 20)
            a.call_iat(iat["KeInsertByKeyDeviceQueue"])
            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3140)
            a.mov_reg_imm64(R8, 10)
            a.call_iat(iat["KeInsertByKeyDeviceQueue"])

            # RemoveByKeyIfBusy(SortKey=15) -> pops 0x3120 (key=20); next (SortKey=0) -> pops 0x3140 (key=10); third -> NULL & Busy=FALSE
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 15)
            a.call_iat(iat["KeRemoveByKeyDeviceQueueIfBusy"])
            a.lea_reg_rva(RDX, 0x3120)
            a.cmp_rax_reg(RDX)
            a.jz("dq_pop20_ok")
            a.mov_reg_imm64(RAX, 0xC0000D35)
            a.jmp_label("epilog")
            a.label("dq_pop20_ok")

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeRemoveByKeyDeviceQueueIfBusy"])
            a.lea_reg_rva(RDX, 0x3140)
            a.cmp_rax_reg(RDX)
            a.jz("dq_pop10_ok")
            a.mov_reg_imm64(RAX, 0xC0000D36)
            a.jmp_label("epilog")
            a.label("dq_pop10_ok")

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeRemoveByKeyDeviceQueueIfBusy"])
            a.test_rax_rax()
            a.jz("dq_clear_ok")
            a.mov_reg_imm64(RAX, 0xC0000D37)
            a.jmp_label("epilog")
            a.label("dq_clear_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoDeleteDevice"])

            # 4) 8254 PIT BCD unarmed read (0x1234, NOT double-converted 0x4660) + simultaneous status+count read-back (0xC8)
            a.emit(b"\xB0\x02\xE6\x61")  # Gate 2 = 0
            a.emit(b"\xB0\xB1\xE6\x43")  # Ch2, RW=3, Mode 0, BCD=1
            a.emit(b"\xB0\x34\xE6\x42\xB0\x12\xE6\x42")  # Reload = 0x1234 BCD
            # Re-issue Mode 0 BCD control word -> !Armed while Reload == 0x1234; read live count -> must be 0x34, 0x12
            a.emit(b"\xB0\xB1\xE6\x43")
            a.emit(b"\xE4\x42\x3C\x34")
            a.jnz("bcd_unarmed_bad")
            a.emit(b"\xE4\x42\x3C\x12")
            a.jz("bcd_unarmed_ok")
            a.label("bcd_unarmed_bad")
            a.mov_reg_imm64(RAX, 0xC0000D38)
            a.jmp_label("epilog")
            a.label("bcd_unarmed_ok")

            # Load 0x1234 BCD and issue simultaneous status+count read-back OUT 0x43, 0xC8 -> [0x31, 0x34, 0x12]
            a.emit(b"\xB0\x34\xE6\x42\xB0\x12\xE6\x42")
            a.emit(b"\xB0\xC8\xE6\x43")
            a.emit(b"\xE4\x42\x3C\x31")
            a.jnz("bcd_rb_bad")
            a.emit(b"\xE4\x42\x3C\x34")
            a.jnz("bcd_rb_bad")
            a.emit(b"\xE4\x42\x3C\x12")
            a.jz("bcd_rb_ok")
            a.label("bcd_rb_bad")
            a.mov_reg_imm64(RAX, 0xC0000D39)
            a.jmp_label("epilog")
            a.label("bcd_rb_ok")

            # 5) BCD Mode 4 post-terminal wrap modulo 10,000 (5 ticks - ~596 ticks => ~0x9409, hi byte in 0x90..0x99)
            a.emit(b"\xB0\x03\xE6\x61")  # Gate 2 = 1
            a.emit(b"\xB0\xB9\xE6\x43")  # Ch2, RW=3, Mode 4, BCD=1
            a.emit(b"\xB0\x05\xE6\x42\xB0\x00\xE6\x42")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)  # -0.5 ms
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\xB0\x80\xE6\x43")  # Latch Ch2
            a.emit(b"\xE4\x42\xE4\x42")  # AL = CountHi
            a.emit(b"\x3C\x90")
            a.jb("bcd_m4_bad")
            a.emit(b"\x3C\x99")
            a.ja("bcd_m4_bad")
            a.jmp_label("bcd_m4_ok")
            a.label("bcd_m4_bad")
            a.mov_reg_imm64(RAX, 0xC0000D3A)
            a.jmp_label("epilog")
            a.label("bcd_m4_ok")

            # 6) Binary Mode 0 Gate-2 mid-count freeze & level-resume (must NOT reload 0x8000 on Gate 0->1!)
            a.emit(b"\xB0\x03\xE6\x61")  # Gate 2 = 1
            a.emit(b"\xB0\xB0\xE6\x43")  # Ch2, RW=3, Mode 0, Binary
            a.emit(b"\xB0\x00\xE6\x42\xB0\x80\xE6\x42")  # Reload = 0x8000
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3008)  # -5.0 ms (~5,966 ticks -> ~0x68B2 < 0x7000)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\xB0\x02\xE6\x61")  # Gate 2 = 0 -> freezes mid-count
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3010)  # -3.0 ms while frozen
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\xB0\x03\xE6\x61")  # Gate 2 = 1 -> level-resumes from FrozenCount (< 0x7000)
            a.emit(b"\xB0\x80\xE6\x43")  # Latch Ch2 immediately
            a.emit(b"\xE4\x42\xE4\x42")  # AL = CountHi
            a.emit(b"\x3C\x70")
            a.jb("gate_resume_ok")
            a.mov_reg_imm64(RAX, 0xC0000D3B)
            a.jmp_label("epilog")
            a.label("gate_resume_ok")

            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        with tempfile.TemporaryDirectory(prefix="kevlar_r10_pit_bcd_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(summary["driver_entry_status"], "0x0", f"DriverEntry failed: {summary}")
            self.assertEqual(summary["seh_count"], 0)
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_pefile_long_300char_import_names_no_fastfail(self) -> None:
        """Verify PEFile::ParseImport/ResolveImport and UnicornEmu::BuildSentinelIat handle >256-byte DLL, symbol, and ordinal imports plus ImportDir.Size bounds cleanly without strcpy_s/sprintf_s __fastfail or OOB crash."""
        def build_ret0(a: Asm64, _iat: dict[str, int]) -> int:
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        raw = bytearray(build_synthetic_sys(["KeGetCurrentIrql"], build_ret0))
        rdata_fo = 0x1400
        long_dll = (b"kevlar_missing_" + b"d" * 270 + b".dll\x00")
        long_sym = (b"\x00\x00" + b"S" * 300 + b"\x00")
        imp_tbl_off, dll_off, sym_off, ilt2_off, iat2_off = 0x500, 0x600, 0x760, 0x900, 0x930
        raw[rdata_fo + dll_off : rdata_fo + dll_off + len(long_dll)] = long_dll
        raw[rdata_fo + sym_off : rdata_fo + sym_off + len(long_sym)] = long_sym
        # Thunk 0: 300-char named import; Thunk 1: ordinal import #7 on 290-char DLL (previously crashed sprintf_s(OrdinalName[64]))
        struct.pack_into("<QQQ", raw, rdata_fo + ilt2_off, 0x2000 + sym_off, 0x8000000000000007, 0)
        struct.pack_into("<QQQ", raw, rdata_fo + iat2_off, 0x2000 + sym_off, 0x8000000000000007, 0)
        # Copy descriptor 0 (ntoskrnl.exe), add descriptor 1 (290-char DLL), and place garbage at descriptor 2 while bounding ImportDir.Size = 40
        raw[rdata_fo + imp_tbl_off : rdata_fo + imp_tbl_off + 20] = raw[rdata_fo : rdata_fo + 20]
        struct.pack_into("<IIIII", raw, rdata_fo + imp_tbl_off + 20, 0x2000 + ilt2_off, 0, 0, 0x2000 + dll_off, 0x2000 + iat2_off)
        struct.pack_into("<IIIII", raw, rdata_fo + imp_tbl_off + 40, 0x6E6B736F, 0, 0, 0x6E6B736F, 0x6E6B736F)
        struct.pack_into("<II", raw, 0x80 + 24 + 112 + 8, 0x2000 + imp_tbl_off, 40)

        with tempfile.TemporaryDirectory(prefix="kevlar_r10_long_imp_") as td:
            cp, summary = self.run_kevlar(Path(td), bytes(raw))
            self.assertEqual(cp.returncode, 0)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(summary["driver_entry_status"], "0x0")


if __name__ == "__main__":
    unittest.main()
