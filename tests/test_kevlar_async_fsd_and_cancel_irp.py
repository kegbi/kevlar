#!/usr/bin/env python3
"""Regression tests for KEVLAR IoBuildAsynchronousFsdRequest lifecycle, NT_ERROR output buffer preservation, IoSetCompletionRoutineEx, system device attachment, and IoCancelIrp."""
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarAsyncFsdAndCancelIrp(KevlarTestBase):
    def test_async_fsd_lifecycle_nt_error_preserve_completion_ex_sysdev_attach_and_cancel_irp(self) -> None:
        """Verify idempotent IoGetDeviceObjectPointer + IoAttachDevice on \\Device\\Null, IofCompleteRequest preserving OutputBuffer on NT_ERROR, IoBuildAsynchronousFsdRequest + IoSetCompletionRoutineEx, and IoCancelIrp + IoReleaseCancelSpinLock."""
        imports = [
            "RtlInitUnicodeString",
            "IoGetDeviceObjectPointer",
            "IoCreateDevice",
            "IoAttachDevice",
            "IoDetachDevice",
            "IoDeleteDevice",
            "ObfDereferenceObject",
            "KeInitializeEvent",
            "IoBuildDeviceIoControlRequest",
            "IoBuildAsynchronousFsdRequest",
            "IoSetCompletionRoutineEx",
            "IoAllocateIrp",
            "IoFreeIrp",
            "IoFreeMdl",
            "IofCallDriver",
            "IofCompleteRequest",
            "IoCancelIrp",
            "IoReleaseCancelSpinLock",
            "KeGetCurrentIrql",
        ]

        data_init = bytearray(0x400)
        _put_wstr(data_init, 0x000, "\\Device\\Null")
        struct.pack_into("<Q", data_init, 0x0D0, 0xDEADBEEFCAFEBABE)
        struct.pack_into("<Q", data_init, 0x120, 0x123456789ABCDEF0)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x58)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            a.lea_reg_label(RAX, "target_dispatch")
            a.emit(b"\x49\x89\x84\x24\x88\x00\x00\x00")  # MajorFunction[3]
            a.emit(b"\x49\x89\x84\x24\x90\x00\x00\x00")  # MajorFunction[4]
            a.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")  # MajorFunction[0xE]

            # Part A: Idempotent IoGetDeviceObjectPointer(L"\\Device\\Null") + IoAttachDevice(FilterDev, L"\\Device\\Null")
            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 0x1F01FF)
            a.lea_reg_rva(R8, 0x3050)
            a.lea_reg_rva(R9, 0x3058)
            a.call_iat(iat["IoGetDeviceObjectPointer"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 0x1F01FF)
            a.lea_reg_rva(R8, 0x3060)
            a.lea_reg_rva(R9, 0x3068)
            a.call_iat(iat["IoGetDeviceObjectPointer"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3058)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3068)
            a.cmp_rax_reg(RCX)
            a.jz("sysdev_idempotent_ok")
            a.mov_reg_imm64(RAX, 0xC0000F30)
            a.jmp_label("epilog")
            a.label("sysdev_idempotent_ok")

            for out_rva, flag_bit in ((0x3080, 0x04), (0x3090, 0x04), (0x3098, 0x10)):
                a.mov_reg_reg(RCX, R12)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.mov_reg_imm64(R9, 0x22)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, out_rva)
                a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat["IoCreateDevice"])
                a.fail_if_nonzero_eax(3, "epilog")
                a.mov_rax_rva64(out_rva)
                a.emit(b"\x83\x48\x30" + bytes([flag_bit]))
                a.emit(b"\x81\x60\x30\x7F\xFF\xFF\xFF")

            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3040)
            a.lea_reg_rva(R8, 0x3088)
            a.call_iat(iat["IoAttachDevice"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3088)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3058)
            a.cmp_rax_reg(RCX)
            a.jz("attach_null_lower_ok")
            a.mov_reg_imm64(RAX, 0xC0000F31)
            a.jmp_label("epilog")
            a.label("attach_null_lower_ok")

            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 0x1F01FF)
            a.lea_reg_rva(R8, 0x3070)
            a.lea_reg_rva(R9, 0x3078)
            a.call_iat(iat["IoGetDeviceObjectPointer"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3078)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3080)
            a.cmp_rax_reg(RCX)
            a.jz("attach_null_top_ok")
            a.mov_reg_imm64(RAX, 0xC0000F32)
            a.jmp_label("epilog")
            a.label("attach_null_top_ok")

            a.mov_rax_rva64(0x3088)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDetachDevice"])

            # Part B: NT_ERROR (STATUS_BUFFER_TOO_SMALL = 0xC0000023, Info=8) MUST NOT overwrite CallerOutBuf!
            a.lea_reg_rva(RCX, 0x30A0)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.mov_reg_imm64(RCX, 0x00222044)
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x30D0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x30A0)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x30C0)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["IoBuildDeviceIoControlRequest"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RDX, RAX)
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IofCallDriver"])
            a.cmp_eax_imm32(0xC0000023)
            a.jz("nterr_status_ok")
            a.mov_reg_imm64(RAX, 0xC0000F33)
            a.jmp_label("epilog")
            a.label("nterr_status_ok")

            a.mov_rax_rva64(0x30D0)
            a.mov_reg_imm64(RCX, 0xDEADBEEFCAFEBABE)
            a.cmp_rax_reg(RCX)
            a.jz("nterr_outbuf_preserved")
            a.mov_reg_imm64(RAX, 0xC0000F34)
            a.jmp_label("epilog")
            a.label("nterr_outbuf_preserved")

            # Part C1: IoBuildAsynchronousFsdRequest(IRP_MJ_READ, DO_BUFFERED_IO) + IoSetCompletionRoutineEx(FilterDev, ...)
            a.mov_reg_imm64(RCX, 0x03)
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, 0x30F0)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x30F8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["IoBuildAsynchronousFsdRequest"])
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.lea_reg_label(R8, "async_comp_ex")
            a.mov_reg_imm64(R9, 0x77)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoSetCompletionRoutineEx"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["IofCallDriver"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_rax_rva64(0x3100)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3080)
            a.cmp_rax_reg(RCX)
            a.jz("comp_ex_dev_ok")
            a.mov_reg_imm64(RAX, 0xC0000F35)
            a.jmp_label("epilog")
            a.label("comp_ex_dev_ok")

            a.mov_rax_rva64(0x30F0)
            a.mov_reg_imm64(RCX, 0x5566778899AABBCC)
            a.cmp_rax_reg(RCX)
            a.jz("async_read_copied_ok")
            a.mov_reg_imm64(RAX, 0xC0000F36)
            a.jmp_label("epilog")
            a.label("async_read_copied_ok")

            # Part C2: IoBuildAsynchronousFsdRequest(IRP_MJ_WRITE, DO_DIRECT_IO) -> caller IoFreeMdl + IoFreeIrp without double-free!
            a.mov_reg_imm64(RCX, 0x04)
            a.mov_rax_rva64(0x3098)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, 0x3120)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x30F8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3110)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["IoBuildAsynchronousFsdRequest"])
            a.fail_if_zero(10, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_rax_rva64(0x3098)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["IofCallDriver"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.emit(b"\x49\x8B\x4D\x08")  # mov rcx, [r13+0x08] (Irp->MdlAddress)
            a.emit(b"\x48\x85\xC9")
            a.jnz("async_mdl_retained_ok")
            a.mov_reg_imm64(RAX, 0xC0000F37)
            a.jmp_label("epilog")
            a.label("async_mdl_retained_ok")
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoFreeIrp"])

            # Part D: Pending IRP + CancelRoutine + IoCancelIrp + IoReleaseCancelSpinLock!
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoAllocateIrp"])
            a.fail_if_zero(12, "epilog")
            a.mov_reg_reg(R14, RAX)

            a.emit(b"\x49\x8B\x86\xB8\x00\x00\x00")
            a.emit(b"\x48\x83\xE8\x48")
            a.emit(b"\xC6\x00\x0E")
            a.emit(b"\xC7\x40\x18\x99\x20\x22\x00")

            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R14)
            a.call_iat(iat["IofCallDriver"])
            a.cmp_eax_imm32(0x00000103)
            a.jz("pending_returned_ok")
            a.mov_reg_imm64(RAX, 0xC0000F38)
            a.jmp_label("epilog")
            a.label("pending_returned_ok")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoCancelIrp"])
            a.cmp_eax_imm32(1)
            a.jz("first_cancel_true")
            a.mov_reg_imm64(RAX, 0xC0000F39)
            a.jmp_label("epilog")
            a.label("first_cancel_true")

            a.mov_rax_rva64(0x3130)
            a.cmp_eax_imm32(1)
            a.jz("cancel_cb_verified")
            a.mov_reg_imm64(RAX, 0xC0000F3A)
            a.jmp_label("epilog")
            a.label("cancel_cb_verified")

            a.emit(b"\x41\x8B\x46\x30")
            a.cmp_eax_imm32(0xC0000120)
            a.jz("cancelled_status_ok")
            a.mov_reg_imm64(RAX, 0xC0000F3B)
            a.jmp_label("epilog")
            a.label("cancelled_status_ok")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoCancelIrp"])
            a.test_al_al()
            a.jz("second_cancel_false")
            a.mov_reg_imm64(RAX, 0xC0000F3C)
            a.jmp_label("epilog")
            a.label("second_cancel_false")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoFreeIrp"])

            for fo_rva in (0x3050, 0x3060, 0x3070):
                a.mov_rax_rva64(fo_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ObfDereferenceObject"])
            for dev_rva in (0x3080, 0x3090, 0x3098):
                a.mov_rax_rva64(dev_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["IoDeleteDevice"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("target_dispatch")
            a.sub_rsp(0x28)
            a.emit(b"\x4C\x8B\x82\xB8\x00\x00\x00")
            a.emit(b"\x41\x0F\xB6\x00")
            a.cmp_eax_imm32(0x03)
            a.jz("disp_read")
            a.cmp_eax_imm32(0x04)
            a.jz("disp_write")
            a.emit(b"\x41\x8B\x40\x18")
            a.cmp_eax_imm32(0x00222099)
            a.jz("disp_pending_cancel")

            a.emit(b"\x48\x8B\x4A\x18")
            a.mov_reg_imm64(RAX, 0x9999999999999999)
            a.emit(b"\x48\x89\x01")
            a.emit(b"\xC7\x42\x30\x23\x00\x00\xC0")
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.mov_reg_imm64(RAX, 0xC0000023)
            a.add_rsp(0x28)
            a.ret()

            a.label("disp_read")
            a.emit(b"\x48\x8B\x4A\x18")
            a.mov_reg_imm64(RAX, 0x5566778899AABBCC)
            a.emit(b"\x48\x89\x01")
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("disp_write")
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("disp_pending_cancel")
            a.emit(b"\x41\x80\x48\x03\x01")
            a.lea_reg_label(RAX, "my_cancel_routine")
            a.emit(b"\x48\x87\x42\x68")
            a.emit(b"\xC7\x42\x30\x03\x01\x00\x00")
            a.mov_reg_imm64(RAX, 0x00000103)
            a.add_rsp(0x28)
            a.ret()

            a.label("async_comp_ex")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3100)
            a.mov_reg_reg(RCX, RDX)
            a.call_iat(iat["IoFreeIrp"])
            a.mov_reg_imm64(RAX, 0xC0000016)
            a.add_rsp(0x28)
            a.ret()

            a.label("my_cancel_routine")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jnz("cancel_bad")
            a.emit(b"\x80\x7B\x44\x01")
            a.jnz("cancel_bad")
            a.emit(b"\x48\x83\x7B\x68\x00")
            a.jnz("cancel_bad")

            a.emit(b"\x0F\xB6\x4B\x45")
            a.call_iat(iat["IoReleaseCancelSpinLock"])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.test_al_al()
            a.jnz("cancel_bad")

            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3130)
            a.label("cancel_bad")
            a.emit(b"\xC7\x43\x30\x20\x01\x00\xC0")
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
