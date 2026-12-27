#!/usr/bin/env python3
"""End-to-end SEH, worker-thread, hermetic VReg/VFS, callout, and string tests for KEVLAR."""
from __future__ import annotations

import json
import struct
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRuntimeAndIsolation(KevlarTestBase):
    def test_seh_call_null_and_probe_for_read_violation(self) -> None:
        imports = ["__C_specific_handler", "ProbeForRead"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x28)
            a.label("prolog_end")

            a.label("try1_begin")
            a.xor_reg_reg(RAX)
            a.call_rax()
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("fn_epilog")
            a.label("try1_end")

            a.label("except1_target")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("try2_begin")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("fn_epilog")

            a.label("try2_begin")
            a.mov_reg_imm64(RCX, 0xFFFFF80000000000)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 8)
            a.call_iat(iat["ProbeForRead"])
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("fn_epilog")
            a.label("try2_end")

            a.label("except2_target")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("all_good")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("fn_epilog")

            a.label("all_good")
            a.xor_reg_reg(RAX)
            a.label("fn_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = bytearray()
            unw += struct.pack("<BBBBBBH", 0x09, prolog_sz, 1, 0, prolog_sz, 0x42, 0)
            unw += struct.pack("<II", a.labels["csh_thunk"], 2)
            unw += struct.pack("<IIII", a.labels["try1_begin"], a.labels["try1_end"], 1, a.labels["except1_target"])
            unw += struct.pack("<IIII", a.labels["try2_begin"], a.labels["try2_end"], 1, a.labels["except2_target"])
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertGreaterEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))

    def test_worker_thread_kpcr_cross_engine_pool_and_clean_wait(self) -> None:
        imports = [
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwClose",
            "KeGetCurrentThread",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x100)
            a.mov_reg_imm64(R8, 0x6B725754)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.mov_rva64_rax(0x3010)

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3008)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, R9)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3008)
            a.mov_reg_imm64(RCX, 0xFFFF800000000000)
            a.cmp_rax_reg(RCX)
            a.jae("throbj_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("throbj_ok")

            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.emit(b"\x48\x8B\x03")
            a.mov_reg_imm64(RCX, 0x55AA778899BBCCDD)
            a.cmp_rax_reg(RCX)
            a.jz("sig_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("sig_ok")

            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_fn")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x65\x48\x8B\x04\x25\x88\x01\x00\x00")
            a.cmp_rax_reg(RBX)
            a.jnz("worker_bad")
            a.emit(b"\x65\x48\x8B\x04\x25\x38\x00\x00\x00")
            a.test_rax_rax()
            a.jz("worker_bad")

            a.mov_rax_rva64(0x3010)
            a.mov_reg_imm64(RCX, 0x55AA778899BBCCDD)
            a.emit(b"\x48\x89\x08")

            a.label("worker_bad")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            t0 = time.monotonic()
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            elapsed = time.monotonic() - t0
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertLess(elapsed, 10.0, "PsTerminateSystemThread should exit cleanly without thread-wait hang")

    def test_hermetic_vreg_and_vfs_dispositions(self) -> None:
        import winreg

        imports = [
            "RtlWriteRegistryValue",
            "RtlQueryRegistryValues",
            "RtlInitUnicodeString",
            "ZwOpenKey",
            "ZwDeleteValueKey",
            "ZwQueryValueKey",
            "ZwClose",
            "ZwCreateFile",
        ]
        data = bytearray(0x600)
        reg_path = "\\Registry\\Machine\\Software\\KevlarHermeticSuite\x00".encode("utf-16le")
        val_name = "MagicDword\x00".encode("utf-16le")
        vfs_path = "\\??\\C:\\ProgramData\\kevlar_extensionless_blob\x00".encode("utf-16le")
        data[0x000 : len(reg_path)] = reg_path
        data[0x080 : 0x080 + len(val_name)] = val_name
        data[0x100 : 0x100 + len(vfs_path)] = vfs_path
        struct.pack_into("<I", data, 0x180, 0xA55A1234)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x78)

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3000)
            a.lea_reg_rva(R8, 0x3080)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["RtlWriteRegistryValue"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_reg_imm64(RAX, 0x24)
            a.mov_rva64_rax(0x3208)
            a.lea_reg_rva(RAX, 0x3080)
            a.mov_rva64_rax(0x3210)
            a.lea_reg_rva(RAX, 0x3188)
            a.mov_rva64_rax(0x3218)

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3000)
            a.lea_reg_rva(R8, 0x3200)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["RtlQueryRegistryValues"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3188)
            a.cmp_eax_imm32(0xA55A1234)
            a.jz("q_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("q_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3310)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3320)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3330)
            a.mov_reg_imm64(RAX, 0x240)
            a.mov_rva64_rax(0x3338)

            a.lea_reg_rva(RCX, 0x3360)
            a.mov_reg_imm64(RDX, 0x2001F)
            a.lea_reg_rva(R8, 0x3320)
            a.call_iat(iat["ZwOpenKey"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3310)
            a.call_iat(iat["ZwDeleteValueKey"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3310)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3400)
            a.mov_reg_imm64(RAX, 64)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            a.cmp_eax_imm32(0xC0000034)
            a.jz("del_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("del_ok")

            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, 0x3480)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3490)
            a.lea_reg_rva(RAX, 0x3480)
            a.mov_rva64_rax(0x34A0)
            a.mov_reg_imm64(RAX, 0x40)
            a.mov_rva64_rax(0x34A8)

            def emit_create_file(disp_val: int) -> None:
                a.lea_reg_rva(RCX, 0x34E0)
                a.mov_reg_imm64(RDX, 0xC0100080)
                a.lea_reg_rva(R8, 0x3490)
                a.lea_reg_rva(R9, 0x34F0)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, 0x80)
                a.mov_rsp_off_reg(0x28, RAX)
                a.mov_reg_imm64(RAX, 7)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, disp_val)
                a.mov_rsp_off_reg(0x38, RAX)
                a.mov_reg_imm64(RAX, 0x20)
                a.mov_rsp_off_reg(0x40, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x48, RAX)
                a.mov_rsp_off_reg(0x50, RAX)
                a.call_iat(iat["ZwCreateFile"])

            emit_create_file(2)
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x34E0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            emit_create_file(2)
            a.cmp_eax_imm32(0xC0000035)
            a.jz("coll_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("coll_ok")

            emit_create_file(0)
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x34E0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x78)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            with self.assertRaises(FileNotFoundError):
                winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\KevlarHermeticSuite", 0, winreg.KEY_READ)

    def test_rtl_unicode_format_fsrtl_wildcard_and_stack_unwind(self) -> None:
        imports = [
            "RtlInitUnicodeString",
            "_snwprintf",
            "FsRtlIsNameInExpression",
            "RtlCaptureContext",
            "RtlLookupFunctionEntry",
        ]
        data = bytearray(0x800)
        lit = "DrvMod.sys\x00".encode("utf-16le")
        pat_hit = "*.SYS\x00".encode("utf-16le")
        pat_miss = "*.DLL\x00".encode("utf-16le")
        fmt_str = "%ls|%wZ|%llx\x00".encode("utf-16le")
        exp_str = "DrvMod.sys|DrvMod.sys|123456789abcdef0\x00".encode("utf-16le")
        data[0x000 : len(lit)] = lit
        data[0x040 : 0x040 + len(pat_hit)] = pat_hit
        data[0x080 : 0x080 + len(pat_miss)] = pat_miss
        data[0x0C0 : 0x0C0 + len(fmt_str)] = fmt_str
        data[0x100 : 0x100 + len(exp_str)] = exp_str

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x48)
            a.label("prolog_end")

            a.lea_reg_rva(RCX, 0x3180)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_rax_rva64(0x3188)
            a.emit(b"\x0F\xB7\x00")
            a.cmp_eax_imm32(0x0044)
            a.jz("us_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("us_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 64)
            a.lea_reg_rva(R8, 0x30C0)
            a.lea_reg_rva(R9, 0x3000)
            a.lea_reg_rva(RAX, 0x3180)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x123456789ABCDEF0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["_snwprintf"])
            a.cmp_eax_imm32(38)
            a.jz("fmt_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("fmt_len_ok")

            a.mov_rax_rva64(0x3200)
            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x48\x8B\x09")
            a.cmp_rax_reg(RCX)
            a.jz("fmt_cmp_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("fmt_cmp_ok")

            a.lea_reg_rva(RCX, 0x3190)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x31A0)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.lea_reg_rva(RCX, 0x3190)
            a.lea_reg_rva(RDX, 0x3180)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FsRtlIsNameInExpression"])
            a.test_al_al()
            a.jnz("wild_hit_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("wild_hit_ok")

            a.lea_reg_rva(RCX, 0x31A0)
            a.lea_reg_rva(RDX, 0x3180)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FsRtlIsNameInExpression"])
            a.test_al_al()
            a.jz("wild_miss_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("wild_miss_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["RtlCaptureContext"])
            a.mov_rax_rva64(0x3300 + 0x98)
            a.fail_if_zero(6, "epilog")
            a.mov_rax_rva64(0x3300 + 0xF8)
            a.fail_if_zero(7, "epilog")

            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x31B0)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.fail_if_zero(8, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.ret()
            a.label("fn_end")
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = struct.pack("<BBBBBBH", 0x01, prolog_sz, 1, 0, prolog_sz, 0x82, 0)
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_callout_processor_change_and_named_driver_lookup(self) -> None:
        imports = [
            "KeExpandKernelStackAndCalloutEx",
            "KeRegisterProcessorChangeCallback",
            "KeDeregisterProcessorChangeCallback",
            "RtlInitUnicodeString",
            "ObReferenceObjectByName",
        ]
        data = bytearray(0x200)
        pci_str = "\\driver\\pci\x00".encode("utf-16le")
        data[0x00 : len(pci_str)] = pci_str

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)

            # 1. KeExpandKernelStackAndCalloutEx(callout_fn, &0x3100, 0x12000, TRUE, NULL)
            a.lea_reg_label(RCX, "callout_fn")
            a.lea_reg_rva(RDX, 0x3100)
            a.mov_reg_imm64(R8, 0x12000)
            a.mov_reg_imm64(R9, 1)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeExpandKernelStackAndCalloutEx"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3100)
            a.cmp_eax_imm32(0x778899AA)
            a.jz("callout_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("callout_ok")

            # 2. KeRegisterProcessorChangeCallback(proc_cb, &0x3108, KE_PROCESSOR_CHANGE_ADD_EXISTING=1)
            a.lea_reg_label(RCX, "proc_cb")
            a.lea_reg_rva(RDX, 0x3108)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["KeRegisterProcessorChangeCallback"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_rax_rva64(0x3108)
            a.fail_if_zero(4, "epilog")

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["KeDeregisterProcessorChangeCallback"])

            # 3. ObReferenceObjectByName(&PciUs, 0x40, NULL, 0, NULL, 0, NULL, &DrvObj[0x3118])
            a.lea_reg_rva(RCX, 0x3120)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.lea_reg_rva(RCX, 0x3120)
            a.mov_reg_imm64(RDX, 0x40)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.lea_reg_rva(RAX, 0x3118)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["ObReferenceObjectByName"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3118)
            a.fail_if_zero(6, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("callout_fn")
            a.mov_reg_imm64(RAX, 0x778899AA)
            a.emit(b"\x48\x89\x01")  # mov [rcx], rax
            a.ret()

            a.label("proc_cb")
            a.emit(b"\x48\xFF\x01")  # inc qword ptr [rcx]
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_negative_control_error_status_and_unhandled_null_call(self) -> None:
        def build_err_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.mov_reg_imm64(RAX, 0xC0000225)
            a.ret()
            return 0x1000

        err_sys = build_synthetic_sys(["ExAllocatePoolWithTag"], build_err_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), err_sys)
            self.assertEqual(int(summary["driver_entry_status"], 16) & 0xFFFFFFFF, 0xC0000225, json.dumps(summary, indent=2))

        def build_null_fault_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.xor_reg_reg(RAX)
            a.call_rax()
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        fault_sys = build_synthetic_sys(["ExAllocatePoolWithTag"], build_null_fault_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), fault_sys)
            self.assertFalse(summary["driver_entry_completed"], json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
