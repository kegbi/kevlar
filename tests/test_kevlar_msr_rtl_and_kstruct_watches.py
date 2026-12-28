#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for Intel LBR MSRs (0x1C8/0x1C9),
native kernel RtlRandom/RtlRandomEx LCG parity, and dynamic named-object
tracking in --profile-kstruct."""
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
        RSI,
        RDI,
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

DATA_RVA = 0x3000


def _lcg_step(seed: int) -> int:
    return (0x7FFFFFED * (seed & 0xFFFFFFFF) + 0x7FFFFFC3) % 0x7FFFFFFF


def _mov_rsp_off_imm32(a: Asm64, disp: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rsp_off_reg(disp, RAX)


def _mov_reg_rva64(a: Asm64, dst: int, rva: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0)
    disp = rva - (a.rva + 7)
    a.emit(bytes([rex, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))


def _mov_eax_rva32(a: Asm64, rva: int) -> None:
    a.emit(b"\x8B\x05" + struct.pack("<i", rva - (a.rva + 6)))


def _mov_rva32_eax(a: Asm64, rva: int) -> None:
    a.emit(b"\x89\x05" + struct.pack("<i", rva - (a.rva + 6)))


def _rdmsr_to_rax(a: Asm64, msr: int) -> None:
    a.mov_reg_imm64(RCX, msr)
    a.emit(b"\x0F\x32")  # rdmsr -> EDX:EAX
    a.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")  # shl rdx, 32; or rax, rdx


def _wrmsr_imm64(a: Asm64, msr: int, val: int) -> None:
    a.mov_reg_imm64(RCX, msr)
    a.mov_reg_imm64(RAX, val & 0xFFFFFFFF)
    a.mov_reg_imm64(RDX, (val >> 32) & 0xFFFFFFFF)
    a.emit(b"\x0F\x30")  # wrmsr


def _fail_if_ne_reg(a: Asm64, expected_reg: int, step: int, epilog: str) -> None:
    ok = f"_ok_eq_{step}_{len(a.buf)}"
    a.cmp_rax_reg(expected_reg)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str) -> None:
    ok = f"_ok_imm_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarMsrRtlAndKstructWatches(KevlarTestBase):
    def test_lbr_tos_msr_intel_rw_per_thread_and_amd_gp(self) -> None:
        # 1) Intel mode: 0x1C8 and 0x1C9 are readable/writable and isolated per engine.
        imports_intel = [
            "PsCreateSystemThread",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "ZwClose",
        ]
        # data layout: +0x00 thread handle, +0x10 KEVENT (0x20 B), +0x40 worker status
        data_intel = bytearray(0x100)

        def build_intel_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            # Main engine: initial 0x1C9 == 0, write 0x17, read back 0x17.
            _rdmsr_to_rax(a, 0x1C9)
            a.xor_reg_reg(RBX)
            _fail_if_ne_reg(a, RBX, 1, "epilog")
            _wrmsr_imm64(a, 0x1C9, 0x17)
            _rdmsr_to_rax(a, 0x1C9)
            a.mov_reg_imm64(RBX, 0x17)
            _fail_if_ne_reg(a, RBX, 2, "epilog")

            # Main engine: initial 0x1C8 == 0, write 0x3, read back 0x3.
            _rdmsr_to_rax(a, 0x1C8)
            a.xor_reg_reg(RBX)
            _fail_if_ne_reg(a, RBX, 3, "epilog")
            _wrmsr_imm64(a, 0x1C8, 0x3)
            _rdmsr_to_rax(a, 0x1C8)
            a.mov_reg_imm64(RBX, 0x3)
            _fail_if_ne_reg(a, RBX, 4, "epilog")

            # Initialize done event (NotificationEvent=0, InitialState=0).
            a.lea_reg_rva(RCX, d + 0x10)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            # Spawn worker passing event pointer in StartContext.
            a.lea_reg_rva(RCX, d + 0x00)
            a.mov_reg_imm64(RDX, 0x001F03FF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm32(a, 0x20, 0)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, d + 0x10)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(5, "epilog")

            # Wait for worker completion.
            a.lea_reg_rva(RCX, d + 0x10)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm32(a, 0x20, 0)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Close thread handle.
            a.mov_rax_rva64(d + 0x00)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Worker must have seen 0x1C9 == 0 (per-engine isolation).
            a.mov_rax_rva64(d + 0x40)
            a.xor_reg_reg(RBX)
            _fail_if_ne_reg(a, RBX, 6, "epilog")

            # Main engine still sees 0x1C9 == 0x17 and 0x1C8 == 0x3.
            _rdmsr_to_rax(a, 0x1C9)
            a.mov_reg_imm64(RBX, 0x17)
            _fail_if_ne_reg(a, RBX, 7, "epilog")
            _rdmsr_to_rax(a, 0x1C8)
            a.mov_reg_imm64(RBX, 0x3)
            _fail_if_ne_reg(a, RBX, 8, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker thread: read 0x1C9 (must be 0 on a fresh engine), store at +0x40, signal event.
            a.label("worker_fn")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)  # event ptr
            _rdmsr_to_rax(a, 0x1C9)
            a.mov_rva64_rax(d + 0x40)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        intel_sys = build_synthetic_sys(imports_intel, build_intel_code, data_blob=bytes(data_intel))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), intel_sys, extra_args=["--intel"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

        # 2) AMD profile: RDMSR(0x1C9) and RDMSR(0x1C8) raise #GP (STATUS_PRIVILEGED_INSTRUCTION = 0xC0000096).
        imports_amd = ["__C_specific_handler"]

        def build_amd_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.label("prolog_end")

            a.label("try_1c9_begin")
            a.mov_reg_imm64(RCX, 0x1C9)
            a.emit(b"\x0F\x32")  # rdmsr -> #GP on AMD
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("try_1c9_end")
            a.label("except_1c9")
            _fail_if_ne_imm32(a, 0xC0000096, 0x12, "epilog")

            a.label("try_1c8_begin")
            a.mov_reg_imm64(RCX, 0x1C8)
            a.emit(b"\x0F\x32")  # rdmsr -> #GP on AMD
            a.mov_reg_imm64(RAX, 0xC0000F13)
            a.jmp_label("epilog")
            a.label("try_1c8_end")
            a.label("except_1c8")
            _fail_if_ne_imm32(a, 0xC0000096, 0x14, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_amd_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = bytearray()
            unw += struct.pack("<BBBB", 0x09, prolog_sz, 3, 0)
            unw += struct.pack("<BBBBBBH", prolog_sz, 0x62, 3, 0xC0, 1, 0x30, 0)
            unw += struct.pack("<II", a.labels["csh_thunk"], 2)
            unw += struct.pack("<IIII", a.labels["try_1c9_begin"], a.labels["try_1c9_end"], 1, a.labels["except_1c9"])
            unw += struct.pack("<IIII", a.labels["try_1c8_begin"], a.labels["try_1c8_end"], 1, a.labels["except_1c8"])
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        amd_sys = build_synthetic_sys(imports_amd, build_amd_code, unwind_builder=build_amd_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            amd_prof = Path(tmp) / "amd_profile.json"
            amd_prof.write_text(json.dumps({"profile_id": "amd_test", "cpu": {"vendor": "AuthenticAMD"}}), encoding="utf-8")
            _, summary = self.run_kevlar(Path(tmp), amd_sys, extra_args=["--profile", str(amd_prof)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))

    def test_rtl_random_ex_and_rtl_random_kernel_parity(self) -> None:
        imports = ["RtlRandomEx", "RtlRandom"]
        seed0 = 0x12345678
        exp1 = _lcg_step(seed0)
        exp2 = _lcg_step(exp1)
        data = bytearray(0x100)
        struct.pack_into("<I", data, 0x00, seed0)  # RtlRandomEx seed
        struct.pack_into("<I", data, 0x04, seed0)  # RtlRandom seed

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.push_reg(RBX)
            a.sub_rsp(0x30)

            # NULL checks
            a.xor_reg_reg(RCX)
            a.call_iat(iat["RtlRandomEx"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["RtlRandom"])
            a.fail_if_nonzero_eax(2, "epilog")

            # RtlRandomEx step 1
            a.lea_reg_rva(RCX, d + 0x00)
            a.call_iat(iat["RtlRandomEx"])
            _fail_if_ne_imm32(a, exp1, 3, "epilog")
            a.emit(b"\x89\xC3")  # mov ebx, eax
            _mov_eax_rva32(a, d + 0x00)
            _fail_if_ne_imm32(a, exp1, 4, "epilog")
            a.emit(b"\xA9" + struct.pack("<I", 0x80000000))  # test eax, 0x80000000
            a.jz("bit31_ok_1")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("bit31_ok_1")

            # RtlRandomEx step 2
            a.lea_reg_rva(RCX, d + 0x00)
            a.call_iat(iat["RtlRandomEx"])
            _fail_if_ne_imm32(a, exp2, 6, "epilog")
            _mov_eax_rva32(a, d + 0x00)
            _fail_if_ne_imm32(a, exp2, 7, "epilog")

            # RtlRandom step 1 matches kernel LCG and *seed == ret
            a.lea_reg_rva(RCX, d + 0x04)
            a.call_iat(iat["RtlRandom"])
            _fail_if_ne_imm32(a, exp1, 8, "epilog")
            _mov_eax_rva32(a, d + 0x04)
            _fail_if_ne_imm32(a, exp1, 9, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_profile_kstruct_tracks_dynamic_named_objects(self) -> None:
        imports = [
            "PsLoadedModuleList",
            "PsProcessType",
            "IoCreateDevice",
            "IoDeleteDevice",
            "PsCreateSystemThread",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "ZwClose",
        ]
        dev_name = "\\Device\\KstructWatchTest"
        dev_name_utf16 = dev_name.encode("utf-16-le")
        # data layout:
        # +0x00 UNICODE_STRING dev_name (16 B)
        # +0x10 dev_name UTF-16 buffer
        # +0x50 PDEVICE_OBJECT out
        # +0x58 HANDLE thread handle
        # +0x60 KEVENT (0x20 B)
        data = bytearray(0x100)
        struct.pack_into("<HH", data, 0x00, len(dev_name_utf16), len(dev_name_utf16) + 2)
        struct.pack_into("<Q", data, 0x08, 0)  # filled at runtime with DriverImageBase + DATA_RVA + 0x10
        data[0x10 : 0x10 + len(dev_name_utf16)] = dev_name_utf16

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            d = DATA_RVA
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # Touch static DRIVER_OBJECT (+0x10 Flags).
            a.emit(b"\x41\x8B\x44\x24\x10")  # mov eax, [r12+0x10]

            # Walk PsLoadedModuleList -> first KLDR_DATA_TABLE_ENTRY (ntoskrnl.exe) -> read DllBase (+0x30).
            _mov_reg_rva64(a, RAX, iat["PsLoadedModuleList"])
            a.emit(b"\x48\x8B\x00")        # mov rax, [rax] (Flink -> first entry)
            a.emit(b"\x48\x8B\x40\x30")    # mov rax, [rax+0x30] (DllBase)

            # Dereference PsProcessType -> read _OBJECT_TYPE.TotalNumberOfObjects (+0x2C).
            _mov_reg_rva64(a, RAX, iat["PsProcessType"])
            a.emit(b"\x48\x8B\x00")        # mov rax, [rax] (_OBJECT_TYPE*)
            a.emit(b"\x8B\x40\x2C")        # mov eax, [rax+0x2C]

            # Set dev_name.Buffer = &data[0x10] and call IoCreateDevice.
            a.lea_reg_rva(RAX, d + 0x10)
            a.mov_rva64_rax(d + 0x08)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, d + 0x00)
            a.mov_reg_imm64(R9, 0x22)
            _mov_rsp_off_imm32(a, 0x20, 0)
            _mov_rsp_off_imm32(a, 0x28, 0)
            a.lea_reg_rva(RAX, d + 0x50)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Read DeviceType (+0x48), write Flags (+0x30), then IoDeleteDevice.
            a.mov_rax_rva64(d + 0x50)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x8B\x43\x48")        # mov eax, [rbx+0x48]
            a.emit(b"\xC7\x43\x30\x80\x00\x00\x00")  # mov dword ptr [rbx+0x30], 0x80
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoDeleteDevice"])

            # Spawn worker thread that reads gs:[0x188] (ETHREAD) +0x74 (Tcb.MiscFlags).
            a.lea_reg_rva(RCX, d + 0x60)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, d + 0x58)
            a.mov_reg_imm64(RDX, 0x001F03FF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm32(a, 0x20, 0)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, d + 0x60)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_rva(RCX, d + 0x60)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm32(a, 0x20, 0)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.mov_rax_rva64(d + 0x58)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_fn")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)
            a.emit(b"\x65\x48\x8B\x04\x25\x88\x01\x00\x00")  # mov rax, gs:[0x188]
            a.emit(b"\x8B\x40\x74")  # mov eax, [rax+0x74] (Tcb.MiscFlags)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            kstruct_path = Path(tmp) / "kstruct.json"
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--profile-kstruct", str(kstruct_path)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertTrue(kstruct_path.is_file(), "kstruct.json was not written")
            ks = json.loads(kstruct_path.read_text(encoding="utf-8"))
            accesses = ks["accesses"]

            has_ldr = any(r["struct"] == "LdrEntry.ntoskrnl.exe" and r["offset_int"] == 0x30 and r["op"] == "read" for r in accesses)
            has_obj_type = any(r["struct"] == "NTOSKRNL.PsProcessType" and r["offset_int"] == 0x2C and r["op"] == "read" for r in accesses)
            has_dev_read = any(r["struct"] == "Device.\\Device\\KstructWatchTest" and r["offset_int"] == 0x48 and r["op"] == "read" for r in accesses)
            has_dev_write = any(r["struct"] == "Device.\\Device\\KstructWatchTest" and r["offset_int"] == 0x30 and r["op"] == "write" for r in accesses)
            has_worker_ethread = any(r["struct"].startswith("ETHREAD.") and r["offset_int"] == 0x74 and r["op"] == "read" for r in accesses)
            has_drv_obj = any(r["struct"] == "DRIVER_OBJECT" and r["offset_int"] == 0x10 and r["op"] == "read" for r in accesses)

            self.assertTrue(has_ldr, f"Missing LdrEntry.ntoskrnl.exe+0x30 read in {accesses}")
            self.assertTrue(has_obj_type, f"Missing NTOSKRNL.PsProcessType+0x2C read in {accesses}")
            self.assertTrue(has_dev_read, f"Missing Device read +0x48 in {accesses}")
            self.assertTrue(has_dev_write, f"Missing Device write +0x30 in {accesses}")
            self.assertTrue(has_worker_ethread, f"Missing worker ETHREAD.*+0x74 read in {accesses}")
            self.assertTrue(has_drv_obj, f"Missing static DRIVER_OBJECT+0x10 read in {accesses}")


if __name__ == "__main__":
    unittest.main()
