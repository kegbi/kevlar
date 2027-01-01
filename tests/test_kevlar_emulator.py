#!/usr/bin/env python3
"""End-to-end synthetic x64 .sys driver regression suite for KEVLAR."""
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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarEmulator(KevlarTestBase):
    def test_unified_clocks_rdtscp_msr_cpuid_and_pci_io(self) -> None:
        imports = ["KeDelayExecutionThread", "KeQueryPerformanceCounter"]
        data = bytearray(0x200)
        struct.pack_into("<q", data, 0x00, -500000)  # 50ms relative

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x30)

            a.mov_reg_imm64(RBX, 0xFFFFF78000000008)
            a.emit(b"\x4C\x8B\x23")
            a.mov_reg_imm64(RAX, 1_000_000_000)
            a.emit(b"\x49\x39\xC4")
            a.jae("s1_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("s1_ok")

            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x48\x09\xD0")
            a.mov_reg_reg(R13, RAX)

            a.lea_reg_rva(RCX, 0x3010)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.mov_reg_reg(R14, RAX)
            a.mov_rax_rva64(0x3010)
            a.mov_reg_imm64(RCX, 10_000_000)
            a.cmp_rax_reg(RCX)
            a.jz("s2_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("s2_ok")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.emit(b"\x48\x8B\x03\x4C\x39\xE0")
            a.ja("s4_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("s4_ok")

            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x48\x09\xD0\x4C\x39\xE8")
            a.ja("s5_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("s5_ok")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.emit(b"\x4C\x39\xF0")
            a.ja("s6_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("s6_ok")

            a.mov_reg_imm64(RCX, 0xDEADBEEF)
            a.emit(b"\x0F\x01\xF9\x81\xF9\xEF\xBE\xAD\xDE")
            a.jnz("s7_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("s7_ok")

            a.mov_reg_imm64(RCX, 0xE7)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.fail_if_zero(8, "epilog")

            a.mov_reg_imm64(RCX, 0xE8)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.fail_if_zero(9, "epilog")

            a.mov_reg_imm64(RAX, 1)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2\xF7\xC1\x00\x00\x00\x80")
            a.jz("s10_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("s10_ok")

            a.mov_reg_imm64(RAX, 0x40000000)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_reg_imm64(RDX, 0xCF8)
            a.mov_reg_imm64(RAX, 0x80000000)
            a.emit(b"\xEF")
            a.mov_reg_imm64(RDX, 0xCFC)
            a.emit(b"\xED")
            a.fail_if_zero(12, "epilog")
            a.cmp_eax_imm32(0xFFFFFFFF)
            a.jnz("s12_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label("s12_ok")

            a.mov_reg_imm64(RDX, 0x5658)
            a.xor_reg_reg(RAX)
            a.emit(b"\xED")
            a.cmp_eax_imm32(0xFFFFFFFF)
            a.jz("s13_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("s13_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            # Pin to Unicorn: Hyper-V WHP rejects 0xE7/0xE8 (IA32_MPERF/APERF) in MsrActionList (0xC0350006)
            # and passes them through as 0.
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, ["--backend", "unicorn"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            if summary.get("backend", {}).get("active") == "unicorn":
                self.assertGreater(summary["total_insns"], 0)
            self.assertEqual(summary["unimplemented_stubs"], [])

        def build_subleaf_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_reg_imm64(RCX, 1)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(0x13572468)
            a.jz("sub_ok")
            a.mov_reg_imm64(RAX, 0xC0000F21)
            a.jmp_label("done")
            a.label("sub_ok")
            a.xor_reg_reg(RAX)
            a.label("done")
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sub_sys = build_synthetic_sys(["ExAllocatePoolWithTag"], build_subleaf_code)
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            prof_path = tdir / "profile.json"
            prof_path.write_text(
                json.dumps(
                    {
                        "name": "subleaf_test",
                        "cpu_vendor": "GenuineIntel",
                        "hypervisor_present": False,
                        "cpuid_leaves": {
                            "0x7:0x0": [1, 0x2000, 0, 0],
                            "0x7:0x1": [0x13572468, 0x11, 0x22, 0x33],
                        },
                    }
                ),
                encoding="utf-8",
            )
            _, summary = self.run_kevlar(tdir, sub_sys, ["--profile", str(prof_path)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_lookaside_list_inline_alloc_and_free(self) -> None:
        imports = [
            "ExInitializeNPagedLookasideList",
            "ExpInterlockedPopEntrySList",
            "ExpInterlockedPushEntrySList",
            "ExDeleteNPagedLookasideList",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_reg(RBX, RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x546F7374)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ExInitializeNPagedLookasideList"])

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ExpInterlockedPopEntrySList"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.emit(b"\x48\x8B\x43\x30")
            a.fail_if_zero(2, "epilog")
            a.emit(b"\x8B\x4B\x24\x8B\x53\x2C\x44\x8B\x43\x28")
            a.call_rax()
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RAX, 0xCAFEBABE12345678)
            a.emit(b"\x49\x89\x44\x24\x10")

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ExpInterlockedPushEntrySList"])

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ExpInterlockedPopEntrySList"])
            a.cmp_rax_reg(R12)
            a.jz("s4_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("s4_ok")

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ExpInterlockedPushEntrySList"])

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ExDeleteNPagedLookasideList"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_mm_is_address_valid_canonical_and_unmapped(self) -> None:
        imports = ["MmIsAddressValid", "ExAllocatePoolWithTag", "ExFreePoolWithTag"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x20)

            a.lea_reg_rva(RCX, 0x1000)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jnz("m1_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("m1_ok")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x100)
            a.mov_reg_imm64(R8, 0x31747354)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jnz("m2_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("m2_ok")

            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.mov_reg_imm64(RCX, 0xFFFFF78000000000)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jnz("m3_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("m3_ok")

            for idx, bad_va in enumerate((0x0, 0xFFFFB99900000000, 0x0001000000000000), start=5):
                a.mov_reg_imm64(RCX, bad_va)
                a.call_iat(iat["MmIsAddressValid"])
                a.test_al_al()
                a.jz(f"m_{idx}_ok")
                a.mov_reg_imm64(RAX, 0xC0000F00 + idx)
                a.jmp_label("epilog")
                a.label(f"m_{idx}_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_mdl_byte_offset_and_direct_buffered_neither_ioctl_replay(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "IoAllocateMdl",
            "MmBuildMdlForNonPagedPool",
            "MmGetSystemAddressForMdlSafe",
            "IoFreeMdl",
            "RtlInitUnicodeString",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "IofCompleteRequest",
        ]
        data = bytearray(0x200)
        dev_str = "\\Device\\KevlarSynth\x00".encode("utf-16le")
        sym_str = "\\DosDevices\\KevlarSynth\x00".encode("utf-16le")
        data[0x00 : len(dev_str)] = dev_str
        data[0x40 : 0x40 + len(sym_str)] = sym_str

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R13, RCX)

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x4D646C54)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.emit(b"\x48\x89\x8B\x23\x01\x00\x00\x48\x8D\x8B\x23\x01\x00\x00")
            a.mov_reg_imm64(RDX, 0x40)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 16)
            a.call_iat(iat["MmGetSystemAddressForMdlSafe"])
            a.fail_if_zero(3, "epilog")

            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.cmp_rax_reg(RCX)
            a.jz("mdl_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("mdl_ok")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.lea_reg_rva(RCX, 0x3110)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3100)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3120)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.emit(b"\x49\x8B\x45\x08")
            a.fail_if_zero(6, "epilog")

            a.lea_reg_rva(RCX, 0x3110)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.lea_reg_label(RAX, "dispatch_create_close")
            a.emit(b"\x49\x89\x45\x70\x49\x89\x85\x80\x00\x00\x00")
            a.lea_reg_label(RAX, "dispatch_ioctl")
            a.emit(b"\x49\x89\x85\xE0\x00\x00\x00")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("dispatch_create_close")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00\x48\xC7\x41\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("dispatch_ioctl")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.emit(b"\x48\x8B\x83\xB8\x00\x00\x00\x8B\x48\x18")

            a.emit(b"\x81\xF9\x04\x20\x22\x00")
            a.jnz("not_early")
            a.xor_reg_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            a.label("not_early")

            a.emit(b"\x81\xF9\x02\x20\x22\x00")
            a.jnz("check_buffered")
            a.emit(b"\x48\x8B\x4B\x08\x48\x85\xC9")
            a.jnz("have_mdl")
            a.mov_reg_imm64(RAX, 0xC000000D)
            a.emit(b"\x89\x43\x30")
            a.jmp_label("complete_irp")
            a.label("have_mdl")
            a.mov_reg_imm64(RDX, 16)
            a.call_iat(iat["MmGetSystemAddressForMdlSafe"])
            a.emit(b"\xC7\x00\x44\x33\x22\x11\xC7\x43\x30\x00\x00\x00\x00\x48\xC7\x43\x38\x04\x00\x00\x00")
            a.xor_reg_reg(RAX)
            a.jmp_label("complete_irp")

            a.label("check_buffered")
            a.emit(b"\x81\xF9\x00\x20\x22\x00")
            a.jnz("other_method")
            a.emit(b"\x48\x8B\x43\x18\xC7\x00\x78\x56\x34\x12\xC7\x43\x30\x00\x00\x00\x00\x48\xC7\x43\x38\x04\x00\x00\x00")
            a.xor_reg_reg(RAX)
            a.jmp_label("complete_irp")

            a.label("other_method")
            a.emit(b"\xC7\x43\x30\x00\x00\x00\x00\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RAX)

            a.label("complete_irp")
            a.push_reg(RAX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x20)
            a.pop_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            replay_path = tdir / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "create"},
                            {"op": "ioctl", "ioctl": "0x222000", "in_hex": "01020304", "out_len": 8},
                            {"op": "ioctl", "ioctl": "0x222002", "in_hex": "AABBCCDD", "out_len": 8},
                            {"op": "ioctl", "ioctl": "0x222004", "in_hex": "00000000", "out_len": 4},
                            {"op": "close"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            t0 = time.monotonic()
            _, summary = self.run_kevlar(tdir, sys_bytes, ["--replay-ioctl", str(replay_path)])
            elapsed = time.monotonic() - t0
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertLess(elapsed, 10.0, "Early-return IRP handler should not stall 30s")
            irps = summary.get("ioctl_replay_results", [])
            self.assertEqual(len(irps), 5, json.dumps(irps, indent=2))
            for r in irps:
                self.assertFalse(r["timed_out"], json.dumps(r))
                self.assertEqual(int(r["status"], 16), 0, json.dumps(r))
            self.assertTrue(irps[1]["output_head_hex"].lower().startswith("78563412"), json.dumps(irps[1]))
            self.assertTrue(irps[2]["output_head_hex"].lower().startswith("44332211"), json.dumps(irps[2]))


if __name__ == "__main__":
    unittest.main()
