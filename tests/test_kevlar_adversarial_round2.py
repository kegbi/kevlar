#!/usr/bin/env python3
"""Round-2 adversarial x64 .sys regression suite for KEVLAR (IAT, CPUID, timing, SEH, MDL/IRP, VReg/VFS)."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
import winreg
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
class TestKevlarAdversarialRound2(KevlarTestBase):
    def test_iat_data_imports_not_corrupted_with_c3_sentinels(self) -> None:
        imports = [
            "KdDebuggerEnabled",
            "KdDebuggerNotPresent",
            "InitSafeBootMode",
            "PsThreadType",
            "PsProcessType",
            "KeNumberProcessors",
            "MmUserProbeAddress",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)

            a.mov_rax_rva64(iat["KdDebuggerEnabled"])
            a.emit(b"\x0F\xB6\x00")
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(iat["KdDebuggerNotPresent"])
            a.emit(b"\x0F\xB6\x00")
            a.cmp_eax_imm32(1)
            a.jz("kd_np_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("kd_np_ok")

            a.mov_rax_rva64(iat["InitSafeBootMode"])
            a.emit(b"\x8B\x00")
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(iat["PsThreadType"])
            a.emit(b"\x48\x8B\x08")
            a.mov_reg_imm64(RDX, 0xFFFF800000000000)
            a.emit(b"\x48\x39\xD1")
            a.jae("thr_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("thr_hi_ok")
            a.mov_reg_imm64(RDX, 0xC3C3C3C3C3C3C3C3)
            a.emit(b"\x48\x39\xD1")
            a.jnz("thr_not_c3")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("thr_not_c3")

            a.mov_rax_rva64(iat["PsProcessType"])
            a.emit(b"\x48\x8B\x00")
            a.cmp_rax_reg(RCX)
            a.jnz("proc_distinct")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("proc_distinct")
            a.mov_reg_imm64(RDX, 0xFFFF800000000000)
            a.cmp_rax_reg(RDX)
            a.jae("proc_hi_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("proc_hi_ok")

            a.mov_rax_rva64(iat["KeNumberProcessors"])
            a.emit(b"\x0F\xB6\x00")
            a.cmp_eax_imm32(4)
            a.jae("cpu_min_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("cpu_min_ok")
            a.cmp_eax_imm32(8)
            a.jcc_label(0x86, "cpu_max_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("cpu_max_ok")

            a.mov_rax_rva64(iat["MmUserProbeAddress"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0x7FFFFFFEFFFF)
            a.cmp_rax_reg(RCX)
            a.jz("probe_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("probe_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary.get("unimplemented_stubs", []), [], json.dumps(summary, indent=2))

    def test_processor_count_cpuid_xgetbv_sysinfo_and_pci_nvme_coherence(self) -> None:
        imports = [
            "KeNumberProcessors",
            "KeQueryActiveProcessorCountEx",
            "NtQuerySystemInformation",
            "HalGetBusDataByOffset",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            a.mov_rax_rva64(iat["KeNumberProcessors"])
            a.emit(b"\x44\x0F\xB6\x20")

            a.mov_reg_imm64(RBX, 0xFFFFF780000003C0)
            a.emit(b"\x8B\x03\x44\x39\xE0")
            a.jz("kusd_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("kusd_cpu_ok")

            a.mov_reg_imm64(RCX, 0xFFFF)
            a.call_iat(iat["KeQueryActiveProcessorCountEx"])
            a.emit(b"\x44\x39\xE0")
            a.jz("kq_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("kq_cpu_ok")

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3100)
            a.mov_reg_imm64(R8, 0x40)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_rva(RAX, 0x3138)
            a.emit(b"\x0F\xB6\x00\x44\x39\xE0")
            a.jz("sbi_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("sbi_cpu_ok")

            a.mov_reg_imm64(RCX, 0x23)
            a.lea_reg_rva(RDX, 0x3180)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.lea_reg_rva(RAX, 0x3180)
            a.emit(b"\x0F\xB7\x00")
            a.cmp_eax_imm32(0x0100)
            a.jz("kd_sysinfo_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("kd_sysinfo_ok")

            a.mov_reg_imm64(RCX, 0x03)
            a.lea_reg_rva(RDX, 0x3200)
            a.mov_reg_imm64(R8, 32)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3200)
            a.fail_if_zero(8, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(0x3208)
            a.cmp_rax_reg(RCX)
            a.ja("tod_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("tod_ok")

            a.mov_reg_imm64(RAX, 0x15)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(2)
            a.jz("cpuid15_eax_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("cpuid15_eax_ok")
            a.emit(b"\x48\x0F\xAF\xD9\x48\xD1\xEB")
            a.mov_reg_imm64(RAX, 3_000_000_000)
            a.cmp_rax_reg(RBX)
            a.jz("cpuid15_hz_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0B)
            a.jmp_label("epilog")
            a.label("cpuid15_hz_ok")

            a.mov_reg_imm64(RAX, 0x16)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(3000)
            a.jz("cpuid16_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label("cpuid16_ok")

            a.mov_reg_imm64(RAX, 0xD)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.mov_reg_reg(RBX, RAX)  # RBX = CPUID(0xD, 0).EAX (3 on Unicorn, 7 on WHP AVX)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\x01\xD0")
            a.cmp_rax_reg(RBX)
            a.jz("xgetbv_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("xgetbv_ok")

            a.mov_reg_imm64(RAX, 7)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2\xF7\xC3\x00\x00\x01\x00")
            a.jz("no_avx512_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label("no_avx512_ok")

            a.mov_reg_imm64(RDX, 0xCF8)
            a.mov_reg_imm64(RAX, 0x80002008)
            a.emit(b"\xEF")
            a.mov_reg_imm64(RDX, 0xCFC)
            a.emit(b"\xED\xC1\xE8\x08")
            a.cmp_eax_imm32(0x010802)
            a.jz("nvme0_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("nvme0_ok")

            a.mov_reg_imm64(RCX, 4)
            a.mov_reg_imm64(RDX, 1)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3280)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["HalGetBusDataByOffset"])
            a.cmp_eax_imm32(16)
            a.jz("hal_pci_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000F10)
            a.jmp_label("epilog")
            a.label("hal_pci_len_ok")
            a.lea_reg_rva(RAX, 0x3288)
            a.emit(b"\x8B\x00\xC1\xE8\x08")
            a.cmp_eax_imm32(0x010802)
            a.jz("nvme1_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("nvme1_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, ["--intel"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_rdtsc_spin_loop_stays_coherent_with_rdmsr_tsc_qpc_and_kusd(self) -> None:
        imports = ["KeQueryPerformanceCounter"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x28)

            a.mov_reg_imm64(RBX, 0xFFFFF78000000008)
            a.emit(b"\x4C\x8B\x23")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_imm64(RCX, 250)
            a.label("spin_rdtsc")
            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x48\x09\xD0")
            a.mov_reg_reg(R14, RAX)
            a.emit(b"\x48\xFF\xC9")
            a.jnz("spin_rdtsc")

            a.mov_reg_imm64(RCX, 0x10)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.cmp_rax_reg(R14)
            a.jae("msr10_coherent")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("msr10_coherent")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.cmp_rax_reg(R13)
            a.ja("qpc_advanced")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("qpc_advanced")

            a.emit(b"\x48\x8B\x03")
            a.cmp_rax_reg(R12)
            a.ja("kusd_advanced")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("kusd_advanced")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_gp_noncanonical_seh_exact_fault_rip_and_exception_record(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x28)
            a.label("prolog_end")

            a.mov_reg_imm64(RCX, 0x0008000000000000)
            a.label("try_begin")
            a.label("exact_fault_rip")
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("fn_epilog")
            a.label("try_end")

            a.label("except_target")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("check_filter_flag")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("fn_epilog")

            a.label("check_filter_flag")
            a.mov_rax_rva64(0x3000)
            a.cmp_eax_imm32(0x7777)
            a.jz("seh_gp_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("fn_epilog")

            a.label("seh_gp_ok")
            a.xor_reg_reg(RAX)
            a.label("fn_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")

            a.label("gp_filter")
            a.emit(b"\x48\x8B\x01\x48\x8B\x50\x10")
            a.lea_reg_label(R8, "exact_fault_rip")
            a.emit(b"\x4C\x39\xC2")
            a.jnz("filter_bad")
            a.emit(b"\x48\x83\x78\x28\xFF")
            a.jnz("filter_bad")
            a.mov_reg_imm64(RAX, 0x7777)
            a.mov_rva64_rax(0x3000)
            a.mov_reg_imm64(RAX, 1)
            a.ret()
            a.label("filter_bad")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = bytearray()
            unw += struct.pack("<BBBBBBH", 0x09, prolog_sz, 1, 0, prolog_sz, 0x42, 0)
            unw += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw += struct.pack(
                "<IIII",
                a.labels["try_begin"],
                a.labels["try_end"],
                a.labels["gp_filter"],
                a.labels["except_target"],
            )
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))

    def test_inline_wdk_mdl_nonpaged_pool_reserved_mapping_and_irp_thread(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "IoAllocateMdl",
            "MmBuildMdlForNonPagedPool",
            "MmAllocateMappingAddress",
            "MmMapLockedPagesWithReservedMapping",
            "MmUnmapReservedMapping",
            "MmFreeMappingAddress",
            "IoFreeMdl",
            "RtlInitUnicodeString",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "ObGetObjectType",
            "IoDeviceObjectType",
            "KeGetCurrentThread",
            "IofCompleteRequest",
        ]
        data = bytearray(0x200)
        dev_str = "\\Device\\KevlarR2\x00".encode("utf-16le")
        sym_str = "\\DosDevices\\KevlarR2\x00".encode("utf-16le")
        data[0x00 : len(dev_str)] = dev_str
        data[0x40 : 0x40 + len(sym_str)] = sym_str

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x48)
            a.mov_reg_reg(R13, RCX)

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x326C644D)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.mov_reg_imm64(RCX, 0xCAFEBABE12345678)
            a.emit(b"\x48\x89\x8B\x38\x01\x00\x00\x48\x8D\x8B\x38\x01\x00\x00")
            a.mov_reg_imm64(RDX, 0x40)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])
            a.emit(b"\x41\x0F\xB7\x44\x24\x0A\xA8\x05")
            a.jnz("mdl_flags_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("mdl_flags_ok")
            a.emit(b"\x49\x8B\x44\x24\x18")
            a.fail_if_zero(4, "epilog")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xCAFEBABE12345678)
            a.cmp_rax_reg(RCX)
            a.jz("inline_mdl_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("inline_mdl_ok")

            a.mov_reg_imm64(RCX, 0x2000)
            a.mov_reg_imm64(RDX, 0x4D767352)
            a.call_iat(iat["MmAllocateMappingAddress"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(R14, RAX)

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x4D767352)
            a.mov_reg_reg(R8, R12)
            a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["MmMapLockedPagesWithReservedMapping"])
            a.fail_if_zero(7, "epilog")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xCAFEBABE12345678)
            a.cmp_rax_reg(RCX)
            a.jz("rsv_map_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("rsv_map_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x4D767352)
            a.mov_reg_reg(R8, R12)
            a.call_iat(iat["MmUnmapReservedMapping"])
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x4D767352)
            a.call_iat(iat["MmFreeMappingAddress"])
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
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_rax_rva64(0x3120)
            a.mov_reg_reg(R12, RAX)
            a.emit(b"\x41\x83\x4C\x24\x30\x10")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ObGetObjectType"])
            a.mov_reg_reg(RBX, RAX)
            a.mov_rax_rva64(iat["IoDeviceObjectType"])
            a.emit(b"\x48\x8B\x00")
            a.cmp_rax_reg(RBX)
            a.jz("objtype_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("objtype_ok")

            a.lea_reg_rva(RCX, 0x3110)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.lea_reg_label(RAX, "dispatch_ok")
            a.emit(b"\x49\x89\x45\x70\x49\x89\x85\x80\x00\x00\x00")
            a.lea_reg_label(RAX, "dispatch_direct_read")
            a.emit(b"\x49\x89\x85\x88\x00\x00\x00")
            a.lea_reg_label(RAX, "dispatch_check_thread_ioctl")
            a.emit(b"\x49\x89\x85\xE0\x00\x00\x00")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("dispatch_ok")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00\x48\xC7\x41\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("dispatch_direct_read")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.emit(b"\x48\x8B\x4B\x08\x48\x85\xC9")
            a.jz("direct_read_fail")
            a.emit(b"\x48\x8B\x41\x18\x48\x85\xC0")
            a.jz("direct_read_fail")
            a.emit(b"\xC7\x00\xEF\xBE\xAD\xDE\xC7\x43\x30\x00\x00\x00\x00\x48\xC7\x43\x38\x04\x00\x00\x00")
            a.xor_reg_reg(R8)
            a.jmp_label("direct_read_done")
            a.label("direct_read_fail")
            a.emit(b"\xC7\x43\x30\x0D\x00\x00\xC0\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_imm64(R8, 0xC000000D)
            a.label("direct_read_done")
            a.push_reg(R8)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x20)
            a.pop_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            a.label("dispatch_check_thread_ioctl")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.call_iat(iat["KeGetCurrentThread"])
            a.emit(b"\x48\x3B\x83\x98\x00\x00\x00")
            a.jnz("thr_mismatch")
            a.emit(b"\x48\x8B\x43\x18\xC7\x00\xAA\x55\xAA\x55")
            a.emit(b"\xC7\x43\x30\x00\x00\x00\x00\x48\xC7\x43\x38\x04\x00\x00\x00")
            a.xor_reg_reg(R8)
            a.jmp_label("thr_ioctl_done")
            a.label("thr_mismatch")
            a.emit(b"\xC7\x43\x30\x01\x00\x00\xC0\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_imm64(R8, 0xC0000001)
            a.label("thr_ioctl_done")
            a.push_reg(R8)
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
            ops: list[dict] = [{"op": "create"}, {"op": "read", "out_len": 8}]
            for _ in range(20):
                ops.append({"op": "ioctl", "ioctl": "0x222000", "in_hex": "01020304", "out_len": 8})
            ops.append({"op": "close"})
            replay_path = tdir / "replay.json"
            replay_path.write_text(json.dumps({"ops": ops}), encoding="utf-8")
            _, summary = self.run_kevlar(tdir, sys_bytes, ["--replay-ioctl", str(replay_path)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            irps = summary.get("ioctl_replay_results", [])
            self.assertEqual(len(irps), 23, json.dumps(irps, indent=2))
            for r in irps:
                self.assertFalse(r["timed_out"], json.dumps(r))
                self.assertEqual(int(r["status"], 16), 0, json.dumps(r))
            self.assertTrue(irps[1]["output_head_hex"].lower().startswith("efbeadde"), json.dumps(irps[1]))
            self.assertTrue(irps[2]["output_head_hex"].lower().startswith("aa55aa55"), json.dumps(irps[2]))

    def test_zw_virtual_memory_host_isolation_and_kestackattach_current_process(self) -> None:
        imports = [
            "ZwAllocateVirtualMemory",
            "ZwWriteVirtualMemory",
            "ZwReadVirtualMemory",
            "ZwProtectVirtualMemory",
            "PsLookupProcessByProcessId",
            "KeStackAttachProcess",
            "KeUnstackDetachProcess",
            "IoGetCurrentProcess",
            "ObfDereferenceObject",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x50)

            a.mov_reg_imm64(RAX, 0x2000)
            a.mov_rva64_rax(0x3008)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3000)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3008)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(0x3000)
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_imm64(RAX, 0x13579BDF2468ACE0)
            a.mov_rva64_rax(0x3020)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_reg(RDX, RBX)
            a.lea_reg_rva(R8, 0x3020)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3028)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwWriteVirtualMemory"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_reg(RDX, RBX)
            a.lea_reg_rva(R8, 0x3030)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3038)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwReadVirtualMemory"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3030)
            a.mov_reg_imm64(RCX, 0x13579BDF2468ACE0)
            a.cmp_rax_reg(RCX)
            a.jz("zw_rw_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("zw_rw_ok")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3000)
            a.lea_reg_rva(R8, 0x3008)
            a.mov_reg_imm64(R9, 0x02)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwProtectVirtualMemory"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_imm64(RDX, 0x0000005500000000)
            a.lea_reg_rva(R8, 0x3020)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x3028)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwWriteVirtualMemory"])
            a.emit(b"\x85\xC0")
            a.jcc_label(0x88, "unmapped_rejected")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("unmapped_rejected")

            a.call_iat(iat["IoGetCurrentProcess"])
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3050)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x3050)
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["KeStackAttachProcess"])

            a.call_iat(iat["IoGetCurrentProcess"])
            a.cmp_rax_reg(R13)
            a.jz("attached_proc_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("detach_and_fail")
            a.label("attached_proc_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeUnstackDetachProcess"])

            a.call_iat(iat["IoGetCurrentProcess"])
            a.cmp_rax_reg(R12)
            a.jz("detached_proc_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("detached_proc_ok")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])
            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")

            a.label("detach_and_fail")
            a.push_reg(RAX)
            a.sub_rsp(0x20)
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeUnstackDetachProcess"])
            a.add_rsp(0x20)
            a.pop_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_vreg_cow_preserves_sibling_host_values_and_zwopenfile_blocks_host_writes(self) -> None:
        imports = [
            "RtlInitUnicodeString",
            "ZwOpenKey",
            "ZwSetValueKey",
            "ZwQueryValueKey",
            "ZwOpenFile",
            "ZwClose",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            host_canary = tdir / "host_canary_must_not_mutate.txt"
            host_canary.write_text("UNTOUCHED_HOST_CONTENT", encoding="utf-8")
            nt_host_canary = f"\\??\\{host_canary}"

            data = bytearray(0x600)
            key_s = "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\x00".encode("utf-16le")
            new_val_s = "__KevlarCowTestValue__\x00".encode("utf-16le")
            sib_val_s = "SystemStartOptions\x00".encode("utf-16le")
            file_s = (nt_host_canary + "\x00").encode("utf-16le")

            data[0x000 : len(key_s)] = key_s
            data[0x0C0 : 0x0C0 + len(new_val_s)] = new_val_s
            data[0x120 : 0x120 + len(sib_val_s)] = sib_val_s
            data[0x180 : 0x180 + len(file_s)] = file_s
            struct.pack_into("<I", data, 0x280, 0x1234ABCD)

            def build_code(a: Asm64, iat: dict[str, int]) -> int:
                a.push_reg(RBX)
                a.sub_rsp(0x50)

                for us_rva, str_rva in ((0x3300, 0x3000), (0x3310, 0x30C0), (0x3320, 0x3120), (0x3330, 0x3180)):
                    a.lea_reg_rva(RCX, us_rva)
                    a.lea_reg_rva(RDX, str_rva)
                    a.call_iat(iat["RtlInitUnicodeString"])

                a.lea_reg_rva(RBX, 0x3350)
                a.emit(b"\xC7\x03\x30\x00\x00\x00\x48\xC7\x43\x08\x00\x00\x00\x00")
                a.lea_reg_rva(RAX, 0x3300)
                a.emit(b"\x48\x89\x43\x10\xC7\x43\x18\x40\x00\x00\x00")
                a.emit(b"\x48\xC7\x43\x20\x00\x00\x00\x00\x48\xC7\x43\x28\x00\x00\x00\x00")

                a.lea_reg_rva(RCX, 0x3390)
                a.mov_reg_imm64(RDX, 0xF003F)
                a.mov_reg_reg(R8, RBX)
                a.call_iat(iat["ZwOpenKey"])
                a.fail_if_nonzero_eax(1, "epilog")

                a.mov_rax_rva64(0x3390)
                a.mov_reg_reg(RCX, RAX)
                a.lea_reg_rva(RDX, 0x3310)
                a.xor_reg_reg(R8)
                a.mov_reg_imm64(R9, 4)
                a.lea_reg_rva(RAX, 0x3280)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, 4)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ZwSetValueKey"])
                a.fail_if_nonzero_eax(2, "epilog")

                a.mov_rax_rva64(0x3390)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ZwClose"])

                a.lea_reg_rva(RCX, 0x3398)
                a.mov_reg_imm64(RDX, 0x20019)
                a.mov_reg_reg(R8, RBX)
                a.call_iat(iat["ZwOpenKey"])
                a.fail_if_nonzero_eax(3, "epilog")

                a.mov_rax_rva64(0x3398)
                a.mov_reg_reg(RCX, RAX)
                a.lea_reg_rva(RDX, 0x3310)
                a.mov_reg_imm64(R8, 2)
                a.lea_reg_rva(R9, 0x3400)
                a.mov_reg_imm64(RAX, 0x80)
                a.mov_rsp_off_reg(0x20, RAX)
                a.lea_reg_rva(RAX, 0x33A0)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ZwQueryValueKey"])
                a.fail_if_nonzero_eax(4, "epilog")

                a.mov_rax_rva64(0x3398)
                a.mov_reg_reg(RCX, RAX)
                a.lea_reg_rva(RDX, 0x3320)
                a.mov_reg_imm64(R8, 2)
                a.lea_reg_rva(R9, 0x3480)
                a.mov_reg_imm64(RAX, 0x100)
                a.mov_rsp_off_reg(0x20, RAX)
                a.lea_reg_rva(RAX, 0x33A0)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ZwQueryValueKey"])
                a.fail_if_nonzero_eax(5, "epilog")

                a.mov_rax_rva64(0x3398)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ZwClose"])

                a.lea_reg_rva(RAX, 0x3330)
                a.emit(b"\x48\x89\x43\x10")
                a.lea_reg_rva(RCX, 0x33B0)
                a.mov_reg_imm64(RDX, 0x40100000)
                a.mov_reg_reg(R8, RBX)
                a.lea_reg_rva(R9, 0x33C0)
                a.mov_reg_imm64(RAX, 7)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, 0x60)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ZwOpenFile"])
                a.emit(b"\x85\xC0")
                a.jcc_label(0x88, "host_write_blocked")
                a.mov_reg_imm64(RAX, 0xC0000F06)
                a.jmp_label("epilog")
                a.label("host_write_blocked")

                a.xor_reg_reg(RAX)
                a.label("epilog")
                a.add_rsp(0x50)
                a.pop_reg(RBX)
                a.ret()
                return 0x1000

            sys_bytes = build_synthetic_sys(imports, build_code, bytes(data))
            _, summary = self.run_kevlar(tdir, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(host_canary.read_text(encoding="utf-8"), "UNTOUCHED_HOST_CONTENT")
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control") as hk:
                with self.assertRaises(FileNotFoundError):
                    winreg.QueryValueEx(hk, "__KevlarCowTestValue__")


if __name__ == "__main__":
    unittest.main()
