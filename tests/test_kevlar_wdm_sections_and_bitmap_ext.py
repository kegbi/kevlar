#!/usr/bin/env python3
"""Integration tests for MDL, IoBuildPartialMdl, honest lookup/dispatch/registry/security, RTL_BITMAP, SList, AVL, and WDM helpers."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import R8, R9, R12, R13, RAX, RBX, RCX, RDX, RSI, Asm64, KevlarTestBase, build_synthetic_sys
    from .test_kevlar_wdm_sections_and_bitmap import _emit_fail_if_ne_eax, _emit_init_us, _put_wstr
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import R8, R9, R12, R13, RAX, RBX, RCX, RDX, RSI, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]
    from test_kevlar_wdm_sections_and_bitmap import _emit_fail_if_ne_eax, _emit_init_us, _put_wstr  # type: ignore[no-redef]


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarWdmHelpersExt(KevlarTestBase):
    def test_mdl_and_honest_lookup_registry_security(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "IoAllocateMdl",
            "IoFreeMdl",
            "MmProbeAndLockPages",
            "MmUnlockPages",
            "MmMapLockedPagesSpecifyCache",
            "MmUnmapLockedPages",
            "MmProtectMdlSystemAddress",
            "IoBuildPartialMdl",
            "MmGetSystemRoutineAddress",
            "FltGetRoutineAddress",
            "PsLookupProcessByProcessId",
            "ObReferenceObjectByHandle",
            "ObReferenceObjectByName",
            "ZwSetValueKey",
            "ZwDeleteKey",
            "ZwDeleteValueKey",
            "RtlDeleteRegistryValue",
            "SeQueryInformationToken",
            "SeAccessCheck",
        ]
        data = bytearray(0x1000)
        struct.pack_into("<HH", data, 0x100, 0x0410, 0x0041)  # non-ASCII UTF-16
        data[0x120:0x124] = b"\xC3\x41\x42\x00"  # non-ASCII ASCII
        _put_wstr(data, 0x140, "\\Registry\\Machine\\SOFTWARE\\KevlarNoSuchKey")
        l_regv = _put_wstr(data, 0x1A0, "NoSuchVal")
        # Empty DACL SD @ 0x200
        data[0x200] = 1
        struct.pack_into("<H", data, 0x202, 0x8004)
        struct.pack_into("<I", data, 0x210, 20)
        struct.pack_into("<BBHHH", data, 0x214, 2, 0, 8, 0, 0)
        # NULL DACL SD @ 0x240
        data[0x240] = 1
        struct.pack_into("<H", data, 0x242, 0x8004)
        # Explicit S-1-5-18 ACCESS_ALLOWED_ACE(0x0001) SD @ 0x280
        data[0x280] = 1
        struct.pack_into("<H", data, 0x282, 0x8004)
        struct.pack_into("<I", data, 0x290, 20)
        struct.pack_into("<BBHHH", data, 0x294, 2, 0, 28, 1, 0)
        struct.pack_into("<BBHI", data, 0x29C, 0, 0, 20, 0x0001)
        data[0x2A4:0x2B0] = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)
        struct.pack_into("<I", data, 0x320, 0x12345678)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(RSI)
            a.sub_rsp(0x68)

            _emit_init_us(a, 0x3800, 0x3100, 4)
            a.lea_reg_rva(RCX, 0x3800)
            a.call_iat(iat["MmGetSystemRoutineAddress"])
            a.test_rax_rax()
            a.jz("mmsr_ok")
            a.mov_reg_imm64(RAX, 0xC0000A01)
            a.jmp_label("epilog")
            a.label("mmsr_ok")

            a.lea_reg_rva(RCX, 0x3120)
            a.call_iat(iat["FltGetRoutineAddress"])
            a.test_rax_rax()
            a.jz("flt_ok")
            a.mov_reg_imm64(RAX, 0xC0000A02)
            a.jmp_label("epilog")
            a.label("flt_ok")

            a.mov_reg_imm64(RCX, 0x9999)
            a.lea_reg_rva(RDX, 0x3820)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            _emit_fail_if_ne_eax(a, 0xC000000B, 0xC0000A03, "epilog")

            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3820)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_reg_imm64(RAX, 0x5555AAAA)
            a.mov_rva64_rax(0x3830)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3828)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3830)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000A04, "epilog")
            a.mov_rax_rva64(0x3830)
            a.mov_reg_imm64(RCX, 0x5555AAAA)
            a.cmp_rax_reg(RCX)
            a.jz("obhi_ok")
            a.mov_reg_imm64(RAX, 0xC0000A05)
            a.jmp_label("epilog")
            a.label("obhi_ok")

            a.lea_reg_rva(RCX, 0x32E0)  # empty UNICODE_STRING
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x3828)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["ObReferenceObjectByName"])
            _emit_fail_if_ne_eax(a, 0xC0000033, 0xC0000A06, "epilog")

            _emit_init_us(a, 0x3800, 0x31A0, l_regv)
            a.mov_reg_imm64(RCX, 0xDEAD1234)
            a.lea_reg_rva(RDX, 0x3800)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, 0x3320)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000A07, "epilog")

            a.mov_reg_imm64(RCX, 0xDEAD1234)
            a.call_iat(iat["ZwDeleteKey"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000A08, "epilog")

            a.mov_reg_imm64(RCX, 0xDEAD1234)
            a.lea_reg_rva(RDX, 0x3800)
            a.call_iat(iat["ZwDeleteValueKey"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000A09, "epilog")

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3140)
            a.lea_reg_rva(R8, 0x31A0)
            a.call_iat(iat["RtlDeleteRegistryValue"])
            _emit_fail_if_ne_eax(a, 0xC0000034, 0xC0000A0A, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3840)
            a.call_iat(iat["SeQueryInformationToken"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000A0B, "epilog")

            def emit_se_check(sd_rva: int, desired: int, expect_allow: bool, fail_c: int) -> None:
                if sd_rva == 0:
                    a.xor_reg_reg(RCX)
                else:
                    a.lea_reg_rva(RCX, sd_rva)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.mov_reg_imm64(R9, desired)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_rsp_off_reg(0x38, RAX)
                a.lea_reg_rva(RAX, 0x3848)
                a.mov_rsp_off_reg(0x40, RAX)
                a.lea_reg_rva(RAX, 0x384C)
                a.mov_rsp_off_reg(0x48, RAX)
                a.call_iat(iat["SeAccessCheck"])
                ok = f"_se_{fail_c:x}"
                a.test_al_al()
                a.jnz(ok) if expect_allow else a.jz(ok)
                a.mov_reg_imm64(RAX, fail_c)
                a.jmp_label("epilog")
                a.label(ok)

            emit_se_check(0, 1, False, 0xC0000A0C)
            emit_se_check(0x3200, 1, False, 0xC0000A0D)
            emit_se_check(0x3240, 0x10, True, 0xC0000A0E)
            emit_se_check(0x3280, 0x01, True, 0xC0000A0F)
            emit_se_check(0x3280, 0x02, False, 0xC0000A10)

            # Truncated absolute SD (24 bytes avail >= 20 and < 40, SE_DACL_PRESENT without SE_SELF_RELATIVE) -> MUST deny!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x64537254)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(20, "epilog")
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x49\x81\xC5\xE8\x0F\x00\x00")  # r13 = Pool + 0xFE8 (24 bytes avail)
            a.emit(b"\x41\xC6\x45\x00\x01")          # Revision = 1
            a.emit(b"\x66\x41\xC7\x45\x02\x04\x00")  # Control = SE_DACL_PRESENT (no SE_SELF_RELATIVE)
            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 1)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3848)
            a.mov_rsp_off_reg(0x40, RAX)
            a.lea_reg_rva(RAX, 0x384C)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["SeAccessCheck"])
            a.test_al_al()
            a.jz("se_trunc_abs_ok")
            a.mov_reg_imm64(RAX, 0xC0000A19)
            a.jmp_label("epilog")
            a.label("se_trunc_abs_ok")
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x64537254)
            a.call_iat(iat["ExFreePoolWithTag"])

            # MDL + IoBuildPartialMdl + UserMode map does NOT set MDL_MAPPED_TO_SYSTEM_VA
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 0x316C644D)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x2000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x02)
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 0xC0000A11, "epilog")

            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["MmProbeAndLockPages"])
            a.emit(b"\x48\x8B\x43\x10")
            a.fail_if_zero(4, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(5, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_reg(R8, R12)
            a.mov_reg_imm64(R9, 0x1000)
            a.call_iat(iat["IoBuildPartialMdl"])
            a.emit(b"\x41\x0F\xB7\x45\x0A")
            a.emit(b"\xA9\x10\x00\x00\x00")
            a.jnz("part_ok")
            a.mov_reg_imm64(RAX, 0xC0000A12)
            a.jmp_label("epilog")
            a.label("part_ok")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["MmMapLockedPagesSpecifyCache"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RSI, RAX)
            a.emit(b"\x41\x0F\xB7\x45\x0A")
            a.emit(b"\xA9\x20\x00\x00\x00")
            a.jnz("pmap_ok")
            a.mov_reg_imm64(RAX, 0xC0000A13)
            a.jmp_label("epilog")
            a.label("pmap_ok")
            a.emit(b"\x41\x0F\xB7\x45\x0A")
            a.emit(b"\xA9\x01\x00\x00\x00")
            a.jz("nosys_ok")
            a.mov_reg_imm64(RAX, 0xC0000A14)
            a.jmp_label("epilog")
            a.label("nosys_ok")

            a.mov_reg_reg(RCX, RSI)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["MmUnmapLockedPages"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["MmUnlockPages"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x316C644D)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x68)
            a.pop_reg(RSI)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as tmp:
            sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, driver_name="test_mdl_honest.sys")
            self.assertEqual(int(summary.get("driver_entry_status", "1"), 16), 0, f"{summary}\n{cp.stdout}\n{cp.stderr}")

    def test_rtl_bitmap_avl_slist_and_wdm_helpers(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "RtlInitializeBitMap",
            "RtlSetBits",
            "RtlNumberOfSetBits",
            "RtlAreBitsSet",
            "RtlFindFirstRunClear",
            "RtlFindLongestRunClear",
            "RtlFindMostSignificantBit",
            "RtlFindLeastSignificantBit",
            "RtlNumberOfSetBitsUlongPtr",
            "RtlInitializeGenericTableAvl",
            "RtlInsertElementGenericTableAvl",
            "RtlLookupElementGenericTableAvl",
            "RtlDeleteElementGenericTableAvl",
            "RtlNumberGenericTableElementsAvl",
            "RtlGetElementGenericTableAvl",
            "InitializeSListHead",
            "InterlockedPushEntrySList",
            "InterlockedPopEntrySList",
            "QueryDepthSList",
            "IoInitializeRemoveLockEx",
            "IoAcquireRemoveLockEx",
            "IoReleaseRemoveLockEx",
            "IoReleaseRemoveLockAndWaitEx",
            "IoIs32bitProcess",
            "IoIsWdmVersionAvailable",
            "IoGetFileObjectGenericMapping",
            "IoSetDevicePropertyData",
            "IoGetDevicePropertyData",
            "ExAllocateCacheAwareRundownProtection",
            "ExAcquireRundownProtectionCacheAware",
            "ExReleaseRundownProtectionCacheAware",
            "ExWaitForRundownProtectionReleaseCacheAware",
            "ExReInitializeRundownProtectionCacheAware",
            "ExFreeCacheAwareRundownProtection",
            "ExGetPreviousMode",
            "KeIsExecutingDpc",
            "MmAllocateNonCachedMemory",
            "MmFreeNonCachedMemory",
            "DbgkWerCaptureLiveKernelDump",
            "PoRequestPowerIrp",
            "IoCreateDevice",
            "IoDeleteDevice",
        ]
        data = bytearray(0x1000)
        struct.pack_into("<IHH8sI", data, 0x300, 0x11223344, 0x5566, 0x7788, b"\x01\x02\x03\x04\x05\x06\x07\x08", 2)
        struct.pack_into("<I", data, 0x320, 0x12345678)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(RSI)
            a.sub_rsp(0x58)

            # RTL_BITMAP
            a.lea_reg_rva(RCX, 0x3900)
            a.lea_reg_rva(RDX, 0x3920)
            a.mov_reg_imm64(R8, 64)
            a.call_iat(iat["RtlInitializeBitMap"])
            a.lea_reg_rva(RCX, 0x3900)
            a.mov_reg_imm64(RDX, 5)
            a.mov_reg_imm64(R8, 3)
            a.call_iat(iat["RtlSetBits"])
            a.lea_reg_rva(RCX, 0x3900)
            a.call_iat(iat["RtlNumberOfSetBits"])
            _emit_fail_if_ne_eax(a, 3, 0xC0000A20, "epilog")
            # Overflow guard: RtlSetBits(60, 0xFFFFFFFF) must NOT wrap around
            a.lea_reg_rva(RCX, 0x3900)
            a.mov_reg_imm64(RDX, 60)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.call_iat(iat["RtlSetBits"])
            a.lea_reg_rva(RCX, 0x3900)
            a.call_iat(iat["RtlNumberOfSetBits"])
            _emit_fail_if_ne_eax(a, 7, 0xC0000A35, "epilog")
            a.lea_reg_rva(RCX, 0x3900)
            a.mov_reg_imm64(RDX, 5)
            a.mov_reg_imm64(R8, 3)
            a.call_iat(iat["RtlAreBitsSet"])
            a.test_al_al()
            a.jnz("bm_ok")
            a.mov_reg_imm64(RAX, 0xC0000A21)
            a.jmp_label("epilog")
            a.label("bm_ok")
            a.lea_reg_rva(RCX, 0x3900)
            a.lea_reg_rva(RDX, 0x3940)
            a.call_iat(iat["RtlFindFirstRunClear"])
            _emit_fail_if_ne_eax(a, 5, 0xC0000A22, "epilog")
            a.lea_reg_rva(RCX, 0x3900)
            a.lea_reg_rva(RDX, 0x3940)
            a.call_iat(iat["RtlFindLongestRunClear"])
            _emit_fail_if_ne_eax(a, 52, 0xC0000A23, "epilog")
            a.mov_reg_imm64(RCX, 0x1010)
            a.call_iat(iat["RtlNumberOfSetBitsUlongPtr"])
            _emit_fail_if_ne_eax(a, 2, 0xC0000A24, "epilog")
            a.mov_reg_imm64(RCX, 0x80)
            a.call_iat(iat["RtlFindMostSignificantBit"])
            a.emit(b"\x0F\xBE\xC0")
            _emit_fail_if_ne_eax(a, 7, 0xC0000A25, "epilog")
            a.mov_reg_imm64(RCX, 0x80)
            a.call_iat(iat["RtlFindLeastSignificantBit"])
            a.emit(b"\x0F\xBE\xC0")
            _emit_fail_if_ne_eax(a, 7, 0xC0000A26, "epilog")

            # SList aliases
            a.lea_reg_rva(RCX, 0x3A00)
            a.call_iat(iat["InitializeSListHead"])
            a.lea_reg_rva(RCX, 0x3A00)
            a.lea_reg_rva(RDX, 0x3A20)
            a.call_iat(iat["InterlockedPushEntrySList"])
            a.lea_reg_rva(RCX, 0x3A00)
            a.call_iat(iat["QueryDepthSList"])
            _emit_fail_if_ne_eax(a, 1, 0xC0000A27, "epilog")
            a.lea_reg_rva(RCX, 0x3A00)
            a.call_iat(iat["InterlockedPopEntrySList"])
            a.fail_if_zero(1, "epilog")

            # IO_REMOVE_LOCK
            a.lea_reg_rva(RCX, 0x3B00)
            a.mov_reg_imm64(RDX, 0x546D4C52)
            a.mov_reg_imm64(R8, 5)
            a.mov_reg_imm64(R9, 10)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoInitializeRemoveLockEx"])
            a.lea_reg_rva(RCX, 0x3B00)
            a.mov_reg_imm64(RDX, 0x1111)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoAcquireRemoveLockEx"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RCX, 0x3B00)
            a.mov_reg_imm64(RDX, 0x1111)
            a.mov_reg_imm64(R8, 0x20)
            a.call_iat(iat["IoReleaseRemoveLockEx"])
            a.lea_reg_rva(RCX, 0x3B00)
            a.mov_reg_imm64(RDX, 0x2222)
            a.mov_reg_imm64(R8, 0x20)
            a.call_iat(iat["IoReleaseRemoveLockAndWaitEx"])
            a.lea_reg_rva(RCX, 0x3B00)
            a.mov_reg_imm64(RDX, 0x3333)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoAcquireRemoveLockEx"])
            _emit_fail_if_ne_eax(a, 0xC0000056, 0xC0000A28, "epilog")

            # WDM helpers
            a.call_iat(iat["IoIs32bitProcess"])
            a.test_al_al()
            a.jz("is32_ok")
            a.mov_reg_imm64(RAX, 0xC0000A29)
            a.jmp_label("epilog")
            a.label("is32_ok")
            a.mov_reg_imm64(RCX, 6)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoIsWdmVersionAvailable"])
            a.test_al_al()
            a.jnz("wdmv_ok")
            a.mov_reg_imm64(RAX, 0xC0000A2A)
            a.jmp_label("epilog")
            a.label("wdmv_ok")
            a.call_iat(iat["IoGetFileObjectGenericMapping"])
            a.fail_if_zero(3, "epilog")

            a.mov_reg_imm64(RCX, 0x10000)
            a.lea_reg_rva(RDX, 0x3300)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3320)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoSetDevicePropertyData"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_reg_imm64(RCX, 0x10000)
            a.lea_reg_rva(RDX, 0x3300)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3B80)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3B84)
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x3B88)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["IoGetDevicePropertyData"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.lea_reg_rva(RBX, 0x3B80)
            a.emit(b"\x8B\x03")
            _emit_fail_if_ne_eax(a, 0x12345678, 0xC0000A2B, "epilog")

            # Cache-aware rundown protection
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x72434152)
            a.call_iat(iat["ExAllocateCacheAwareRundownProtection"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RSI, RAX)
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExAcquireRundownProtectionCacheAware"])
            a.test_al_al()
            a.jnz("ca1_ok")
            a.mov_reg_imm64(RAX, 0xC0000A2C)
            a.jmp_label("epilog")
            a.label("ca1_ok")
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExReleaseRundownProtectionCacheAware"])
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExWaitForRundownProtectionReleaseCacheAware"])
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExAcquireRundownProtectionCacheAware"])
            a.test_al_al()
            a.jz("ca2_ok")
            a.mov_reg_imm64(RAX, 0xC0000A2D)
            a.jmp_label("epilog")
            a.label("ca2_ok")
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExReInitializeRundownProtectionCacheAware"])
            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["ExFreeCacheAwareRundownProtection"])

            a.call_iat(iat["ExGetPreviousMode"])
            a.call_iat(iat["KeIsExecutingDpc"])
            a.mov_reg_imm64(RCX, 0x1000)
            a.call_iat(iat["MmAllocateNonCachedMemory"])
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.call_iat(iat["MmFreeNonCachedMemory"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["DbgkWerCaptureLiveKernelDump"])
            _emit_fail_if_ne_eax(a, 0xC00000BB, 0xC0000A2E, "epilog")

            # RTL_AVL_TABLE
            a.lea_reg_rva(RCX, 0x3C00)
            a.lea_reg_label(RDX, "avl_cmp")
            a.lea_reg_label(R8, "avl_alloc")
            a.lea_reg_label(R9, "avl_free")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["RtlInitializeGenericTableAvl"])

            for key_val, step_id in ((20, 8), (10, 9), (30, 10)):
                a.mov_reg_imm64(RAX, key_val)
                a.mov_rva64_rax(0x3C80)
                a.lea_reg_rva(RCX, 0x3C00)
                a.lea_reg_rva(RDX, 0x3C80)
                a.mov_reg_imm64(R8, 4)
                a.lea_reg_rva(R9, 0x3C88)
                a.call_iat(iat["RtlInsertElementGenericTableAvl"])
                a.fail_if_zero(step_id, "epilog")

            a.lea_reg_rva(RCX, 0x3C00)
            a.call_iat(iat["RtlNumberGenericTableElementsAvl"])
            _emit_fail_if_ne_eax(a, 3, 0xC0000A30, "epilog")
            a.lea_reg_rva(RCX, 0x3C00)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["RtlGetElementGenericTableAvl"])
            a.fail_if_zero(11, "epilog")
            a.emit(b"\x8B\x00")
            _emit_fail_if_ne_eax(a, 20, 0xC0000A31, "epilog")
            a.mov_reg_imm64(RAX, 20)
            a.mov_rva64_rax(0x3C80)
            a.lea_reg_rva(RCX, 0x3C00)
            a.lea_reg_rva(RDX, 0x3C80)
            a.call_iat(iat["RtlDeleteElementGenericTableAvl"])
            a.test_al_al()
            a.jnz("avld_ok")
            a.mov_reg_imm64(RAX, 0xC0000A32)
            a.jmp_label("epilog")
            a.label("avld_ok")
            a.lea_reg_rva(RCX, 0x3C00)
            a.call_iat(iat["RtlNumberGenericTableElementsAvl"])
            _emit_fail_if_ne_eax(a, 2, 0xC0000A33, "epilog")

            # Overflow guard: BufferSize = 0xFFFFFFF0 must return NULL
            a.lea_reg_rva(RCX, 0x3C00)
            a.lea_reg_rva(RDX, 0x3C80)
            a.mov_reg_imm64(R8, 0xFFFFFFF0)
            a.lea_reg_rva(R9, 0x3C88)
            a.call_iat(iat["RtlInsertElementGenericTableAvl"])
            a.test_rax_rax()
            a.jz("avl_ovf_ok")
            a.mov_reg_imm64(RAX, 0xC0000A34)
            a.jmp_label("epilog")
            a.label("avl_ovf_ok")

            # PoRequestPowerIrp: arg 5 is PIO_STATUS_BLOCK (not PIRP) and OutIrp is cleared (no UAF)
            a.lea_reg_rva(RCX, 0x3D00)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3D20)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.mov_reg_imm64(RAX, 0x1111222233334444)
            a.mov_rva64_rax(0x3D30)  # OutIrp sentinel
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3D38)  # completion saw marker
            a.mov_rax_rva64(0x3D20)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 2)
            a.mov_reg_imm64(R8, 1)
            a.lea_reg_label(R9, "po_cb")
            a.lea_reg_rva(RAX, 0x3D38)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3D30)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["PoRequestPowerIrp"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(0x3D30)
            a.test_rax_rax()
            a.jz("po_out_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000A36)
            a.jmp_label("epilog")
            a.label("po_out_null_ok")
            a.mov_rax_rva64(0x3D38)
            _emit_fail_if_ne_eax(a, 0x42, 0xC0000A37, "epilog")
            a.mov_rax_rva64(0x3D20)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(RSI)
            a.pop_reg(RBX)
            a.ret()

            # PREQUEST_POWER_COMPLETE(DevObj, Minor, PowerState, Context, IoStatus)
            a.label("po_cb")
            a.emit(b"\x48\x8B\x44\x24\x28")  # mov rax, [rsp+0x28] (arg5 = PIO_STATUS_BLOCK)
            a.test_rax_rax()
            a.jz("po_cb_done")
            a.emit(b"\x8B\x00")              # mov eax, [rax] (IoStatus.Status == 0)
            a.emit(b"\x85\xC0")
            a.jnz("po_cb_done")
            a.emit(b"\x49\xC7\x01\x42\x00\x00\x00")  # mov qword ptr [r9], 0x42
            a.label("po_cb_done")
            a.ret()

            a.label("avl_cmp")
            a.emit(b"\x8B\x02")
            a.emit(b"\x41\x3B\x00")
            a.jb("cmp_lt")
            a.ja("cmp_gt")
            a.mov_reg_imm64(RAX, 2)
            a.ret()
            a.label("cmp_lt")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("cmp_gt")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            a.label("avl_alloc")
            a.sub_rsp(0x28)
            a.mov_reg_reg(R8, RDX)
            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RDX, R8)
            a.mov_reg_imm64(R8, 0x4C564154)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.add_rsp(0x28)
            a.ret()

            a.label("avl_free")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.mov_reg_imm64(RDX, 0x4C564154)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as tmp:
            sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, driver_name="test_rtl_wdm.sys")
            self.assertEqual(int(summary.get("driver_entry_status", "1"), 16), 0, f"{summary}\n{cp.stdout}\n{cp.stderr}")


if __name__ == "__main__":
    unittest.main()
