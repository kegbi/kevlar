#!/usr/bin/env python3
"""Synthetic PE64 .sys tests for CiHalCounters, ZwAlertThread, KeCpuPmu,
ObSeExt, MmExExt, RtlGenericExt, and lazy per-site RDMSR/WRMSR handling."""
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


def _build_multi_dll_sys(dll_imports: dict[str, list[str]], code_builder, data_blob: bytes = b"") -> bytes:
    """Build a PE32+ x64 .sys importing from multiple DLLs (ntoskrnl.exe, ci.dll, HAL.dll)."""
    rdata = bytearray(0x1000)
    desc_off = 0x000
    ilt_off = 0x0A0
    iat_off = 0x300
    str_off = 0x560

    iat_rvas: dict[str, int] = {}
    cur_ilt = ilt_off
    cur_iat = iat_off
    cur_str = str_off

    for d_idx, (dll_name, funcs) in enumerate(dll_imports.items()):
        dll_bytes = dll_name.encode("ascii") + b"\x00"
        dll_rva = 0x2000 + cur_str
        rdata[cur_str : cur_str + len(dll_bytes)] = dll_bytes
        cur_str += len(dll_bytes)
        if cur_str & 1:
            cur_str += 1

        this_ilt_rva = 0x2000 + cur_ilt
        this_iat_rva = 0x2000 + cur_iat
        for fn in funcs:
            fn_bytes = fn.encode("ascii") + b"\x00"
            struct.pack_into("<H", rdata, cur_str, 0)
            rdata[cur_str + 2 : cur_str + 2 + len(fn_bytes)] = fn_bytes
            hint_rva = 0x2000 + cur_str
            struct.pack_into("<Q", rdata, cur_ilt, hint_rva)
            struct.pack_into("<Q", rdata, cur_iat, hint_rva)
            iat_rvas[f"{dll_name}!{fn}"] = 0x2000 + cur_iat
            iat_rvas[fn] = 0x2000 + cur_iat
            cur_ilt += 8
            cur_iat += 8
            cur_str += 2 + len(fn_bytes)
            if cur_str & 1:
                cur_str += 1
        # Null terminator per DLL
        cur_ilt += 8
        cur_iat += 8
        struct.pack_into("<IIIII", rdata, desc_off + d_idx * 20, this_ilt_rva, 0, 0, dll_rva, this_iat_rva)

    assert cur_str <= 0x1000, f"rdata overflow ({cur_str:#x})"
    asm = Asm64(base_rva=0x1000)
    entry_rva = code_builder(asm, iat_rvas) or 0x1000
    text_bytes = asm.finalize()
    assert len(text_bytes) <= 0x1000

    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, pe_off + 4, 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)
    opt = pe_off + 24
    struct.pack_into("<HBBIIIII", headers, opt + 0, 0x020B, 14, 0, 0x1000, 0x2000, 0, entry_rva, 0x1000)
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII",
        headers,
        opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, 0x4000, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16,
    )
    dd = opt + 112
    struct.pack_into("<II", headers, dd + 1 * 8, 0x2000, (len(dll_imports) + 1) * 20)
    struct.pack_into("<II", headers, dd + 12 * 8, 0x2000 + iat_off, cur_iat - iat_off)

    sec_off = opt + 0xF0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x0400, 0x60000020),
        (b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x1400, 0x40000040),
        (b".data\x00\x00\x00", 0x1000, 0x3000, 0x1000, 0x2400, 0xC0000040),
    ]
    for idx, (name, vsize, rva, rsize, rptr, chars) in enumerate(secs):
        off = sec_off + idx * 40
        headers[off : off + 8] = name
        struct.pack_into("<IIIIIIHHI", headers, off + 8, vsize, rva, rsize, rptr, 0, 0, 0, 0, chars)
    return bytes(headers) + text_bytes.ljust(0x1000, b"\xCC") + bytes(rdata) + data_blob.ljust(0x1000, b"\x00")


def _prolog(a: Asm64, stack_sz: int = 0x50) -> None:
    for r in (RBX, RSI, RDI, R12, R13, R14, R15):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x50) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R15, R14, R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_eq_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _mov_rsp_off_imm64_via_rax(a: Asm64, off: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rsp_off_reg(off, RAX)


def _load_qword_rva(a: Asm64, dst: int, rva: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0)
    disp = rva - (a.rva + 7)
    a.emit(bytes([rex, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))


def _load_dword_rva(a: Asm64, dst: int, rva: int) -> None:
    disp = rva - (a.rva + 6)
    if dst >= 8:
        a.emit(bytes([0x44, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))
    else:
        a.emit(bytes([0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))


class TestCpuCiRtlAndMsrPerf(KevlarTestBase):
    def test_ci_hal_alert_pmu_ob_mm_and_lazy_msr(self) -> None:
        dll_imports = {
            "ci.dll": ["CiValidateFileObject", "CiFreePolicyInfo"],
            "HAL.dll": ["HalAllocateHardwareCounters", "HalFreeHardwareCounters"],
            "ntoskrnl.exe": [
                "ZwAlertThread",
                "ExIsProcessorFeaturePresent",
                "RtlGetEnabledExtendedFeatures",
                "KeSaveExtendedProcessorState",
                "KeRestoreExtendedProcessorState",
                "KeSetHardwareCounterConfiguration",
                "KeQueryHardwareCounterConfiguration",
                "KeQueryNodeMaximumProcessorCount",
                "KeInitializeEvent",
                "KePulseEvent",
                "SeLocateProcessImageName",
                "SeAssignSecurity",
                "SeDeassignSecurity",
                "MmAllocateMdlForIoSpace",
                "MmAdvanceMdl",
                "MmQuerySystemSize",
                "ZwAllocateLocallyUniqueId",
                "ZwQueryVolumeInformationFile",
                "IoGetCurrentProcess",
                "ObCloseHandle",
            ],
        }
        data = bytearray(0x1000)
        # +0x000: PolicyInfo (Sz = 0x30)
        struct.pack_into("<I", data, 0x000, 0x30)
        # +0x050: SigningTime (8B)
        # +0x060: Hash (32B)
        # +0x090: HashSize (ULONG) = 32
        struct.pack_into("<I", data, 0x090, 32)
        # +0x098: HashAlgId (ULONG)
        # +0x0A0: CounterHandle (8B)
        # +0x0B0: XStateSave (0x40B)
        # +0x100: HwCfg (2 * 0x10B)
        struct.pack_into("<QQQQ", data, 0x100, 0x1111, 0x2222, 0x3333, 0x4444)
        # +0x130: HwCfgOut (2 * 0x10B)
        # +0x160: HwRetCount (4B)
        # +0x170: KEVENT (0x20B)
        # +0x1A0: OutImageName (8B)
        # +0x1B0: OutSd (8B)
        # +0x1C0: PhysAddrList (PhysAddr=0x80000, Size=0x2000)
        struct.pack_into("<QQ", data, 0x1C0, 0x80000, 0x2000)
        # +0x1D0: OutMdl (8B)
        # +0x1E0: LUID1 (8B), +0x1E8: LUID2 (8B)
        # +0x200: IO_STATUS_BLOCK (0x10B)
        # +0x220: FsAttrBuf (0x40B)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x60)
            a.mov_reg_reg(RBX, RCX)  # DriverObject as non-null FileObject stand-in

            # 1. CiValidateFileObject(FileObject, 0, 0, PolicyInfo, TimeStampPolicyInfo, SigningTime, Hash, &HashSize, &HashAlgId)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3000)
            a.lea_reg_rva(RAX, 0x3260)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3050)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3060)
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x3090)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3098)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ci.dll!CiValidateFileObject"])
            a.fail_if_nonzero_eax(1, "epilog")
            _load_dword_rva(a, RAX, 0x3098)
            _fail_if_ne_imm32(a, 0x800C, 2)  # CALG_SHA_256
            _load_dword_rva(a, RAX, 0x3000)
            _fail_if_ne_imm32(a, 0x30, 30)  # PolicyInfo.Size == 0x30
            _load_qword_rva(a, R12, 0x3010)  # R12 = PolicyInfo.pCertChainInfo
            a.mov_reg_reg(RAX, R12)
            a.fail_if_zero(31, "epilog")
            a.emit(b"\x41\x8B\x04\x24")  # mov eax, [r12] (BufferSize)
            a.emit(b"\x83\xF8\x48")      # cmp eax, 0x48
            a.emit(b"\x73")              # jae _hdr_sz_ok
            _jae_pos = len(a.buf)
            a.emit(b"\x00")
            a.mov_reg_imm64(RAX, 0xC0000E20)
            a.jmp_label("epilog")
            a.buf[_jae_pos] = len(a.buf) - (_jae_pos + 1)
            a.emit(b"\x41\x8B\x44\x24\x30")  # mov eax, [r12 + 0x30] (NumberOfCertChainMembers)
            a.fail_if_zero(33, "epilog")
            a.emit(b"\x4D\x8B\x6C\x24\x28")  # mov r13, [r12 + 0x28] (PtrToCertChainMembers)
            a.mov_reg_reg(RAX, R13)
            a.fail_if_zero(34, "epilog")
            a.emit(b"\x41\x8B\x45\x00")      # mov eax, [r13 + 0x00] (DigestIdentifier)
            _fail_if_ne_imm32(a, 0x800C, 35)
            a.emit(b"\x41\x8B\x45\x04")      # mov eax, [r13 + 0x04] (DigestSize)
            _fail_if_ne_imm32(a, 32, 36)

            # 2. CiFreePolicyInfo on both PolicyInfo and TimeStampPolicyInfo
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ci.dll!CiFreePolicyInfo"])
            a.lea_reg_rva(RCX, 0x3260)
            a.call_iat(iat["ci.dll!CiFreePolicyInfo"])
            _load_dword_rva(a, RAX, 0x3000)
            a.fail_if_nonzero_eax(37, "epilog")

            # 3. HalAllocateHardwareCounters & HalFreeHardwareCounters
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x30A0)
            a.call_iat(iat["HAL.dll!HalAllocateHardwareCounters"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x30A0)
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["HAL.dll!HalFreeHardwareCounters"])
            a.fail_if_nonzero_eax(5, "epilog")

            # 4. ZwAlertThread(-2)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFE)
            a.call_iat(iat["ZwAlertThread"])
            a.fail_if_nonzero_eax(6, "epilog")

            # 5. KeCpuPmu checks
            a.mov_reg_imm64(RCX, 17)  # PF_XSAVE_ENABLED
            a.call_iat(iat["ExIsProcessorFeaturePresent"])
            a.test_al_al()
            a.jnz("_pf_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("_pf_ok")

            a.mov_reg_imm64(RCX, 0xFF)
            a.call_iat(iat["RtlGetEnabledExtendedFeatures"])
            _fail_if_ne_imm32(a, 0x3, 8)

            a.mov_reg_imm64(RCX, 0x3)
            a.lea_reg_rva(RDX, 0x30B0)
            a.call_iat(iat["KeSaveExtendedProcessorState"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.lea_reg_rva(RCX, 0x30B0)
            a.call_iat(iat["KeRestoreExtendedProcessorState"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 2)
            a.call_iat(iat["KeSetHardwareCounterConfiguration"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.lea_reg_rva(RCX, 0x3130)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, 0x3160)
            a.call_iat(iat["KeQueryHardwareCounterConfiguration"])
            a.fail_if_nonzero_eax(12, "epilog")
            _load_dword_rva(a, RAX, 0x3160)
            _fail_if_ne_imm32(a, 2, 13)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryNodeMaximumProcessorCount"])
            a.fail_if_zero(14, "epilog")

            a.lea_reg_rva(RCX, 0x3170)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])
            a.lea_reg_rva(RCX, 0x3170)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KePulseEvent"])

            # 6. ObSeExt: SeLocateProcessImageName + SeAssignSecurity/SeDeassignSecurity
            a.call_iat(iat["IoGetCurrentProcess"])
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x31A0)
            a.call_iat(iat["SeLocateProcessImageName"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x31A0)
            a.fail_if_zero(16, "epilog")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x31B0)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x30, 0)
            a.call_iat(iat["SeAssignSecurity"])
            a.fail_if_nonzero_eax(17, "epilog")
            a.lea_reg_rva(RCX, 0x31B0)
            a.call_iat(iat["SeDeassignSecurity"])
            a.fail_if_nonzero_eax(18, "epilog")

            # 7. MmExExt: MmAllocateMdlForIoSpace + MmAdvanceMdl + MmQuerySystemSize + LUID + QueryVolumeInfo
            a.lea_reg_rva(RCX, 0x31C0)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x31D0)
            a.call_iat(iat["MmAllocateMdlForIoSpace"])
            a.fail_if_nonzero_eax(19, "epilog")
            a.mov_rax_rva64(0x31D0)
            a.fail_if_zero(20, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x100)
            a.call_iat(iat["MmAdvanceMdl"])

            a.call_iat(iat["MmQuerySystemSize"])
            _fail_if_ne_imm32(a, 2, 21)

            a.lea_reg_rva(RCX, 0x31E0)
            a.call_iat(iat["ZwAllocateLocallyUniqueId"])
            a.fail_if_nonzero_eax(22, "epilog")
            a.lea_reg_rva(RCX, 0x31E8)
            a.call_iat(iat["ZwAllocateLocallyUniqueId"])
            a.fail_if_nonzero_eax(23, "epilog")
            a.mov_rax_rva64(0x31E0)
            _load_qword_rva(a, R12, 0x31E8)
            a.cmp_rax_reg(R12)
            a.jnz("_luid_ok")
            a.mov_reg_imm64(RAX, 0xC0000E18)
            a.jmp_label("epilog")
            a.label("_luid_ok")

            a.mov_reg_imm64(RCX, 0x10)
            a.lea_reg_rva(RDX, 0x3200)
            a.lea_reg_rva(R8, 0x3220)
            a.mov_reg_imm64(R9, 0x40)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 5)  # FileFsAttributeInformation
            a.call_iat(iat["ZwQueryVolumeInformationFile"])
            a.fail_if_nonzero_eax(24, "epilog")

            # 8. Lazy per-site RDMSR (IA32_LSTAR = 0xC0000082) returns non-zero value
            a.mov_reg_imm64(RCX, 0xC0000082)
            a.emit(b"\x0F\x32")  # rdmsr -> EDX:EAX
            a.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")  # shl rdx, 32; or rax, rdx
            a.fail_if_zero(25, "epilog")

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x60)
            return 0x1000

        sys_bytes = _build_multi_dll_sys(dll_imports, code, bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_pmu_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0", f"summary={summary}")
            self.assertEqual(summary.get("seh_count", 0), 0, f"summary={summary}")
            self.assertEqual(summary.get("unimplemented_stubs", []), [], f"summary={summary}")

    def test_rtl_generic_ext_and_avl_full(self) -> None:
        imports = [
            "RtlIsNtDdiVersionAvailable",
            "RtlUpperChar",
            "RtlUpperString",
            "RtlHashUnicodeString",
            "RtlInitializeBitMap",
            "RtlFindClearRuns",
            "RtlFindNextForwardRunClear",
            "RtlFindLastBackwardRunClear",
            "RtlCmEncodeMemIoResource",
            "RtlCmDecodeMemIoResource",
            "RtlIoEncodeMemIoResource",
            "RtlIoDecodeMemIoResource",
            "RtlInitializeGenericTableAvl",
            "RtlLookupElementGenericTableFullAvl",
            "RtlInsertElementGenericTableFullAvl",
            "RtlSubtreePredecessor",
            "RtlSubtreeSuccessor",
            "RtlRealPredecessor",
            "RtlRealSuccessor",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
        ]
        data = bytearray(0x1000)
        drv_base = 0xFFFFF80100000000
        # +0x000: ANSI src "abc"
        data[0x000:0x004] = b"abc\x00"
        struct.pack_into("<HH4xQ", data, 0x010, 3, 4, drv_base + 0x3000)  # SRC ANSI_STRING
        struct.pack_into("<HH4xQ", data, 0x028, 0, 8, drv_base + 0x3040)  # DST ANSI_STRING
        # +0x050: UNICODE_STRING "Test"
        wstr = "Test".encode("utf-16le")
        data[0x070 : 0x070 + len(wstr)] = wstr
        struct.pack_into("<HH4xQ", data, 0x050, len(wstr), len(wstr) + 2, drv_base + 0x3070)
        # +0x090: Hash output (4B)
        # +0x0A0: Bitmap header (16B) + buffer (4B: bits 0..1 clear, 2..3 set, 4..7 clear, 8..31 set)
        struct.pack_into("<I", data, 0x0B0, 0xFFFFFF0C)
        # +0x0C0: RunArray (4 * 8B), +0x0F0: StartIdx out (4B)
        # +0x100: CM_PARTIAL_RESOURCE_DESCRIPTOR (20B), +0x120: OutStart (8B)
        # +0x130: IO_RESOURCE_DESCRIPTOR (32B), +0x160: Align/Min/Max (24B)
        # +0x200: RTL_AVL_TABLE (0x68B)
        # +0x280: Key1=20, +0x288: Key2=10, +0x290: Key3=30
        struct.pack_into("<Q", data, 0x280, 20)
        struct.pack_into("<Q", data, 0x288, 10)
        struct.pack_into("<Q", data, 0x290, 30)
        # +0x2A0: NodeOrParent (8B), +0x2A8: SearchResult (4B), +0x2AC: NewElem (1B)
        # +0x300: Manual Splay BST: root(+0x300) left=A(+0x320) right=B(+0x340)
        # RtlSplayLinks = {Parent, Left, Right}
        root_va, left_va, right_va = drv_base + 0x3300, drv_base + 0x3320, drv_base + 0x3340
        struct.pack_into("<QQQ", data, 0x300, root_va, left_va, right_va)
        struct.pack_into("<QQQ", data, 0x320, root_va, 0, 0)
        struct.pack_into("<QQQ", data, 0x340, root_va, 0, 0)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            # Tiny guest callbacks for AVL table:
            # cmp_cb(Table, First, Second): compare uint64 at *First vs *Second
            a.label("cmp_cb")
            a.emit(b"\x48\x8B\x02")  # mov rax, [rdx]
            a.emit(b"\x49\x3B\x00")  # cmp rax, [r8]
            a.emit(b"\x72\x0E")      # jb less (+2+6+6 = 14)
            a.emit(b"\x77\x06")      # ja greater (+6)
            a.emit(b"\xB8\x02\x00\x00\x00\xC3")  # GenericEqual = 2
            a.emit(b"\xB8\x01\x00\x00\x00\xC3")  # GenericGreaterThan = 1
            a.emit(b"\x31\xC0\xC3")              # GenericLessThan = 0

            # alloc_cb(Table, ByteSize)
            a.label("alloc_cb")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RDX, RDX)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(R8, 0x41564C54)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.add_rsp(0x28)
            a.ret()

            # free_cb(Table, Buf)
            a.label("free_cb")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.mov_reg_imm64(RDX, 0x41564C54)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.add_rsp(0x28)
            a.ret()

            entry = a.label("entry")
            _prolog(a, 0x50)

            # 1. Version
            a.mov_reg_imm64(RCX, 0x0A000000)
            a.call_iat(iat["RtlIsNtDdiVersionAvailable"])
            a.test_al_al()
            a.jnz("_ddi_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("_ddi_ok")

            # 2. RtlUpperChar('a') == 'A'
            a.mov_reg_imm64(RCX, ord("a"))
            a.call_iat(iat["RtlUpperChar"])
            _fail_if_ne_imm32(a, ord("A"), 2)

            # 3. RtlUpperString
            a.lea_reg_rva(RCX, 0x3028)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["RtlUpperString"])
            a.lea_reg_rva(R12, 0x3040)
            a.emit(b"\x41\x0F\xB6\x04\x24")  # movzx eax, byte ptr [r12]
            _fail_if_ne_imm32(a, ord("A"), 3)

            # 4. RtlHashUnicodeString
            a.lea_reg_rva(RCX, 0x3050)
            a.mov_reg_imm64(RDX, 1)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3090)
            a.call_iat(iat["RtlHashUnicodeString"])
            a.fail_if_nonzero_eax(4, "epilog")
            _load_dword_rva(a, RAX, 0x3090)
            a.fail_if_zero(5, "epilog")

            # 5. Bitmap runs
            a.lea_reg_rva(RCX, 0x30A0)
            a.lea_reg_rva(RDX, 0x30B0)
            a.mov_reg_imm64(R8, 32)
            a.call_iat(iat["RtlInitializeBitMap"])
            a.lea_reg_rva(RCX, 0x30A0)
            a.lea_reg_rva(RDX, 0x30C0)
            a.mov_reg_imm64(R8, 4)
            a.mov_reg_imm64(R9, 1)  # LocateLongestRuns = TRUE
            a.call_iat(iat["RtlFindClearRuns"])
            _fail_if_ne_imm32(a, 2, 6)  # 2 clear runs: [4,4] and [0,2]
            a.lea_reg_rva(RCX, 0x30A0)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x30F0)
            a.call_iat(iat["RtlFindNextForwardRunClear"])
            _fail_if_ne_imm32(a, 1, 7)
            a.lea_reg_rva(RCX, 0x30A0)
            a.mov_reg_imm64(RDX, 15)
            a.lea_reg_rva(R8, 0x30F0)
            a.call_iat(iat["RtlFindLastBackwardRunClear"])
            _fail_if_ne_imm32(a, 4, 8)

            # 6. CM / IO resource encode + decode roundtrip (40-bit large memory length)
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 3)  # CmResourceTypeMemory
            a.mov_reg_imm64(R8, 0x200000000)  # 8 GiB
            a.mov_reg_imm64(R9, 0xF0000000)
            a.call_iat(iat["RtlCmEncodeMemIoResource"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3120)
            a.call_iat(iat["RtlCmDecodeMemIoResource"])
            a.mov_reg_imm64(R12, 0x200000000)
            a.cmp_rax_reg(R12)
            a.jz("_cm_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("_cm_ok")

            a.lea_reg_rva(RCX, 0x3130)
            a.mov_reg_imm64(RDX, 3)
            a.mov_reg_imm64(R8, 0x10000)
            a.mov_reg_imm64(R9, 0x1000)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0x100000)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0x1FFFFF)
            a.call_iat(iat["RtlIoEncodeMemIoResource"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.lea_reg_rva(RCX, 0x3130)
            a.lea_reg_rva(RDX, 0x3160)
            a.lea_reg_rva(R8, 0x3168)
            a.lea_reg_rva(R9, 0x3170)
            a.call_iat(iat["RtlIoDecodeMemIoResource"])
            _fail_if_ne_imm32(a, 0x10000, 12)

            # 7. AVL Full lookup + insert
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "cmp_cb")
            a.lea_reg_label(R8, "alloc_cb")
            a.lea_reg_label(R9, "free_cb")
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            a.call_iat(iat["RtlInitializeGenericTableAvl"])

            for step_i, key_rva in ((13, 0x3280), (14, 0x3288), (15, 0x3290)):
                a.lea_reg_rva(RCX, 0x3200)
                a.lea_reg_rva(RDX, key_rva)
                a.lea_reg_rva(R8, 0x32A0)
                a.lea_reg_rva(R9, 0x32A8)
                a.call_iat(iat["RtlLookupElementGenericTableFullAvl"])
                a.lea_reg_rva(RCX, 0x3200)
                a.lea_reg_rva(RDX, key_rva)
                a.mov_reg_imm64(R8, 8)
                a.lea_reg_rva(R9, 0x32AC)
                a.mov_rax_rva64(0x32A0)
                a.mov_rsp_off_reg(0x20, RAX)
                _load_dword_rva(a, RAX, 0x32A8)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["RtlInsertElementGenericTableFullAvl"])
                a.fail_if_zero(step_i, "epilog")

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3288)
            a.lea_reg_rva(R8, 0x32A0)
            a.lea_reg_rva(R9, 0x32A8)
            a.call_iat(iat["RtlLookupElementGenericTableFullAvl"])
            a.fail_if_zero(16, "epilog")
            _load_dword_rva(a, RAX, 0x32A8)
            _fail_if_ne_imm32(a, 1, 17)  # TableFoundNode

            # 8. Splay predecessor / successor
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["RtlSubtreePredecessor"])
            a.lea_reg_rva(R12, 0x3320)
            a.cmp_rax_reg(R12)
            a.jz("_sp1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("epilog")
            a.label("_sp1_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["RtlSubtreeSuccessor"])
            a.lea_reg_rva(R12, 0x3340)
            a.cmp_rax_reg(R12)
            a.jz("_sp2_ok")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("epilog")
            a.label("_sp2_ok")

            a.lea_reg_rva(RCX, 0x3320)
            a.call_iat(iat["RtlRealSuccessor"])
            a.lea_reg_rva(R12, 0x3300)
            a.cmp_rax_reg(R12)
            a.jz("_sp3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E14)
            a.jmp_label("epilog")
            a.label("_sp3_ok")

            a.lea_reg_rva(RCX, 0x3340)
            a.call_iat(iat["RtlRealPredecessor"])
            a.lea_reg_rva(R12, 0x3300)
            a.cmp_rax_reg(R12)
            a.jz("_sp4_ok")
            a.mov_reg_imm64(RAX, 0xC0000E15)
            a.jmp_label("epilog")
            a.label("_sp4_ok")

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x50)
            return entry

        sys_bytes = build_synthetic_sys(imports, code, bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_rtl_gen_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0", f"summary={summary}")
            self.assertEqual(summary.get("seh_count", 0), 0, f"summary={summary}")
            self.assertEqual(summary.get("unimplemented_stubs", []), [], f"summary={summary}")

    def test_concurrent_worker_and_ipi_broadcast(self) -> None:
        imports = [
            "PsCreateSystemThread",
            "KeIpiGenericCall",
            "KeDelayExecutionThread",
            "ZwAlertThread",
            "ZwWaitForSingleObject",
            "ZwClose",
        ]
        data = bytearray(0x1000)
        # +0x000: ThreadHandle (8B)
        # +0x010: StopFlag (8B)
        # +0x020: IpiCount (8B)
        # +0x030: DelayInterval = -100000 (10ms)
        struct.pack_into("<q", data, 0x030, -100000)
        # +0x040: WaitTimeout = -5000000 (500ms)
        struct.pack_into("<q", data, 0x040, -5000000)
        # +0x050: ReadScratch (8B)
        struct.pack_into("<Q", data, 0x050, 0x1122334455667788)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            # worker_fn(ctx): loop reading [0x3050], calling KeDelayExecutionThread(0, 1, &delay), until [0x3010] != 0
            a.label("worker_fn")
            _prolog(a, 0x40)
            a.label("_wloop")
            a.mov_rax_rva64(0x3010)
            a.test_rax_rax()
            a.jnz("_wdone")
            a.mov_rax_rva64(0x3050)
            a.xor_reg_reg(RCX)  # KernelMode
            a.mov_reg_imm64(RDX, 1)  # Alertable = TRUE
            a.lea_reg_rva(R8, 0x3030)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.cmp_eax_imm32(0x00000101)  # STATUS_ALERTED
            a.jz("_wdone")
            a.jmp_label("_wloop")
            a.label("_wdone")
            a.xor_reg_reg(RAX)
            _epilog(a, "_wepi", 0x40)

            # ipi_cb(ctx): lock inc qword ptr [0x3020]; xor eax, eax; ret
            a.label("ipi_cb")
            a.lea_reg_rva(RAX, 0x3020)
            a.emit(b"\xF0\x48\xFF\x00")  # lock inc qword ptr [rax]
            a.xor_reg_reg(RAX)
            a.ret()

            entry = a.label("entry")
            _prolog(a, 0x50)

            # PsCreateSystemThread(&ThrH, 0x1FFFFF, NULL, NULL, NULL, worker_fn, NULL)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            _mov_rsp_off_imm64_via_rax(a, 0x30, 0)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(R12, RAX)  # ThrH

            # Fire KeIpiGenericCall 3 times while worker thread runs concurrently
            for _ in range(3):
                a.lea_reg_label(RCX, "ipi_cb")
                a.xor_reg_reg(RDX)
                a.call_iat(iat["KeIpiGenericCall"])

            # Verify IPI callback ran across CPUs
            a.mov_rax_rva64(0x3020)
            a.fail_if_zero(2, "epilog")

            # Stop and alert worker, wait, close
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3010)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwAlertThread"])

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3040)
            a.call_iat(iat["ZwWaitForSingleObject"])

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x50)
            return entry

        sys_bytes = build_synthetic_sys(imports, code, bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_ipi_race_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "4"])
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0", f"summary={summary}")
            self.assertEqual(summary.get("seh_count", 0), 0, f"summary={summary}")
            self.assertEqual(summary.get("unimplemented_stubs", []), [], f"summary={summary}")


if __name__ == "__main__":
    unittest.main()
