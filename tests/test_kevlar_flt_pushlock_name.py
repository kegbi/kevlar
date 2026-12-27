#!/usr/bin/env python3
"""Unit tests for FltMgr PushLocks, File Name Information, and Legacy FS Filter / UNC / MUP APIs."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RCX, RDX, R8, R9, R10, R12, R13, Asm64, KevlarTestBase
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RCX, RDX, R8, R9, R10, R12, R13, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]

DATA_RVA, DATA_SIZE = 0x6000, 0x4000
STATUS_INVALID_PARAMETER = 0xC000000D


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


def _expect_eax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_{code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _emit_mem_disp8(a: Asm64, base_reg: int, off: int) -> None:
    """Emit ModRM (+ optional SIB for RSP/R12) + disp8 for [base_reg + off]."""
    rm = base_reg & 7
    if rm == 4:
        a.emit(bytes([0x24, off & 0xFF]))
    else:
        a.emit(bytes([off & 0xFF]))


def _expect_u16_eq(a: Asm64, base_reg: int, off: int, expected: int, code: int, epilog: str) -> None:
    """Compare *(uint16_t*)(base_reg + off) against expected; fail with 0xC0000E00 + code."""
    ok = f"_u16_{code}_{len(a.buf)}"
    rex = 0x41 if base_reg >= 8 else 0x40
    # movzx eax, word ptr [base_reg + disp8]
    a.emit(bytes([rex, 0x0F, 0xB7, 0x40 | (base_reg & 7)]))
    _emit_mem_disp8(a, base_reg, off)
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _expect_us_matches_str(
    a: Asm64,
    info_reg: int,
    us_off: int,
    expected: str,
    code: int,
    epilog: str,
) -> None:
    """Verify UNICODE_STRING at [info_reg + us_off] has exact byte length and UTF-16LE contents."""
    exp_bytes = expected.encode("utf-16le")
    _expect_u16_eq(a, info_reg, us_off, len(exp_bytes), code, epilog)
    if not exp_bytes:
        return
    # mov r10, [info_reg + us_off + 8]  (Buffer pointer)
    rex = 0x4D if info_reg >= 8 else 0x4C
    a.emit(bytes([rex, 0x8B, 0x50 | (info_reg & 7)]))
    _emit_mem_disp8(a, info_reg, us_off + 8)
    for idx in range(0, len(exp_bytes), 2):
        want = struct.unpack_from("<H", exp_bytes, idx)[0]
        # movzx eax, word ptr [r10 + idx]
        if idx < 0x80:
            a.emit(bytes([0x41, 0x0F, 0xB7, 0x42, idx]))
        else:
            a.emit(b"\x41\x0F\xB7\x82" + struct.pack("<I", idx))
        ok = f"_wc_{code}_{idx}_{len(a.buf)}"
        a.cmp_eax_imm32(want)
        a.jz(ok)
        a.mov_reg_imm64(RAX, 0xC0000E00 + code)
        a.jmp_label(epilog)
        a.label(ok)


def _expect_al(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_al_{code}_{len(a.buf)}"
    a.emit(b"\x0F\xB6\xC0")  # movzx eax, al
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + code)
    a.jmp_label(epilog)
    a.label(ok)


class TestFltPushLockNameAndLegacyFs(KevlarTestBase):
    def _run_sys(self, raw_sys: bytes, name: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), raw_sys, driver_name=name)
        self.assertEqual(cp.returncode, 0, f"{name} rc={cp.returncode}\n{cp.stdout}\n{cp.stderr}")
        self.assertEqual(
            int(summary["driver_entry_status"], 16),
            0,
            f"{name} status={summary['driver_entry_status']}\n{cp.stdout}\n{cp.stderr}",
        )

    def test_01_pushlock_lifecycle_and_critical_region(self) -> None:
        flt_imports = [
            "FltInitializePushLock",
            "FltDeletePushLock",
            "FltAcquirePushLockExclusive",
            "FltAcquirePushLockExclusiveEx",
            "FltAcquirePushLockShared",
            "FltAcquirePushLockSharedEx",
            "FltReleasePushLock",
            "FltReleasePushLockEx",
            "FltGetRoutineAddress",
        ]
        nt_imports = [
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegion",
            "KeAreApcsDisabled",
        ]
        data = bytearray(DATA_SIZE)
        lock_off = 0x000
        struct.pack_into("<Q", data, lock_off, 0xDEADBEEFCAFEBABE)
        rname_off = 0x040
        rname = b"FltAcquirePushLockExclusive\x00"
        data[rname_off : rname_off + len(rname)] = rname
        lock_rva = DATA_RVA + lock_off
        rname_rva = DATA_RVA + rname_off

        def code(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.sub_rsp(0x38)

            # Initialize zeroes dirty push lock
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltInitializePushLock"])
            a.mov_rax_rva64(lock_rva)
            a.test_rax_rax()
            ok0 = "init_zero"
            a.jz(ok0)
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label(ok0)

            # Null pointer safety leaves APCs enabled
            for fn in (
                "FltInitializePushLock",
                "FltAcquirePushLockExclusive",
                "FltReleasePushLock",
                "FltDeletePushLock",
            ):
                a.xor_reg_reg(RCX)
                a.call_iat(iat[fn])
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltAcquirePushLockSharedEx"])
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltReleasePushLockEx"])
            a.lea_reg_rva(RCX, lock_rva + 1)  # unaligned pointer rejected safely
            a.call_iat(iat["FltAcquirePushLockExclusive"])
            a.lea_reg_rva(RCX, lock_rva + 3)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltAcquirePushLockSharedEx"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 0, 2, "epilog")

            # AcquireExclusive sets lock bit & disables APCs; Release restores both
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltAcquirePushLockExclusive"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 3, "epilog")
            a.mov_rax_rva64(lock_rva)
            a.emit(b"\x48\x83\xE0\x01")  # and rax, 1
            _expect_eax(a, 1, 4, "epilog")
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltReleasePushLock"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 0, 5, "epilog")
            a.mov_rax_rva64(lock_rva)
            a.test_rax_rax()
            ok5 = "rel_zero"
            a.jz(ok5)
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label(ok5)

            # Nested SharedEx + ReleaseEx
            a.lea_reg_rva(RCX, lock_rva)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltAcquirePushLockSharedEx"])
            a.lea_reg_rva(RCX, lock_rva)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltAcquirePushLockSharedEx"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 7, "epilog")
            a.lea_reg_rva(RCX, lock_rva)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltReleasePushLockEx"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 8, "epilog")
            a.lea_reg_rva(RCX, lock_rva)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["FltReleasePushLockEx"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 0, 9, "epilog")

            # Critical-region nesting with KeEnterCriticalRegion / KeLeaveCriticalRegion
            a.call_iat(iat["KeEnterCriticalRegion"])
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltAcquirePushLockExclusive"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 10, "epilog")
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltReleasePushLock"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 11, "epilog")
            a.call_iat(iat["KeLeaveCriticalRegion"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 0, 12, "epilog")

            # FltGetRoutineAddress returns callable sentinel for FltAcquirePushLockExclusive
            a.lea_reg_rva(RCX, rname_rva)
            a.call_iat(iat["FltGetRoutineAddress"])
            a.test_rax_rax()
            ok_ra = "ra_ok"
            a.jnz(ok_ra)
            a.mov_reg_imm64(RAX, 0xC0000E0D)
            a.jmp_label("epilog")
            a.label(ok_ra)
            a.lea_reg_rva(RCX, lock_rva)
            a.call_rax()
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 1, 14, "epilog")
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltReleasePushLock"])
            a.call_iat(iat["KeAreApcsDisabled"])
            _expect_al(a, 0, 15, "epilog")

            # Delete push lock
            a.lea_reg_rva(RCX, lock_rva)
            a.call_iat(iat["FltDeletePushLock"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.ret()
            return entry

        raw = build_multi_dll_sys([("fltmgr.sys", flt_imports), ("ntoskrnl.exe", nt_imports)], code, bytes(data))
        self._run_sys(raw, "flt_pushlock_test.sys")

    def test_02_file_name_information_parsing_and_refcount(self) -> None:
        flt_imports = [
            "FltGetFileNameInformation",
            "FltGetFileNameInformationUnsafe",
            "FltParseFileNameInformation",
            "FltReferenceFileNameInformation",
            "FltReleaseFileNameInformation",
        ]
        data = bytearray(DATA_SIZE)
        std_path = r"\Device\HarddiskVolume3\dir\sub.v1\report.final.txt:Zone.Identifier"
        unc_path = r"\Device\Mup\srv\share\dir\.hidden"
        dotdir_path = r"\Device\HarddiskVolume3\dir.with.dot\noext"

        std_str_off, unc_str_off, dot_str_off = 0x400, 0x600, 0x800
        std_len = _put_wstr(data, std_str_off, std_path)
        unc_len = _put_wstr(data, unc_str_off, unc_path)
        dot_len = _put_wstr(data, dot_str_off, dotdir_path)

        fo_std_off, fo_unc_off, fo_dot_off = 0x000, 0x100, 0x200
        for fo_off in (fo_std_off, fo_unc_off, fo_dot_off):
            struct.pack_into("<HH", data, fo_off, 5, 0xD8)

        cbd_off, iopb_off = 0x300, 0x380
        out_info_off = 0x3E0
        fo_std_rva, fo_unc_rva, fo_dot_rva = DATA_RVA + fo_std_off, DATA_RVA + fo_unc_off, DATA_RVA + fo_dot_off
        cbd_rva, iopb_rva, out_info_rva = DATA_RVA + cbd_off, DATA_RVA + iopb_off, DATA_RVA + out_info_off

        def code(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x38)

            # Null argument checks -> STATUS_INVALID_PARAMETER
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FltGetFileNameInformationUnsafe"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 1, "epilog")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["FltGetFileNameInformation"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 2, "epilog")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["FltParseFileNameInformation"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 3, "epilog")

            # Prepare _FILE_OBJECT.FileName (offset 0x58) for all three paths
            _init_us(a, fo_std_rva + 0x58, DATA_RVA + std_str_off, std_len)
            _init_us(a, fo_unc_rva + 0x58, DATA_RVA + unc_str_off, unc_len)
            _init_us(a, fo_dot_rva + 0x58, DATA_RVA + dot_str_off, dot_len)

            # 1) Standard volume path + :stream + extension via FltGetFileNameInformationUnsafe
            a.lea_reg_rva(RCX, fo_std_rva)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x101)
            a.lea_reg_rva(R9, out_info_rva)
            a.call_iat(iat["FltGetFileNameInformationUnsafe"])
            _expect_eax(a, 0, 10, "epilog")
            a.mov_rax_rva64(out_info_rva)
            a.mov_reg_reg(R12, RAX)
            # NamesParsed must be 0 before FltParseFileNameInformation
            _expect_u16_eq(a, R12, 0x02, 0x0000, 11, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltParseFileNameInformation"])
            _expect_eax(a, 0, 12, "epilog")
            _expect_u16_eq(a, R12, 0x02, 0x000F, 13, "epilog")
            _expect_us_matches_str(a, R12, 0x18, r"\Device\HarddiskVolume3", 14, "epilog")
            _expect_us_matches_str(a, R12, 0x28, "", 15, "epilog")
            _expect_us_matches_str(a, R12, 0x38, "txt", 16, "epilog")
            _expect_us_matches_str(a, R12, 0x48, ":Zone.Identifier", 17, "epilog")
            _expect_us_matches_str(a, R12, 0x58, "report.final.txt:Zone.Identifier", 18, "epilog")
            _expect_us_matches_str(a, R12, 0x68, "\\dir\\sub.v1\\", 19, "epilog")

            # Refcount + double/extra release + NULL release safety
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltReferenceFileNameInformation"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltReleaseFileNameInformation"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltReleaseFileNameInformation"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltReleaseFileNameInformation"])  # extra release
            a.xor_reg_reg(RCX)
            a.call_iat(iat["FltReleaseFileNameInformation"])  # null release

            # 2) UNC path \Device\Mup\srv\share\dir\.hidden
            a.lea_reg_rva(RCX, fo_unc_rva)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x101)
            a.lea_reg_rva(R9, out_info_rva)
            a.call_iat(iat["FltGetFileNameInformationUnsafe"])
            _expect_eax(a, 0, 20, "epilog")
            a.mov_rax_rva64(out_info_rva)
            a.mov_reg_reg(R13, RAX)
            _expect_u16_eq(a, R13, 0x02, 0x0000, 21, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["FltParseFileNameInformation"])
            _expect_eax(a, 0, 22, "epilog")
            _expect_u16_eq(a, R13, 0x02, 0x000F, 23, "epilog")
            _expect_us_matches_str(a, R13, 0x18, r"\Device\Mup", 24, "epilog")
            _expect_us_matches_str(a, R13, 0x28, r"\srv\share", 25, "epilog")
            _expect_us_matches_str(a, R13, 0x38, "", 26, "epilog")
            _expect_us_matches_str(a, R13, 0x48, "", 27, "epilog")
            _expect_us_matches_str(a, R13, 0x58, ".hidden", 28, "epilog")
            _expect_us_matches_str(a, R13, 0x68, "\\dir\\", 29, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["FltReleaseFileNameInformation"])

            # 3) Dot in ParentDir does NOT become Extension; via FltGetFileNameInformation (CBD -> IOPB)
            a.lea_reg_rva(RAX, iopb_rva)
            a.mov_rva64_rax(cbd_rva + 0x10)  # CBD.Iopb
            a.lea_reg_rva(RAX, fo_dot_rva)
            a.mov_rva64_rax(iopb_rva + 0x08)  # IOPB.TargetFileObject
            a.lea_reg_rva(RCX, cbd_rva)
            a.mov_reg_imm64(RDX, 0x102)
            a.lea_reg_rva(R8, out_info_rva)
            a.call_iat(iat["FltGetFileNameInformation"])
            _expect_eax(a, 0, 30, "epilog")
            a.mov_rax_rva64(out_info_rva)
            a.mov_reg_reg(R12, RAX)
            _expect_u16_eq(a, R12, 0x02, 0x0000, 31, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltParseFileNameInformation"])
            _expect_eax(a, 0, 32, "epilog")
            _expect_u16_eq(a, R12, 0x02, 0x000F, 33, "epilog")
            _expect_us_matches_str(a, R12, 0x38, "", 34, "epilog")
            _expect_us_matches_str(a, R12, 0x58, "noext", 35, "epilog")
            _expect_us_matches_str(a, R12, 0x68, "\\dir.with.dot\\", 36, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltReleaseFileNameInformation"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return entry

        raw = build_multi_dll_sys([("fltmgr.sys", flt_imports)], code, bytes(data))
        self._run_sys(raw, "flt_filename_test.sys")

    def test_03_legacy_fs_filter_and_unc_mup(self) -> None:
        nt_imports = [
            "IoRegisterFileSystem",
            "IoUnregisterFileSystem",
            "FsRtlRegisterFileSystemFilterCallbacks",
            "FsRtlRegisterUncProviderEx",
            "FsRtlDeregisterUncProvider",
            "FsRtlRegisterMupCalls",
        ]
        data = bytearray(DATA_SIZE)
        dev_off = 0x000
        struct.pack_into("<HH", data, dev_off, 3, 0x148)
        struct.pack_into("<I", data, dev_off + 0x30, 0x00000084)  # DO_DEVICE_INITIALIZING | DO_BUFFERED_IO

        cb_bad_off, cb_68_off, cb_78_off, cb_big_off = 0x200, 0x300, 0x400, 0x500
        struct.pack_into("<I", data, cb_bad_off, 0x20)
        struct.pack_into("<I", data, cb_68_off, 0x68)
        struct.pack_into("<I", data, cb_78_off, 0x78)
        struct.pack_into("<I", data, cb_big_off, 0x104)

        redir_str_off = 0x700
        redir_len = _put_wstr(data, redir_str_off, r"\Device\SynthRedir")
        redir_us_off = 0x760
        mup_h1_off, mup_h2_off = 0x780, 0x788
        mup_calls_off = 0x800
        struct.pack_into("<Q", data, mup_calls_off, 0x0001000800000040)

        dev_rva = DATA_RVA + dev_off
        cb_bad_rva, cb_68_rva, cb_78_rva, cb_big_rva = (
            DATA_RVA + cb_bad_off,
            DATA_RVA + cb_68_off,
            DATA_RVA + cb_78_off,
            DATA_RVA + cb_big_off,
        )
        redir_us_rva = DATA_RVA + redir_us_off
        mup_h1_rva, mup_h2_rva = DATA_RVA + mup_h1_off, DATA_RVA + mup_h2_off
        mup_calls_rva = DATA_RVA + mup_calls_off

        def code(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # IoRegisterFileSystem clears DO_DEVICE_INITIALIZING (0x80) while preserving 0x04
            a.lea_reg_rva(RCX, dev_rva)
            a.call_iat(iat["IoRegisterFileSystem"])
            a.lea_reg_rva(R10, dev_rva + 0x30)
            a.emit(b"\x41\x8B\x02")  # mov eax, [r10]
            _expect_eax(a, 0x04, 1, "epilog")
            a.lea_reg_rva(RCX, dev_rva)
            a.call_iat(iat["IoUnregisterFileSystem"])
            a.lea_reg_rva(RCX, dev_rva)
            a.call_iat(iat["IoUnregisterFileSystem"])  # idempotent
            a.xor_reg_reg(RCX)
            a.call_iat(iat["IoUnregisterFileSystem"])  # null safe

            # FsRtlRegisterFileSystemFilterCallbacks size checks
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, cb_bad_rva)
            a.call_iat(iat["FsRtlRegisterFileSystemFilterCallbacks"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 2, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, cb_big_rva)
            a.call_iat(iat["FsRtlRegisterFileSystemFilterCallbacks"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 3, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, cb_68_rva)
            a.call_iat(iat["FsRtlRegisterFileSystemFilterCallbacks"])
            _expect_eax(a, 0, 4, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, cb_78_rva)
            a.call_iat(iat["FsRtlRegisterFileSystemFilterCallbacks"])
            _expect_eax(a, 0, 5, "epilog")

            # FsRtlRegisterUncProviderEx monotonic handles + deregister
            _init_us(a, redir_us_rva, DATA_RVA + redir_str_off, redir_len)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FsRtlRegisterUncProviderEx"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 6, "epilog")

            a.lea_reg_rva(RCX, mup_h1_rva)
            a.lea_reg_rva(RDX, redir_us_rva)
            a.lea_reg_rva(R8, dev_rva)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FsRtlRegisterUncProviderEx"])
            _expect_eax(a, 0, 7, "epilog")

            a.lea_reg_rva(RCX, mup_h2_rva)
            a.lea_reg_rva(RDX, redir_us_rva)
            a.lea_reg_rva(R8, dev_rva)
            a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["FsRtlRegisterUncProviderEx"])
            _expect_eax(a, 0, 8, "epilog")

            # Verify h1 == 0x4D55500000000001 and h2 > h1
            a.mov_rax_rva64(mup_h1_rva)
            a.mov_reg_imm64(R10, 0x4D55500000000001)
            a.cmp_rax_reg(R10)
            ok_h1 = "h1_ok"
            a.jz(ok_h1)
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label(ok_h1)

            a.mov_rax_rva64(mup_h2_rva)
            a.mov_reg_imm64(R10, 0x4D55500000000002)
            a.cmp_rax_reg(R10)
            ok_h2 = "h2_ok"
            a.jz(ok_h2)
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label(ok_h2)

            a.mov_rax_rva64(mup_h1_rva)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FsRtlDeregisterUncProvider"])
            a.mov_rax_rva64(mup_h1_rva)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FsRtlDeregisterUncProvider"])  # idempotent
            a.mov_rax_rva64(mup_h2_rva)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FsRtlDeregisterUncProvider"])

            # FsRtlRegisterMupCalls: null fails, valid succeeds, repeat idempotent
            a.xor_reg_reg(RCX)
            a.call_iat(iat["FsRtlRegisterMupCalls"])
            _expect_eax(a, STATUS_INVALID_PARAMETER, 11, "epilog")

            a.lea_reg_rva(RCX, mup_calls_rva)
            a.call_iat(iat["FsRtlRegisterMupCalls"])
            _expect_eax(a, 0, 12, "epilog")

            a.lea_reg_rva(RCX, mup_calls_rva)
            a.call_iat(iat["FsRtlRegisterMupCalls"])
            _expect_eax(a, 0, 13, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            return entry

        raw = build_multi_dll_sys([("ntoskrnl.exe", nt_imports)], code, bytes(data))
        self._run_sys(raw, "legacy_fs_filter_test.sys")


if __name__ == "__main__":
    unittest.main()
