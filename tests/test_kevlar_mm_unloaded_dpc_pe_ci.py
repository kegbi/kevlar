#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for DPC broadcast sync, SList/rundown,
PE directory lookup, session-space section mapping, object/system query APIs,
EA helpers, ETW enable, Code Integrity helpers, and RegisterWithPrefixes auditing."""
from __future__ import annotations

import json
import struct
import subprocess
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
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from .test_kevlar_wdf_kmdf_runtime import DATA_RVA as MULTI_DATA_RVA, build_multi_dll_sys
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
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from test_kevlar_wdf_kmdf_runtime import DATA_RVA as MULTI_DATA_RVA, build_multi_dll_sys  # type: ignore[no-redef]

_TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
_KEVLAR_SRC_DIR = Path(__file__).resolve().parents[1] / "KEVLAR"


def _prolog(a: Asm64, stack_sz: int = 0x70) -> None:
    for r in (RBX, RSI, RDI, R12, R13):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x70) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0001000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_al_ne(a: Asm64, expected: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_alok_{step}_{len(a.buf)}"
    a.emit(bytes([0x3C, expected & 0xFF]))
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0001000 + step)
    a.jmp_label(epilog)
    a.label(ok)


class TestMmUnloadedDpcPeCi(KevlarTestBase):
    def test_dpc_slist_pe_dir_and_process_queries(self) -> None:
        imports = [
            "PsGetCurrentProcess",
            "PsGetCurrentThread",
            "PsGetCurrentProcessWow64Process",
            "PsGetThreadExitStatus",
            "PsGetProcessSessionId",
            "PsIsProtectedProcessLight",
            "PsSetContextThread",
            "ObFindHandleForObject",
            "FirstEntrySList",
            "ExCleanupRundownProtectionCacheAware",
            "RtlImageDirectoryEntryToData",
            "KeGenericCallDpc",
            "KeSignalCallDpcDone",
            "KeSignalCallDpcSynchronize",
        ]
        data = bytearray(0x400)
        slist_rva = 0x3000
        # SLIST_HEADER: Region at +8 holds pointer aligned to 16 with low 4 flag bits set
        struct.pack_into("<Q", data, 0x08, 0xFFFFB00012345675)
        ctx_rva = 0x3020
        handle_rva = 0x3060
        struct.pack_into("<Q", data, 0x60, 0xDEADBEEF)
        dir_sz_rva = 0x3068
        dpc_hit_rva = 0x3070

        def build_code_exact(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            a.mov_reg_reg(R12, RCX)

            a.call_iat(iat["PsGetCurrentProcess"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.call_iat(iat["PsGetCurrentThread"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RSI, RAX)

            a.call_iat(iat["PsGetCurrentProcessWow64Process"])

            a.mov_reg_reg(RCX, RSI)
            a.call_iat(iat["PsGetThreadExitStatus"])
            _fail_if_ne_imm32(a, 0x103, 3)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PsGetProcessSessionId"])
            _fail_if_ne_imm32(a, 0, 4)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PsIsProtectedProcessLight"])
            _fail_if_al_ne(a, 0, 5)

            a.mov_reg_reg(RCX, RSI)
            a.lea_reg_rva(RDX, ctx_rva)
            a.xor_reg_reg(R8)
            a.call_iat(iat["PsSetContextThread"])
            _fail_if_ne_imm32(a, 0, 6)

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, handle_rva)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ObFindHandleForObject"])
            _fail_if_al_ne(a, 0, 7)
            a.mov_rax_rva64(handle_rva)
            a.emit(b"\x48\x85\xC0")
            a.jz("hclear_ok")
            a.mov_reg_imm64(RAX, 0xC0001008)
            a.jmp_label("epilog")
            a.label("hclear_ok")

            a.lea_reg_rva(RCX, slist_rva)
            a.call_iat(iat["FirstEntrySList"])
            a.mov_reg_imm64(RCX, 0xFFFFB00012345670)
            a.emit(b"\x48\x39\xC8")
            a.jz("slist_ok")
            a.mov_reg_imm64(RAX, 0xC0001009)
            a.jmp_label("epilog")
            a.label("slist_ok")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["ExCleanupRundownProtectionCacheAware"])

            a.emit(b"\x49\x8B\x4C\x24\x18")
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.lea_reg_rva(R9, dir_sz_rva)
            a.call_iat(iat["RtlImageDirectoryEntryToData"])
            a.fail_if_zero(10, "epilog")
            a.lea_reg_rva(R10, dir_sz_rva)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 40, 11)

            a.lea_reg_rva(RCX, 0x1000)  # dpc_cb placed before DriverEntry
            a.lea_reg_rva(RDX, dpc_hit_rva)
            a.call_iat(iat["KeGenericCallDpc"])
            a.lea_reg_rva(R10, dpc_hit_rva)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 1, 12)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return a.labels["entry"]

        def build_with_dpc_first(a: Asm64, iat: dict[str, int]) -> int:
            a.label("dpc_cb")
            a.sub_rsp(0x28)
            a.emit(b"\x48\x89\x54\x24\x30")
            a.emit(b"\x4C\x89\x44\x24\x38")
            a.emit(b"\x4C\x89\x4C\x24\x40")
            a.emit(b"\x48\x8B\x4C\x24\x40")
            a.call_iat(iat["KeSignalCallDpcSynchronize"])
            a.emit(b"\x48\x8B\x4C\x24\x38")
            a.call_iat(iat["KeSignalCallDpcDone"])
            a.emit(b"\x48\x8B\x4C\x24\x30")
            a.emit(b"\xC7\x01\x01\x00\x00\x00")
            a.add_rsp(0x28)
            a.ret()

            a.label("entry")
            build_code_exact(a, iat)
            return a.labels["entry"]

        sys_bytes = build_synthetic_sys(imports, build_with_dpc_first, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("0 native_fallback", log_text)
            self.assertIn("Patched MmUnloadedDrivers", log_text)

    def test_section_mm_zw_fsrtl_etw_and_ci_exports(self) -> None:
        dll_imports = [
            (
                "ntoskrnl.exe",
                [
                    "MmCreateSection",
                    "MmMapViewInSessionSpace",
                    "MmUnmapViewInSessionSpace",
                    "MmMapMemoryDumpMdl",
                    "ZwQueryObject",
                    "ZwSetSystemInformation",
                    "ZwDisplayString",
                    "ZwUnloadDriver",
                    "FsRtlQueryKernelEaFile",
                    "FsRtlSetKernelEaFile",
                    "EtwEnableTrace",
                ],
            ),
            ("CI.dll", ["CiCheckSignedFile", "CiVerifyHashInCatalog"]),
        ]

        sec_rva = MULTI_DATA_RVA
        view_rva = MULTI_DATA_RVA + 0x08
        view_sz_rva = MULTI_DATA_RVA + 0x10
        mdl_rva = MULTI_DATA_RVA + 0x20
        obj_buf_rva = MULTI_DATA_RVA + 0x60
        ret_len_rva = MULTI_DATA_RVA + 0xF0
        ea_len_rva = MULTI_DATA_RVA + 0xF8
        us_rva = MULTI_DATA_RVA + 0x100
        str_rva = MULTI_DATA_RVA + 0x110
        pi_rva = MULTI_DATA_RVA + 0x140
        sig_time_rva = MULTI_DATA_RVA + 0x180

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # Init view size = 0x2000
            a.lea_reg_rva(R10, view_sz_rva)
            a.emit(b"\x49\xC7\x02\x00\x20\x00\x00")

            # MmCreateSection(&sec, ...)
            a.lea_reg_rva(RCX, sec_rva)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            for off in (0x20, 0x28, 0x30, 0x38):
                a.mov_rsp_off_reg(off, RAX)
            a.call_iat(iat["MmCreateSection"])
            _fail_if_ne_imm32(a, 0, 1)

            # MmMapViewInSessionSpace(sec, &base, &size) + MmUnmapViewInSessionSpace(base)
            a.mov_rax_rva64(sec_rva)
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, view_rva)
            a.lea_reg_rva(R8, view_sz_rva)
            a.call_iat(iat["MmMapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 3)
            a.mov_rax_rva64(view_rva)
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["MmUnmapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 5)

            # MmMapMemoryDumpMdl with MappedSystemVa at offset +0x18 = 0xFFFFB00000550000
            a.lea_reg_rva(R10, mdl_rva)
            a.mov_reg_imm64(RAX, 0xFFFFB00000550000)
            a.emit(b"\x49\x89\x42\x18")
            a.mov_reg_reg(RCX, R10)
            a.call_iat(iat["MmMapMemoryDumpMdl"])
            a.mov_reg_imm64(RCX, 0xFFFFB00000550000)
            a.emit(b"\x48\x39\xC8")
            a.jz("mdl_ok")
            a.mov_reg_imm64(RAX, 0xC0001006)
            a.jmp_label("epilog")
            a.label("mdl_ok")

            # ZwQueryObject(0, ObjectBasicInformation=0, buf, 0x80, &ret_len)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, obj_buf_rva)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, ret_len_rva)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 7)

            # ZwSetSystemInformation(0x10, NULL, 0)
            a.mov_reg_imm64(RCX, 0x10)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwSetSystemInformation"])
            _fail_if_ne_imm32(a, 0, 8)

            # Prepare UNICODE_STRING L"test" for ZwDisplayString & ZwUnloadDriver
            a.lea_reg_rva(R10, str_rva)
            a.mov_reg_imm64(RAX, 0x0073006500740074)  # "ttes" UTF-16LE
            a.emit(b"\x49\x89\x02")
            a.lea_reg_rva(R10, us_rva)
            a.emit(b"\x41\xC7\x02\x08\x00\x0A\x00")
            a.lea_reg_rva(RAX, str_rva)
            a.emit(b"\x49\x89\x42\x08")
            a.mov_reg_reg(RCX, R10)
            a.call_iat(iat["ZwDisplayString"])
            _fail_if_ne_imm32(a, 0, 9)

            a.lea_reg_rva(RCX, us_rva)
            a.call_iat(iat["ZwUnloadDriver"])
            _fail_if_ne_imm32(a, 0, 10)

            # FsRtlQueryKernelEaFile -> STATUS_NO_EAS_ON_FILE (0xC0000052)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, ea_len_rva)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["FsRtlQueryKernelEaFile"])
            _fail_if_ne_imm32(a, 0xC0000052, 11)

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["FsRtlSetKernelEaFile"])
            _fail_if_ne_imm32(a, 0, 12)

            # EtwEnableTrace -> 0
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["EtwEnableTrace"])
            _fail_if_ne_imm32(a, 0, 13)

            # CiCheckSignedFile & CiVerifyHashInCatalog -> 0
            a.lea_reg_rva(R10, pi_rva)
            a.emit(b"\x41\xC7\x02\x38\x00\x00\x00")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, pi_rva)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, sig_time_rva)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["CiCheckSignedFile"])
            _fail_if_ne_imm32(a, 0, 14)

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, pi_rva)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, sig_time_rva)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["CiVerifyHashInCatalog"])
            _fail_if_ne_imm32(a, 0, 15)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_multi_dll_sys(dll_imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("0 native_fallback", log_text)

    def test_auditor_indexes_register_with_prefixes(self) -> None:
        auditor = _TOOLS_DIR / "audit_driver_imports.py"
        sys_bytes = build_multi_dll_sys(
            [
                (
                    "CI.dll",
                    [
                        "CiValidateFileObject",
                        "CiFreePolicyInfo",
                        "CiCheckSignedFile",
                        "CiVerifyHashInCatalog",
                    ],
                ),
            ],
            lambda a, _iat: (a.xor_reg_reg(RAX), a.ret(), 0x1000)[2],
        )
        with tempfile.TemporaryDirectory() as tmp:
            drv = Path(tmp) / "ci_audit.sys"
            drv.write_bytes(sys_bytes)
            cp = subprocess.run(
                [
                    sys.executable,
                    str(auditor),
                    str(drv),
                    "--kevlar-src",
                    str(_KEVLAR_SRC_DIR),
                    "--no-strings",
                    "--json",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            report = json.loads(cp.stdout)
            self.assertEqual(report["static_missing"], [], json.dumps(report, indent=2))


if __name__ == "__main__":
    unittest.main()
