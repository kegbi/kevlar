#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for Ps* query APIs, pre-created system
callbacks, --precreate-event CLI wiring, and the offline import auditor tool."""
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

_TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
_KEVLAR_SRC_DIR = Path(__file__).resolve().parents[1] / "KEVLAR"


def _prolog(a: Asm64, stack_sz: int = 0x60) -> None:
    for r in (RBX, RSI, RDI, R12, R13):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x60) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_al_ne(a: Asm64, expected: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_alok_{step}_{len(a.buf)}"
    a.emit(bytes([0x3C, expected & 0xFF]))  # cmp al, expected
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_byte_ne(a: Asm64, rva: int, expected: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_bok_{step}_{len(a.buf)}"
    a.lea_reg_rva(R10, rva)
    a.emit(bytes([0x41, 0x80, 0x3A, expected & 0xFF]))  # cmp byte [r10], expected
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _init_obj_attr(a: Asm64, oa_rva: int, us_rva: int, name_rva: int, iat_init_us: int) -> None:
    a.lea_reg_rva(RCX, us_rva)
    a.lea_reg_rva(RDX, name_rva)
    a.call_iat(iat_init_us)

    # OBJECT_ATTRIBUTES: Length=0x30, RootDirectory=0, ObjectName=&us, Attributes=0x240 (OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE)
    a.lea_reg_rva(R10, oa_rva)
    a.emit(b"\x41\xC7\x02\x30\x00\x00\x00")  # mov dword [r10+0x00], 0x30
    a.emit(b"\x49\xC7\x42\x08\x00\x00\x00\x00")  # mov qword [r10+0x08], 0
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x49\x89\x42\x10")  # mov [r10+0x10], rax
    a.emit(b"\x41\xC7\x42\x18\x40\x02\x00\x00")  # mov dword [r10+0x18], 0x240
    a.emit(b"\x49\xC7\x42\x20\x00\x00\x00\x00")  # mov qword [r10+0x20], 0
    a.emit(b"\x49\xC7\x42\x28\x00\x00\x00\x00")  # mov qword [r10+0x28], 0


class TestPsCallbacksEventsAudit(KevlarTestBase):
    def test_ps_process_and_thread_query_apis(self) -> None:
        imports = [
            "PsGetCurrentProcess",
            "PsGetCurrentThread",
            "PsIsSystemProcess",
            "PsIsProcessBeingDebugged",
            "PsGetProcessSignatureLevel",
            "PsGetThreadCreateTime",
        ]
        data = bytearray(0x100)
        sec_sig_rva = 0x3000

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            a.call_iat(iat["PsGetCurrentProcess"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.call_iat(iat["PsGetCurrentThread"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R13, RAX)

            # PsIsSystemProcess(current) != 0
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PsIsSystemProcess"])
            a.emit(b"\x84\xC0")  # test al, al
            a.jnz("is_sys_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("is_sys_ok")

            # PsIsProcessBeingDebugged(current) == 0
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PsIsProcessBeingDebugged"])
            _fail_if_al_ne(a, 0, 4)

            # PsGetProcessSignatureLevel(current, &sec_sig) -> 0x3C, *sec_sig == 0x0C
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, sec_sig_rva)
            a.call_iat(iat["PsGetProcessSignatureLevel"])
            _fail_if_al_ne(a, 0x3C, 5)
            _fail_if_byte_ne(a, sec_sig_rva, 0x0C, 6)

            # PsGetProcessSignatureLevel(current, NULL) -> 0x3C
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsGetProcessSignatureLevel"])
            _fail_if_al_ne(a, 0x3C, 7)

            # PsGetThreadCreateTime(currentThread) > 0
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["PsGetThreadCreateTime"])
            a.emit(b"\x48\x85\xC0")  # test rax, rax
            a.emit(b"\x7F\x0F")  # jg +15 (mov r64,imm64 [10] + jmp rel32 [5])
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("0 native_fallback", log_text)
            api_map = {item["name"]: item for item in summary["resolved_apis"]}
            for name in (
                "PsIsSystemProcess",
                "PsIsProcessBeingDebugged",
                "PsGetProcessSignatureLevel",
                "PsGetThreadCreateTime",
            ):
                self.assertIn(name, api_map)
                self.assertFalse(api_map[name]["is_stub"])

    def test_precreated_system_callbacks_and_precreate_event_cli(self) -> None:
        imports = [
            "RtlInitUnicodeString",
            "ExCreateCallback",
            "ObfDereferenceObject",
            "ZwOpenEvent",
            "ZwClose",
        ]
        cb1 = "\\Callback\\542875F90F9B47F497B64BA219CACF69".encode("utf-16le") + b"\x00\x00"
        cb2 = "\\Callback\\BootDriver".encode("utf-16le") + b"\x00\x00"
        cb_miss = "\\Callback\\KevlarMissingTestCallback".encode("utf-16le") + b"\x00\x00"
        ev_name = "\\BaseNamedObjects\\KevlarCliTestEvent".encode("utf-16le") + b"\x00\x00"

        data = bytearray(0x600)
        cb1_rva = 0x3000
        cb2_rva = 0x3080
        cb_miss_rva = 0x3100
        ev_name_rva = 0x3180
        us_rva = 0x3240
        oa_rva = 0x3260
        cb_obj_rva = 0x32A0
        ev_handle_rva = 0x32A8

        data[0x00 : len(cb1)] = cb1
        data[0x80 : 0x80 + len(cb2)] = cb2
        data[0x100 : 0x100 + len(cb_miss)] = cb_miss
        data[0x180 : 0x180 + len(ev_name)] = ev_name

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # 1) Pre-created callback GUID -> STATUS_SUCCESS + non-null object
            _init_obj_attr(a, oa_rva, us_rva, cb1_rva, iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, cb_obj_rva)
            a.lea_reg_rva(RDX, oa_rva)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExCreateCallback"])
            _fail_if_ne_imm32(a, 0, 1)
            a.mov_rax_rva64(cb_obj_rva)
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            # 2) Pre-created BootDriver callback -> STATUS_SUCCESS + non-null object
            _init_obj_attr(a, oa_rva, us_rva, cb2_rva, iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, cb_obj_rva)
            a.lea_reg_rva(RDX, oa_rva)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExCreateCallback"])
            _fail_if_ne_imm32(a, 0, 3)
            a.mov_rax_rva64(cb_obj_rva)
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            # 3) Unknown callback with Create=FALSE -> STATUS_OBJECT_NAME_NOT_FOUND
            _init_obj_attr(a, oa_rva, us_rva, cb_miss_rva, iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, cb_obj_rva)
            a.lea_reg_rva(RDX, oa_rva)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExCreateCallback"])
            _fail_if_ne_imm32(a, 0xC0000034, 5)

            # 4) ZwOpenEvent(\BaseNamedObjects\KevlarCliTestEvent)
            _init_obj_attr(a, oa_rva, us_rva, ev_name_rva, iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, ev_handle_rva)
            a.mov_reg_imm64(RDX, 0x001F0003)  # EVENT_ALL_ACCESS
            a.lea_reg_rva(R8, oa_rva)
            a.call_iat(iat["ZwOpenEvent"])
            a.emit(b"\x85\xC0")  # test eax, eax
            a.jz("event_opened")
            a.jmp_label("epilog")  # propagate NTSTATUS (expect 0xC0000034 without CLI flag)

            a.label("event_opened")
            a.mov_rax_rva64(ev_handle_rva)
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            _fail_if_ne_imm32(a, 0, 7)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))

        with tempfile.TemporaryDirectory() as tmp_miss:
            _, summary_miss = self.run_kevlar(Path(tmp_miss), sys_bytes)
            self.assertEqual(int(summary_miss["driver_entry_status"], 16), 0xC0000034, json.dumps(summary_miss, indent=2))
            self.assertEqual(summary_miss["unimplemented_stubs"], [])
            log_miss = (Path(tmp_miss) / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("hermetic miss", log_miss)

        with tempfile.TemporaryDirectory() as tmp_hit:
            _, summary_hit = self.run_kevlar(
                Path(tmp_hit),
                sys_bytes,
                extra_args=["--precreate-event", r"\BaseNamedObjects\KevlarCliTestEvent"],
            )
            self.assertEqual(int(summary_hit["driver_entry_status"], 16), 0, json.dumps(summary_hit, indent=2))
            self.assertEqual(summary_hit["unimplemented_stubs"], [])
            log_hit = (Path(tmp_hit) / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("0 native_fallback", log_hit)

    def test_audit_driver_imports_tool(self) -> None:
        auditor = _TOOLS_DIR / "audit_driver_imports.py"
        self.assertTrue(auditor.is_file(), f"Missing auditor tool: {auditor}")
        sys_bytes = build_synthetic_sys(
            ["ExAllocatePoolWithTag", "KeFakeUnhookedProbeApi"],
            lambda a, _iat: (a.xor_reg_reg(RAX), a.ret(), 0x1000)[2],
        )
        with tempfile.TemporaryDirectory() as tmp:
            drv = Path(tmp) / "audit_probe.sys"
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
            self.assertEqual(report["static_import_count"], 2)
            self.assertNotIn("ntoskrnl.exe!ExAllocatePoolWithTag", report["static_missing"])
            self.assertIn("ntoskrnl.exe!KeFakeUnhookedProbeApi", report["static_missing"])
            self.assertGreater(report["kevlar_provider_count"], 500)


if __name__ == "__main__":
    unittest.main()
