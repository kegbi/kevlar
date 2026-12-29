#!/usr/bin/env python3
"""Regression tests for generic callback replay (SeRegisterImageVerificationCallback,
KeRegisterBugCheckReasonCallback) and per-API caller histogram / hotspot telemetry.
"""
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )

BASE_RVA = 0x3000


def _prolog(a: Asm64, stack_sz: int = 0x60) -> None:
    for r in (RBX, R12):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x60) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R12, RBX):
        a.pop_reg(r)
    a.ret()


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestCallbackReplayAndTelemetry(KevlarTestBase):
    def test_se_image_verify_and_bugcheck_reason_replay_plus_caller_hotspots(self) -> None:
        imports = [
            "SeRegisterImageVerificationCallback",
            "SeUnregisterImageVerificationCallback",
            "KeRegisterBugCheckReasonCallback",
            "KeDeregisterBugCheckReasonCallback",
            "DbgPrint",
        ]
        data = bytearray(0x400)
        # data+0x00: Se handle, data+0x10: KBUGCHECK_REASON_CALLBACK_RECORD (0x38 bytes)
        # data+0x60: ComponentId "TSTR\0"
        # data+0x80: "SE_VERIFY_OK\0"
        # data+0xA0: "BC_REASON_OK\0"
        # data+0xC0: "UNLOAD_OK\0"
        # data+0xE0: "SITE_A\0", data+0x100: "SITE_B\0"
        data[0x60:0x65] = b"TSTR\x00"
        data[0x80:0x8D] = b"SE_VERIFY_OK\x00"
        data[0xA0:0xAD] = b"BC_REASON_OK\x00"
        data[0xC0:0xCA] = b"UNLOAD_OK\x00"
        data[0xE0:0xE7] = b"SITE_A\x00"
        data[0x100:0x107] = b"SITE_B\x00"

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x60)
            a.mov_reg_reg(R12, RCX)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # DriverUnload

            # 1) Call DbgPrint from 2 distinct sites (SITE_A x3, SITE_B x1) for caller histogram check.
            for _ in range(3):
                a.lea_reg_rva(RCX, BASE_RVA + 0xE0)
                a.call_iat(iat["DbgPrint"])
            a.lea_reg_rva(RCX, BASE_RVA + 0x100)
            a.call_iat(iat["DbgPrint"])

            # 2) SeRegisterImageVerificationCallback(1, 0, se_cb, 0x1234, 0, &data[0])
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.lea_reg_label(R8, "se_cb")
            a.mov_reg_imm64(R9, 0x1234)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, BASE_RVA + 0x00)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["SeRegisterImageVerificationCallback"])
            a.cmp_eax_imm32(0)
            a.jz("se_reg_ok")
            a.mov_reg_imm64(RAX, 0xC0007001)
            a.jmp_label("epilog")
            a.label("se_reg_ok")

            # 3) KeRegisterBugCheckReasonCallback(&data[0x10], bc_cb, 3, "TSTR")
            a.lea_reg_rva(RCX, BASE_RVA + 0x10)
            a.lea_reg_label(RDX, "bc_cb")
            a.mov_reg_imm64(R8, 3)  # KbCallbackSecondaryDumpData
            a.lea_reg_rva(R9, BASE_RVA + 0x60)
            a.call_iat(iat["KeRegisterBugCheckReasonCallback"])
            a.emit(b"\x84\xC0")  # test al, al
            a.jnz("bc_reg_ok")
            a.mov_reg_imm64(RAX, 0xC0007002)
            a.jmp_label("epilog")
            a.label("bc_reg_ok")

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x60)

            # SeImageVerificationCallback(Context=0x1234, CallbackType=0, InfoPtr=...)
            a.label("se_cb")
            _prolog(a, 0x40)
            a.mov_reg_imm64(RAX, 0x1234)
            a.cmp_rax_reg(RCX)
            a.jnz("se_cb_done")
            a.lea_reg_rva(RCX, BASE_RVA + 0x80)
            a.call_iat(iat["DbgPrint"])
            a.label("se_cb_done")
            a.xor_reg_reg(RAX)
            _epilog(a, "se_cb_epilog", 0x40)

            # BugCheckReasonCallback(Reason=3, Record, ReasonSpecificData, Length)
            a.label("bc_cb")
            _prolog(a, 0x40)
            a.emit(b"\x83\xF9\x03")  # cmp ecx, 3
            a.jnz("bc_cb_done")
            a.lea_reg_rva(RCX, BASE_RVA + 0xA0)
            a.call_iat(iat["DbgPrint"])
            a.label("bc_cb_done")
            _epilog(a, "bc_cb_epilog", 0x40)

            # DriverUnload: deregister both callbacks and print UNLOAD_OK
            a.label("driver_unload")
            _prolog(a, 0x40)
            a.mov_rax_rva64(BASE_RVA + 0x00)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["SeUnregisterImageVerificationCallback"])
            a.lea_reg_rva(RCX, BASE_RVA + 0x10)
            a.call_iat(iat["KeDeregisterBugCheckReasonCallback"])
            a.emit(b"\x84\xC0")  # test al, al
            a.jz("unload_done")
            a.lea_reg_rva(RCX, BASE_RVA + 0xC0)
            a.call_iat(iat["DbgPrint"])
            a.label("unload_done")
            _epilog(a, "unload_epilog", 0x40)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_cb_tel_") as td:
            tpath = Path(td)
            snap = tpath / "snap"
            save_dir = tpath / "save"
            save_dir.mkdir()
            cp_save, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap)])
            self.assertEqual(cp_save.returncode, 0, cp_save.stdout[-1500:])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            # Verify caller histogram and caller_hotspots telemetry fields.
            dbg_api = next(a for a in sum_save["resolved_apis"] if a["name"] == "DbgPrint")
            self.assertEqual(dbg_api["count"], 4)
            self.assertEqual(dbg_api["unique_callers"], 4)
            self.assertGreaterEqual(len(dbg_api["top_callers"]), 1)
            self.assertIn("caller_hotspots", sum_save)
            self.assertTrue(any("DbgPrint" in h["apis"] for h in sum_save["caller_hotspots"]))

            # Replay fire_se_image_verify, fire_bugcheck_reason (both matching and non-matching filter), and unload.
            replay = tpath / "replay.json"
            replay.write_text(
                json.dumps({
                    "ops": [
                        {"op": "fire_se_image_verify", "image_type": 1, "verification_level": 2, "path": "\\SystemRoot\\System32\\ntdll.dll"},
                        {"op": "fire_bugcheck_reason", "reason": 3, "include_legacy": False},
                        {"op": "fire_bugcheck_reason", "reason": 9, "include_legacy": False},
                        {"op": "unload"},
                    ]
                }),
                encoding="utf-8",
            )
            load_dir = tpath / "load"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir, sys_bytes, extra_args=["--load-snapshot", str(snap), "--replay-ioctl", str(replay)]
            )
            self.assertEqual(cp_load.returncode, 0, cp_load.stdout[-1500:])
            self.assertTrue(sum_load.get("driver_unload_executed"))
            self.assertEqual(sum_load.get("unimplemented_stubs"), [])
            self.assertIn("SE_VERIFY_OK", cp_load.stdout)
            self.assertIn("BC_REASON_OK", cp_load.stdout)
            self.assertIn("UNLOAD_OK", cp_load.stdout)

            ops = sum_load["ioctl_replay_results"]
            self.assertEqual(ops[0]["op"], "fire_se_image_verify")
            self.assertEqual(int(ops[0]["status"], 16), 0)
            self.assertEqual(ops[0]["information"], 1)
            self.assertEqual(ops[1]["op"], "fire_bugcheck_reason")
            self.assertEqual(int(ops[1]["status"], 16), 0)
            self.assertEqual(ops[1]["information"], 1)
            self.assertEqual(ops[2]["op"], "fire_bugcheck_reason")
            self.assertEqual(int(ops[2]["status"], 16), 0xC0000002)  # STATUS_NOT_IMPLEMENTED (filtered out)
            self.assertEqual(ops[2]["information"], 0)
            self.assertEqual(int(ops[3]["status"], 16), 0)


if __name__ == "__main__":
    unittest.main()
