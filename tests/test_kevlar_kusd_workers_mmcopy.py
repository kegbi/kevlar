#!/usr/bin/env python3
"""Integration tests for set_kusd, fire_ob_pre_op, run_worker/tick_workers, and MmCopyMemory telemetry."""
from __future__ import annotations

import json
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


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarKusdWorkersMmCopy(KevlarTestBase):
    def test_set_kusd_mmcopy_worker_and_ob_pre_op(self) -> None:
        imports = [
            "IoCreateDevice",
            "IofCompleteRequest",
            "MmCopyMemory",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "PsProcessType",
        ]

        data_init = bytearray(0x600)
        dev_len, dev_max = _put_wstr(data_init, 0x040, "\\Device\\KusdWorkTest")
        alt_len, alt_max = _put_wstr(data_init, 0x080, "329499.100")
        # Source bytes for MmCopyMemory(VIRT)
        data_init[0x200:0x208] = b"TESTCOPY"

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x50)
            a.mov_reg_reg(RBX, RCX)  # RBX = DriverObject

            # Build device UNICODE_STRING at .data+0x00
            a.mov_reg_imm64(RAX, (dev_len & 0xFFFF) | ((dev_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)

            # IoCreateDevice
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")

            # MmCopyMemory(dst=.data+0x220, src=.data+0x200, size=8, MM_COPY_MEMORY_VIRTUAL=2, &xfer=.data+0x240)
            a.lea_reg_rva(RCX, 0x3220)
            a.lea_reg_rva(RDX, 0x3200)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 2)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.fail_if_nonzero_eax(2, "epilog")

            # MmCopyMemory(dst=.data+0x260, src=0x100000, size=8, MM_COPY_MEMORY_PHYSICAL=1, &xfer=.data+0x280)
            a.lea_reg_rva(RCX, 0x3260)
            a.mov_reg_imm64(RDX, 0x100000)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3280)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.fail_if_nonzero_eax(3, "epilog")

            # Register ObPreOperation that clears bit 0x10 (VM_OPERATION)
            # OB_OPERATION_REGISTRATION at .data+0x300
            a.mov_reg_imm64(RAX, 0)
            a.mov_rva64_rax(0x3300)  # ObjectType = NULL (match any)
            a.mov_reg_imm64(RAX, 3)  # CREATE | DUPLICATE
            a.mov_rva64_rax(0x3308)
            a.lea_reg_label(RAX, "ob_pre")
            a.mov_rva64_rax(0x3310)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3318)

            # OB_CALLBACK_REGISTRATION at .data+0x340 (ver=0x0100, op_count=1, alt=.data+0x080, ops=.data+0x300)
            a.mov_reg_imm64(RAX, 0x00010100)
            a.mov_rva64_rax(0x3340)
            a.mov_reg_imm64(RAX, (alt_len & 0xFFFF) | ((alt_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3348)
            a.lea_reg_rva(RAX, 0x3080)
            a.mov_rva64_rax(0x3350)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3358)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3360)

            a.lea_reg_rva(RCX, 0x3340)
            a.lea_reg_rva(RDX, 0x3380)
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(4, "epilog")

            # Spawn worker that increments .data+0x400 and terminates
            a.lea_reg_rva(RCX, 0x3110)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3120)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 0x42)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(RBX)
            a.ret()

            a.label("ob_pre")
            # RDX = POB_PRE_OPERATION_INFORMATION; Parameters at +0x20, DesiredAccess at +0x00
            a.emit(b"\x48\x8B\x42\x20")  # mov rax, [rdx+0x20]
            a.emit(b"\x81\x20\xEF\xFF\xFF\xFF")  # and dword ptr [rax], ~0x10
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("worker_fn")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RAX, 0x3400)
            a.emit(b"\x48\x89\x08")  # mov [rax], rcx (ctx)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            return 0

        with tempfile.TemporaryDirectory(prefix="kevlar_kwm_") as td:
            tmp = Path(td)
            sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
            snap_dir = tmp / "snap"
            cap_dir = tmp / "cap"
            cap_dir.mkdir()
            rep_dir = tmp / "rep"
            rep_dir.mkdir()

            _cp1, cap_summary = self.run_kevlar(
                cap_dir,
                sys_bytes,
                extra_args=["--save-snapshot", str(snap_dir)],
            )
            self.assertEqual(cap_summary["driver_entry_status"], "0x0")
            mm_ops = cap_summary.get("mm_copy_memory", [])
            self.assertEqual(len(mm_ops), 2)
            self.assertEqual(mm_ops[0]["kind"], "virtual")
            self.assertEqual(mm_ops[0]["size"], 8)
            self.assertEqual(mm_ops[0]["bytes_transferred"], 8)
            self.assertEqual(mm_ops[1]["kind"], "physical")
            self.assertEqual(mm_ops[1]["source"], "0x100000")
            self.assertIn("kusd", cap_summary)

            ops_file = tmp / "ops.json"
            ops_file.write_text(
                json.dumps([
                    {
                        "op": "set_kusd",
                        "freeze": True,
                        "tick_count_multiplier": 0x0FA00000,
                        "tick_count_quad": 0x12345,
                        "cookie": 0xA5A55A5A,
                    },
                    {
                        "op": "fire_ob_pre_op",
                        "object_type": "process",
                        "operation": 1,
                        "source_pid": 5555,
                        "source_image_name": "probe.exe",
                        "pid": 4920,
                        "image_name": "target.exe",
                        "desired_access": 0x1FFFFF,
                    },
                    {"op": "tick_workers", "timeout_ms": 1500},
                ]),
                encoding="utf-8",
            )
            _cp2, rep_summary = self.run_kevlar(
                rep_dir,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--replay-ioctl", str(ops_file)],
            )
            kusd = rep_summary.get("kusd", {})
            self.assertTrue(kusd.get("frozen"))
            self.assertEqual(kusd.get("tick_count_multiplier"), "0xfa00000")
            self.assertEqual(kusd.get("tick_count_quad"), "0x12345")
            self.assertEqual(kusd.get("cookie"), "0xa5a55a5a")

            results = {r["op"]: r for r in rep_summary.get("ioctl_replay_results", [])}
            self.assertEqual(results["set_kusd"]["status"], "0x0")
            self.assertEqual(results["fire_ob_pre_op"]["output_u32"], "0x1fffef")
            self.assertEqual(results["tick_workers"]["status"], "0x0")
            self.assertEqual(results["tick_workers"]["output_u32"], "0x1")


if __name__ == "__main__":
    unittest.main()
