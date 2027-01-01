#!/usr/bin/env python3
"""Integration tests for 4 KB dirty-page checkpoint/restore during --replay-ioctl."""
from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from _synth_pe64 import (
    Asm64,
    KevlarTestBase,
    R8,
    R9,
    R12,
    R13,
    RAX,
    RCX,
    RDX,
    build_synthetic_sys,
)

IOCTL_BUMP_STATE = 0x00222000  # METHOD_BUFFERED


def _build_stateful_ioctl_sys() -> bytes:
    """Driver with mutable .data counter, mutable .data marker, and ExAllocatePoolWithTag counter."""
    imports = ["RtlInitUnicodeString", "IoCreateDevice", "ExAllocatePoolWithTag", "IofCompleteRequest"]
    dev_name = "\\Device\\KevlarDirtyReplay\x00".encode("utf-16le")
    data = bytearray(0x200)
    data[0 : len(dev_name)] = dev_name
    # data+0x100: uint32 counter (starts at 0)
    # data+0x104: uint32 marker (starts at 0x11223344)
    # data+0x108: uint64 pool_ptr
    struct.pack_into("<I", data, 0x104, 0x11223344)

    def code(a: Asm64, iat: dict[str, int]) -> int:
        a.push_reg(R12)
        a.sub_rsp(0x50)
        a.mov_reg_reg(R12, RCX)

        a.lea_reg_rva(RCX, 0x3080)
        a.lea_reg_rva(RDX, 0x3000)
        a.call_iat(iat["RtlInitUnicodeString"])

        a.mov_reg_reg(RCX, R12)
        a.xor_reg_reg(RDX)
        a.lea_reg_rva(R8, 0x3080)
        a.mov_reg_imm64(R9, 0x22)
        a.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
        a.emit(b"\xC6\x44\x24\x28\x00")
        a.lea_reg_rva(RAX, 0x30A0)
        a.mov_rsp_off_reg(0x30, RAX)
        a.call_iat(iat["IoCreateDevice"])
        a.fail_if_nonzero_eax(1, "epilog")

        # Allocate 0x1000-byte non-paged pool buffer and zero its first dword.
        a.mov_reg_imm64(RCX, 0)         # NonPagedPool
        a.mov_reg_imm64(RDX, 0x1000)
        a.mov_reg_imm64(R8, 0x54524944)  # 'DIRT'
        a.call_iat(iat["ExAllocatePoolWithTag"])
        a.test_rax_rax()
        a.jz("alloc_fail")
        a.emit(b"\xC7\x00\x00\x00\x00\x00")  # *(uint32_t*)pool = 0
        a.lea_reg_rva(RCX, 0x3108)
        a.emit(b"\x48\x89\x01")              # [data+0x108] = pool_ptr

        # Hook CREATE (0), CLOSE (2), DEVICE_CONTROL (14)
        a.lea_reg_label(RAX, "dispatch")
        a.emit(b"\x49\x89\x44\x24\x70")
        a.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")
        a.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")
        a.xor_reg_reg(RAX)
        a.jmp_label("epilog")

        a.label("alloc_fail")
        a.mov_reg_imm64(RAX, 0xC000009A)
        a.label("epilog")
        a.add_rsp(0x50)
        a.pop_reg(R12)
        a.ret()

        # dispatch(DeviceObject, Irp)
        a.label("dispatch")
        a.push_reg(R12)
        a.push_reg(R13)
        a.sub_rsp(0x28)
        a.mov_reg_reg(R12, RDX)             # Irp
        a.emit(b"\x4D\x8B\xAC\x24\xB8\x00\x00\x00")  # r13 = Irp->Tail.Overlay.CurrentStackLocation
        a.emit(b"\x41\x0F\xB6\x45\x00")     # eax = MajorFunction
        a.emit(b"\x83\xF8\x0E")             # cmp eax, IRP_MJ_DEVICE_CONTROL
        a.jnz("complete_empty")

        # SystemBuffer = Irp->AssociatedIrp.SystemBuffer (+0x18)
        a.emit(b"\x49\x8B\x4C\x24\x18")     # rcx = SystemBuffer
        a.emit(b"\x48\x85\xC9")
        a.jz("complete_empty")

        # Increment .data counter (+0x100)
        a.lea_reg_rva(RDX, 0x3100)
        a.emit(b"\x8B\x02")                 # eax = counter
        a.emit(b"\xFF\xC0")                 # eax++
        a.emit(b"\x89\x02")                 # counter = eax
        a.emit(b"\x89\x01")                 # out[0] = data_counter

        # Increment pool counter
        a.lea_reg_rva(R8, 0x3108)
        a.emit(b"\x4D\x8B\x00")             # r8 = pool_ptr
        a.emit(b"\x41\x8B\x00")             # eax = *pool_ptr
        a.emit(b"\xFF\xC0")                 # eax++
        a.emit(b"\x41\x89\x00")             # *pool_ptr = eax
        a.emit(b"\x89\x41\x04")             # out[1] = pool_counter

        # Copy marker (+0x104)
        a.lea_reg_rva(RDX, 0x3104)
        a.emit(b"\x8B\x02")
        a.emit(b"\x89\x41\x08")             # out[2] = marker

        a.emit(b"\x41\xC7\x44\x24\x30\x00\x00\x00\x00")      # Status = 0
        a.emit(b"\x49\xC7\x44\x24\x38\x0C\x00\x00\x00")      # Information = 12
        a.jmp_label("complete")

        a.label("complete_empty")
        a.emit(b"\x41\xC7\x44\x24\x30\x00\x00\x00\x00")
        a.emit(b"\x49\xC7\x44\x24\x38\x00\x00\x00\x00")

        a.label("complete")
        a.mov_reg_reg(RCX, R12)
        a.xor_reg_reg(RDX)
        a.call_iat(iat["IofCompleteRequest"])
        a.xor_reg_reg(RAX)
        a.add_rsp(0x28)
        a.pop_reg(R13)
        a.pop_reg(R12)
        a.ret()
        return 0x1000

    return build_synthetic_sys(imports, code, bytes(data))


class TestKevlarDirtyPageReplay(KevlarTestBase):
    def test_manual_checkpoint_and_restore_reverts_data_and_pool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "replay.json"
            script.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "create"},
                            {"op": "checkpoint_state"},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "dirty_page_stats"},
                            {"op": "restore_state"},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "close"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(root, _build_stateful_ioctl_sys(), ["--replay-ioctl", str(script)])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            res = summary["ioctl_replay_results"]

            def unpack_out(rec: dict) -> tuple[int, int, int]:
                return struct.unpack_from("<III", bytes.fromhex(rec["output_head_hex"]), 0)

            self.assertEqual(unpack_out(res[2]), (1, 1, 0x11223344))
            self.assertEqual(unpack_out(res[3]), (2, 2, 0x11223344))
            self.assertGreaterEqual(int(res[4]["output_u32"], 16), 1)
            self.assertGreaterEqual(res[5]["information"], 1)
            # After restore_state, both .data counter and ExAllocatePool counter reverted to 0 -> bump gives 1 again!
            self.assertEqual(unpack_out(res[6]), (1, 1, 0x11223344))

            dr = summary["replay_dirty_reset"]
            self.assertEqual(dr["checkpoints"], 1)
            self.assertGreaterEqual(dr["restores"], 1)
            self.assertGreaterEqual(dr["pages_restored"], 1)

    def test_auto_reset_bulk_ioctls_stay_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ops = [{"op": "create"}, {"op": "checkpoint_state", "auto_reset": True}]
            for _ in range(15):
                ops.append({"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16})
            ops.append({"op": "close"})
            script = root / "replay_auto.json"
            script.write_text(json.dumps({"ops": ops}), encoding="utf-8")

            cp, summary = self.run_kevlar(root, _build_stateful_ioctl_sys(), ["--replay-ioctl", str(script)])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            ioctls = [r for r in summary["ioctl_replay_results"] if r["op"] == "ioctl"]
            self.assertEqual(len(ioctls), 15)
            for idx, r in enumerate(ioctls):
                c_data, c_pool, marker = struct.unpack_from("<III", bytes.fromhex(r["output_head_hex"]), 0)
                self.assertEqual((c_data, c_pool, marker), (1, 1, 0x11223344), f"iter {idx} drifted")
            self.assertGreaterEqual(summary["replay_dirty_reset"]["restores"], 15)

    def test_patch_drv_rollback_on_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "replay_patch.json"
            script.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "create"},
                            {"op": "checkpoint_state"},
                            {"op": "patch_drv", "rva": "0x3104", "u32": "0xDEADBEEF"},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "restore_state"},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "close"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(root, _build_stateful_ioctl_sys(), ["--replay-ioctl", str(script)])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            ioctls = [r for r in summary["ioctl_replay_results"] if r["op"] == "ioctl"]
            self.assertEqual(struct.unpack_from("<III", bytes.fromhex(ioctls[0]["output_head_hex"]), 0), (1, 1, 0xDEADBEEF))
            self.assertEqual(struct.unpack_from("<III", bytes.fromhex(ioctls[1]["output_head_hex"]), 0), (1, 1, 0x11223344))


if __name__ == "__main__":
    unittest.main()
