#!/usr/bin/env python3
"""Regression tests for Stage 10 generic snapshot improvements:
1) Contiguous unmapped SnapshotRegion coalescing into shared slabs with safe
   ExFreePoolWithTag on alternating sub-allocations.
2) Persistent VFS file handles across --save-snapshot / --load-snapshot
   (write, flush, query EndOfFile, close, and VFS overlay contents).
"""
from __future__ import annotations

import json
import re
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
        R8,
        R9,
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )

BASE_RVA = 0x3000


def _prolog(a: Asm64, stack_sz: int = 0x80) -> None:
    for r in (RBX, R12, R13):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x80) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R13, R12, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0007000 + step)
    a.jmp_label(epilog)
    a.label(ok)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestSnapshotCoalesceAndVfsHandles(KevlarTestBase):
    def test_snapshot_coalesces_contiguous_pool_regions_and_safe_freepool(self) -> None:
        imports = ["ExAllocatePoolWithTag", "ExFreePoolWithTag", "DbgPrint"]
        num_pages = 64
        data = bytearray(0x400)
        ok_msg = b"COALESCE_OK\x00"
        data[0x300 : 0x300 + len(ok_msg)] = ok_msg

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x40)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # DriverUnload

            # Allocate 64 separate 4 KB pages and stamp each with (0xA5000000 | i)
            a.xor_reg_reg(RBX)
            a.label("alloc_loop")
            a.emit(b"\x48\x83\xFB" + bytes([num_pages]))
            a.jae("alloc_done")
            a.xor_reg_reg(RCX)  # NonPagedPool
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x6C534354)  # 'TCSl'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.emit(b"\x89\xD9")  # mov ecx, ebx
            a.emit(b"\x81\xC9\x00\x00\x00\xA5")  # or ecx, 0xA5000000
            a.emit(b"\x89\x08")  # mov [rax], ecx
            a.lea_reg_rva(R10, BASE_RVA)
            a.emit(b"\x49\x89\x04\xDA")  # mov [r10 + rbx*8], rax
            a.emit(b"\x48\xFF\xC3")  # inc rbx
            a.jmp_label("alloc_loop")

            a.label("alloc_done")
            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x40)

            # DriverUnload: verify all 64 stamps, free even indices, verify odd indices remain intact
            a.label("driver_unload")
            _prolog(a, 0x40)
            a.lea_reg_rva(R12, BASE_RVA)
            a.xor_reg_reg(RBX)
            a.label("verify_all_loop")
            a.emit(b"\x48\x83\xFB" + bytes([num_pages]))
            a.jae("free_even_start")
            a.emit(b"\x49\x8B\x04\xDC")  # mov rax, [r12 + rbx*8]
            a.emit(b"\x8B\x00")  # mov eax, [rax]
            a.emit(b"\x89\xD9")  # mov ecx, ebx
            a.emit(b"\x81\xC9\x00\x00\x00\xA5")
            a.emit(b"\x39\xC8")  # cmp eax, ecx
            a.jnz("unload_fail")
            a.emit(b"\x48\xFF\xC3")
            a.jmp_label("verify_all_loop")

            a.label("free_even_start")
            a.xor_reg_reg(RBX)
            a.label("free_even_loop")
            a.emit(b"\x48\x83\xFB" + bytes([num_pages]))
            a.jae("verify_odd_start")
            a.emit(b"\x49\x8B\x0C\xDC")  # mov rcx, [r12 + rbx*8]
            a.mov_reg_imm64(RDX, 0x6C534354)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.emit(b"\x48\x83\xC3\x02")  # add rbx, 2
            a.jmp_label("free_even_loop")

            a.label("verify_odd_start")
            a.mov_reg_imm64(RBX, 1)
            a.label("verify_odd_loop")
            a.emit(b"\x48\x83\xFB" + bytes([num_pages]))
            a.jae("unload_ok")
            a.emit(b"\x49\x8B\x04\xDC")  # mov rax, [r12 + rbx*8]
            a.emit(b"\x8B\x00")  # mov eax, [rax]
            a.emit(b"\x89\xD9")
            a.emit(b"\x81\xC9\x00\x00\x00\xA5")
            a.emit(b"\x39\xC8")
            a.jnz("unload_fail")
            a.emit(b"\x48\x83\xC3\x02")
            a.jmp_label("verify_odd_loop")

            a.label("unload_ok")
            a.lea_reg_rva(RCX, BASE_RVA + 0x300)
            a.call_iat(iat["DbgPrint"])
            a.label("unload_fail")
            _epilog(a, "unload_epilog", 0x40)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_s10_coal_") as td:
            tpath = Path(td)
            snap = tpath / "snap"
            save_dir = tpath / "save"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            replay = tpath / "replay.json"
            replay.write_text(json.dumps({"ops": [{"op": "unload"}]}), encoding="utf-8")
            load_dir = tpath / "load"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir, sys_bytes, extra_args=["--load-snapshot", str(snap), "--replay-ioctl", str(replay)]
            )
            self.assertEqual(cp_load.returncode, 0, cp_load.stdout[-1500:])
            self.assertTrue(sum_load.get("driver_unload_executed"), json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load.get("unimplemented_stubs"), [])
            self.assertIn("COALESCE_OK", cp_load.stdout)
            m = re.search(r"\[SNAPSHOT\] Coalesced (\d+) unmapped regions into (\d+) slabs", cp_load.stdout)
            self.assertIsNotNone(m, cp_load.stdout[-2000:])
            regions, slabs = int(m.group(1)), int(m.group(2))
            self.assertGreaterEqual(regions, 64)
            self.assertLess(slabs, regions // 2, f"Expected significant coalescing, got {regions} -> {slabs}")

    def test_snapshot_preserves_open_vfs_file_handle_across_replay_and_close(self) -> None:
        imports = [
            "ZwCreateFile",
            "ZwWriteFile",
            "ZwFlushBuffersFile",
            "ZwQueryInformationFile",
            "ZwClose",
            "DbgPrint",
        ]
        nt_path = r"\??\C:\KevlarSnapVfs\log.txt"
        data = bytearray(0x400)
        oa_off, us_off, str_off = 0x00, 0x40, 0x60
        fh_off, iosb_off, info_off = 0x120, 0x130, 0x150
        head_off, tail_off, ok_off = 0x200, 0x210, 0x220
        enc = nt_path.encode("utf-16le")
        data[str_off : str_off + len(enc)] = enc
        struct.pack_into("<HH", data, us_off, len(enc), len(enc) + 2)
        struct.pack_into("<I", data, oa_off, 0x30)
        struct.pack_into("<I", data, oa_off + 0x18, 0x40)
        data[head_off : head_off + 4] = b"HEAD"
        data[tail_off : tail_off + 4] = b"TAIL"
        ok_msg = b"VFS_SNAP_OK\x00"
        data[ok_off : ok_off + len(ok_msg)] = ok_msg

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x80)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")

            # Wire UNICODE_STRING.Buffer & OBJECT_ATTRIBUTES.ObjectName
            a.lea_reg_rva(R10, BASE_RVA + us_off)
            a.lea_reg_rva(RAX, BASE_RVA + str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + oa_off)
            a.lea_reg_rva(RAX, BASE_RVA + us_off)
            a.emit(b"\x49\x89\x42\x10")

            # ZwCreateFile(&fh, GENERIC_READ|GENERIC_WRITE, &oa, &iosb, NULL, 0, SHARE_RW, FILE_OVERWRITE_IF=5, FILE_SYNCHRONOUS_IO_NONALERT=0x20, NULL, 0)
            a.lea_reg_rva(RCX, BASE_RVA + fh_off)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.lea_reg_rva(R9, BASE_RVA + iosb_off)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 5)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            _fail_if_ne_imm32(a, 0, 1)

            # ZwWriteFile(fh, NULL, NULL, NULL, &iosb, "HEAD", 4, NULL, NULL)
            a.mov_rax_rva64(BASE_RVA + fh_off)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + iosb_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, BASE_RVA + head_off)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwWriteFile"])
            _fail_if_ne_imm32(a, 0, 2)

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x80)

            # DriverUnload: write "TAIL", flush, query FileStandardInformation (EndOfFile == 8), close
            a.label("driver_unload")
            _prolog(a, 0x80)
            a.mov_rax_rva64(BASE_RVA + fh_off)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + iosb_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, BASE_RVA + tail_off)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwWriteFile"])
            a.emit(b"\x85\xC0")
            a.jnz("vfs_fail")

            a.mov_rax_rva64(BASE_RVA + fh_off)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, BASE_RVA + iosb_off)
            a.call_iat(iat["ZwFlushBuffersFile"])
            a.emit(b"\x85\xC0")
            a.jnz("vfs_fail")

            a.mov_rax_rva64(BASE_RVA + fh_off)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, BASE_RVA + iosb_off)
            a.lea_reg_rva(R8, BASE_RVA + info_off)
            a.mov_reg_imm64(R9, 24)
            a.mov_reg_imm64(RAX, 5)  # FileStandardInformation
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationFile"])
            a.emit(b"\x85\xC0")
            a.jnz("vfs_fail")
            a.mov_rax_rva64(BASE_RVA + info_off + 8)  # EndOfFile
            a.cmp_eax_imm32(8)
            a.jnz("vfs_fail")

            a.mov_rax_rva64(BASE_RVA + fh_off)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.emit(b"\x85\xC0")
            a.jnz("vfs_fail")

            a.lea_reg_rva(RCX, BASE_RVA + ok_off)
            a.call_iat(iat["DbgPrint"])
            a.label("vfs_fail")
            _epilog(a, "vfs_epilog", 0x80)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_s10_vfs_") as td:
            tpath = Path(td)
            snap = tpath / "snap"
            save_dir = tpath / "save"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))
            cb_text = (snap / "callbacks.tsv").read_text(encoding="utf-8")
            self.assertIn("vfs_handle\t", cb_text, f"Missing vfs_handle row in callbacks.tsv:\n{cb_text}")

            replay = tpath / "replay.json"
            replay.write_text(json.dumps({"ops": [{"op": "unload"}]}), encoding="utf-8")
            load_dir = tpath / "load"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir, sys_bytes, extra_args=["--load-snapshot", str(snap), "--replay-ioctl", str(replay)]
            )
            self.assertEqual(cp_load.returncode, 0, cp_load.stdout[-1500:])
            self.assertTrue(sum_load.get("driver_unload_executed"), json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load.get("unimplemented_stubs"), [])
            self.assertIn("VFS_SNAP_OK", cp_load.stdout, cp_load.stdout[-2000:])
            log_text = (load_dir / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("blocked on non-VFS handle", log_text)
            self.assertNotIn("rejecting unowned host handle", log_text)
            matches = list((load_dir / "out").rglob("KevlarSnapVfs/log.txt"))
            self.assertTrue(matches, "Expected restored VFS file KevlarSnapVfs/log.txt")
            self.assertEqual(matches[0].read_bytes(), b"HEADTAIL")


if __name__ == "__main__":
    unittest.main()
