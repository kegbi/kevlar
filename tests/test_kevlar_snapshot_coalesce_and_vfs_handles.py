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
            # Allocate one 4 MiB block (> kPoolArenaMaxAlloc) so snap_split can split an unmapped region above PoolArena.
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x400000)
            a.mov_reg_imm64(R8, 0x67694254)  # 'TBig'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_imm64(RCX, 0x11223344)
            a.emit(b"\x89\x08")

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

            # Verify live PoolArena kept pool regions compact even after 64 separate ExAllocatePoolWithTag calls.
            raw_regions = [l for l in (snap / "regions.tsv").read_text(encoding="utf-8").splitlines() if l.strip()]
            pool_regions = [l for l in raw_regions if 0xFFFFB00000000000 <= int(l.split("\t")[0], 16) < 0xFFFFB00200000000]
            self.assertLessEqual(len(pool_regions), 8, f"Expected PoolArena to keep pool regions compact, got {len(pool_regions)}: {pool_regions[:10]}")

            # Build a split-region snapshot copy (64 contiguous 4 KB entries) to exercise RestoreSnapshotRegionsCoalesced.
            split_snap = tpath / "snap_split"
            split_snap.mkdir()
            for item in snap.iterdir():
                if item.is_file() and item.name != "regions.tsv":
                    (split_snap / item.name).write_bytes(item.read_bytes())
                elif item.is_dir():
                    (split_snap / item.name).mkdir()
            split_lines: list[str] = []
            did_split = False
            for line in raw_regions:
                b_s, sz_s, perms_s, fn = line.split("\t")
                base_va, sz_val = int(b_s, 16), int(sz_s, 16)
                # Prefer splitting an unmapped region >= 0xFFFFB00000400000 (above the initial 4 MiB PoolArena).
                if not did_split and base_va >= 0xFFFFB00000400000 and sz_val >= 64 * 0x1000:
                    blob = (snap / fn).read_bytes()
                    for idx in range(64):
                        chunk_fn = f"mem_split_{idx}.bin"
                        (split_snap / chunk_fn).write_bytes(blob[idx * 0x1000 : (idx + 1) * 0x1000])
                        split_lines.append(f"0x{base_va + idx * 0x1000:x}\t0x1000\t{perms_s}\t{chunk_fn}")
                    if sz_val > 64 * 0x1000:
                        rem_fn = "mem_split_rem.bin"
                        rem_sz = sz_val - 64 * 0x1000
                        (split_snap / rem_fn).write_bytes(blob[64 * 0x1000 :])
                        split_lines.append(f"0x{base_va + 64 * 0x1000:x}\t0x{rem_sz:x}\t{perms_s}\t{rem_fn}")
                    did_split = True
                else:
                    split_lines.append(line)
            self.assertTrue(did_split, f"Expected a PoolArena region >= 256 KB in regions.tsv:\n{raw_regions}")
            (split_snap / "regions.tsv").write_text("\n".join(split_lines) + "\n", encoding="utf-8")

            replay = tpath / "replay.json"
            replay.write_text(json.dumps({"ops": [{"op": "unload"}]}), encoding="utf-8")
            load_dir = tpath / "load"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir, sys_bytes, extra_args=["--load-snapshot", str(split_snap), "--replay-ioctl", str(replay)]
            )
            self.assertEqual(cp_load.returncode, 0, cp_load.stdout[-1500:])
            self.assertTrue(sum_load.get("driver_unload_executed"), json.dumps(sum_load, indent=2))
            self.assertEqual(sum_load.get("unimplemented_stubs"), [])
            self.assertIn("COALESCE_OK", cp_load.stdout)
            m = re.search(r"\[SNAPSHOT\] Coalesced (\d+) unmapped regions into (\d+) slabs", cp_load.stdout)
            self.assertIsNotNone(m, cp_load.stdout[-2000:])
            regions, slabs = int(m.group(1)), int(m.group(2))
            self.assertGreaterEqual(regions, 64)
            self.assertLessEqual(slabs, 4, f"Expected split PoolArena to coalesce into <= 4 slabs, got {regions} -> {slabs}")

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

    def test_uefi_boot_vars_and_physicaldrive_storage_ioctls(self) -> None:
        imports = [
            "ExGetFirmwareEnvironmentVariable",
            "ZwCreateFile",
            "ZwDeviceIoControlFile",
            "ZwClose",
        ]
        data = bytearray(0x800)
        # BootCurrent US (0x00), str (0x10); Boot0000 US (0x40), str (0x50); GUID (0x80)
        # BootOrder US (0x90), str (0xA0); Boot0001 US (0xC0), str (0xD0)
        bc_b = "BootCurrent".encode("utf-16le")
        data[0x10 : 0x10 + len(bc_b)] = bc_b
        struct.pack_into("<HH", data, 0x00, len(bc_b), len(bc_b) + 2)
        b0_b = "Boot0000".encode("utf-16le")
        data[0x50 : 0x50 + len(b0_b)] = b0_b
        struct.pack_into("<HH", data, 0x40, len(b0_b), len(b0_b) + 2)
        bo_b = "BootOrder".encode("utf-16le")
        data[0xA0 : 0xA0 + len(bo_b)] = bo_b
        struct.pack_into("<HH", data, 0x90, len(bo_b), len(bo_b) + 2)
        b1_b = "Boot0001".encode("utf-16le")
        data[0xD0 : 0xD0 + len(b1_b)] = b1_b
        struct.pack_into("<HH", data, 0xC0, len(b1_b), len(b1_b) + 2)
        # PhysicalDrive0 OA (0x100), US (0x130), str (0x140); PhysicalDrive1 OA (0x180), US (0x1B0), str (0x1C0)
        p0_b = r"\??\PhysicalDrive0".encode("utf-16le")
        data[0x140 : 0x140 + len(p0_b)] = p0_b
        struct.pack_into("<HH", data, 0x130, len(p0_b), len(p0_b) + 2)
        struct.pack_into("<II", data, 0x100, 0x30, 0)
        struct.pack_into("<I", data, 0x118, 0x40)
        p1_b = r"\??\PhysicalDrive1".encode("utf-16le")
        data[0x1C0 : 0x1C0 + len(p1_b)] = p1_b
        struct.pack_into("<HH", data, 0x1B0, len(p1_b), len(p1_b) + 2)
        struct.pack_into("<II", data, 0x180, 0x30, 0)
        struct.pack_into("<I", data, 0x198, 0x40)
        # STORAGE_PROPERTY_QUERY (0x200): PropertyId=0, QueryType=0
        # Buffers: fh (0x220), iosb (0x230), vlen (0x240), attr (0x248), out (0x260, 0x300 B)
        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x80)
            for us_off, str_off, oa_off in (
                (0x00, 0x10, None),
                (0x40, 0x50, None),
                (0x90, 0xA0, None),
                (0xC0, 0xD0, None),
                (0x130, 0x140, 0x100),
                (0x1B0, 0x1C0, 0x180),
            ):
                a.lea_reg_rva(R10, BASE_RVA + us_off)
                a.lea_reg_rva(RAX, BASE_RVA + str_off)
                a.emit(b"\x49\x89\x42\x08")
                if oa_off is not None:
                    a.lea_reg_rva(R10, BASE_RVA + oa_off)
                    a.lea_reg_rva(RAX, BASE_RVA + us_off)
                    a.emit(b"\x49\x89\x42\x10")

            # 1) ExGetFirmwareEnvironmentVariable(BootCurrent) -> 2 bytes, 0x0000
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\xC7\x02\x00\x01\x00\x00")
            a.lea_reg_rva(RCX, BASE_RVA + 0x00)
            a.lea_reg_rva(RDX, BASE_RVA + 0x80)
            a.lea_reg_rva(R8, BASE_RVA + 0x260)
            a.lea_reg_rva(R9, BASE_RVA + 0x240)
            a.lea_reg_rva(RAX, BASE_RVA + 0x248)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ExGetFirmwareEnvironmentVariable"])
            _fail_if_ne_imm32(a, 0, 1)
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 2, 2)

            # 2) ExGetFirmwareEnvironmentVariable(Boot0000) -> EFI_LOAD_OPTION (Attributes=1)
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\xC7\x02\x00\x02\x00\x00")
            a.lea_reg_rva(RCX, BASE_RVA + 0x40)
            a.lea_reg_rva(RDX, BASE_RVA + 0x80)
            a.lea_reg_rva(R8, BASE_RVA + 0x260)
            a.lea_reg_rva(R9, BASE_RVA + 0x240)
            a.lea_reg_rva(RAX, BASE_RVA + 0x248)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ExGetFirmwareEnvironmentVariable"])
            _fail_if_ne_imm32(a, 0, 3)
            a.lea_reg_rva(R10, BASE_RVA + 0x260)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 1, 4)

            # 2b) ExGetFirmwareEnvironmentVariable(BootOrder) -> 2 bytes, 0x0000
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\xC7\x02\x00\x01\x00\x00")
            a.lea_reg_rva(RCX, BASE_RVA + 0x90)
            a.lea_reg_rva(RDX, BASE_RVA + 0x80)
            a.lea_reg_rva(R8, BASE_RVA + 0x260)
            a.lea_reg_rva(R9, BASE_RVA + 0x240)
            a.lea_reg_rva(RAX, BASE_RVA + 0x248)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ExGetFirmwareEnvironmentVariable"])
            _fail_if_ne_imm32(a, 0, 17)
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 2, 18)
            a.lea_reg_rva(R10, BASE_RVA + 0x260)
            a.emit(b"\x41\x0F\xB7\x02")  # movzx eax, word ptr [r10]
            _fail_if_ne_imm32(a, 0, 19)

            # 2c) ExGetFirmwareEnvironmentVariable(Boot0001) -> STATUS_VARIABLE_NOT_FOUND (0xC0000100)
            a.lea_reg_rva(R10, BASE_RVA + 0x240)
            a.emit(b"\x41\xC7\x02\x00\x02\x00\x00")
            a.lea_reg_rva(RCX, BASE_RVA + 0xC0)
            a.lea_reg_rva(RDX, BASE_RVA + 0x80)
            a.lea_reg_rva(R8, BASE_RVA + 0x260)
            a.lea_reg_rva(R9, BASE_RVA + 0x240)
            a.lea_reg_rva(RAX, BASE_RVA + 0x248)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ExGetFirmwareEnvironmentVariable"])
            _fail_if_ne_imm32(a, 0xC0000100, 20)

            # 3) ZwCreateFile(\??\PhysicalDrive1) -> STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)
            a.lea_reg_rva(RCX, BASE_RVA + 0x220)
            a.mov_reg_imm64(RDX, 0x80100000)
            a.lea_reg_rva(R8, BASE_RVA + 0x180)
            a.lea_reg_rva(R9, BASE_RVA + 0x230)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            _fail_if_ne_imm32(a, 0xC0000034, 5)

            # 4) ZwCreateFile(\??\PhysicalDrive0) -> STATUS_SUCCESS
            a.lea_reg_rva(RCX, BASE_RVA + 0x220)
            a.mov_reg_imm64(RDX, 0x80100000)
            a.lea_reg_rva(R8, BASE_RVA + 0x100)
            a.lea_reg_rva(R9, BASE_RVA + 0x230)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            _fail_if_ne_imm32(a, 0, 6)
            a.mov_rax_rva64(BASE_RVA + 0x220)
            a.mov_reg_reg(R12, RAX)

            def emit_ioctl(code: int, in_len: int, out_len: int, step: int) -> None:
                a.mov_reg_reg(RCX, R12)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(RAX, BASE_RVA + 0x230)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, code)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, BASE_RVA + 0x200)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, in_len)
                a.mov_rsp_off_reg(0x38, RAX)
                a.lea_reg_rva(RAX, BASE_RVA + 0x260)
                a.mov_rsp_off_reg(0x40, RAX)
                a.mov_reg_imm64(RAX, out_len)
                a.mov_rsp_off_reg(0x48, RAX)
                a.call_iat(iat["ZwDeviceIoControlFile"])
                _fail_if_ne_imm32(a, 0, step)

            # 5) IOCTL_STORAGE_QUERY_PROPERTY (BusTypeNvme == 0x11 at +28)
            emit_ioctl(0x002D1400, 12, 0x200, 7)
            a.lea_reg_rva(R10, BASE_RVA + 0x260 + 28)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 0x11, 8)

            # 6) IOCTL_STORAGE_GET_DEVICE_NUMBER (DeviceType == 7)
            emit_ioctl(0x002D1080, 0, 12, 9)
            a.lea_reg_rva(R10, BASE_RVA + 0x260)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 7, 10)

            # 7) IOCTL_DISK_GET_DRIVE_GEOMETRY_EX (DiskSize == 1 TiB)
            emit_ioctl(0x000700A0, 0, 40, 11)
            a.mov_rax_rva64(BASE_RVA + 0x260 + 24)
            a.mov_reg_imm64(RCX, 1024 * 1024 * 1024 * 1024)
            a.cmp_rax_reg(RCX)
            a.jz("geom_ok")
            a.mov_reg_imm64(RAX, 0xC000700C)
            a.jmp_label("epilog")
            a.label("geom_ok")

            # 8) SMART_RCV_DRIVE_DATA (cBufferSize == 512)
            emit_ioctl(0x0007C088, 32, 528, 13)
            a.lea_reg_rva(R10, BASE_RVA + 0x260)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 512, 14)

            # 9) IOCTL_ATA_PASS_THROUGH (x64 48-byte ATA_PASS_THROUGH_EX, out=512 -> STATUS_SUCCESS)
            a.lea_reg_rva(R10, BASE_RVA + 0x200)
            a.emit(b"\x41\xC7\x42\x00\x30\x00\x02\x00")  # Length=48, AtaFlags=ATA_FLAGS_DATA_IN(2)
            a.emit(b"\x41\xC7\x42\x08\x00\x02\x00\x00")  # DataTransferLength=512
            a.emit(b"\x49\xC7\x42\x18\x00\x00\x00\x00")  # DataBufferOffset=0 (in out buffer)
            a.emit(b"\x41\xC6\x42\x2E\xEC")              # CurrentTaskFile[6] = ATA IDENTIFY (0xEC)
            emit_ioctl(0x0004D02C, 48, 512, 15)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            _fail_if_ne_imm32(a, 0, 16)

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x80)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_s11_disk_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary.get("unimplemented_stubs"), [])

    def test_large_region_over_64mib_chunks_across_snapshot_roundtrip(self) -> None:
        imports = ["ExAllocatePoolWithTag", "ExFreePoolWithTag", "DbgPrint"]
        alloc_size = 0x4400000  # 68 MiB (> 64 MiB single-chunk snapshot cap)
        sentinels = [
            (0x0000000, 0x1122334455667788),
            (0x3FFFFF8, 0x2233445566778899),
            (0x4000000, 0x33445566778899AA),
            (0x43FFFF8, 0x445566778899AABB),
        ]
        data = bytearray(0x200)
        ok_msg = b"BIGCHUNK_OK\x00"
        data[0x100 : 0x100 + len(ok_msg)] = ok_msg

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x40)
            a.mov_reg_reg(R12, RCX)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # DriverUnload

            a.xor_reg_reg(RCX)  # NonPagedPool
            a.mov_reg_imm64(RDX, alloc_size)
            a.mov_reg_imm64(R8, 0x424C7267)  # 'grLB'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.lea_reg_rva(R10, BASE_RVA)
            a.emit(b"\x49\x89\x02")  # save base VA at data+0
            for off, val in sentinels:
                a.mov_reg_imm64(RCX, val)
                if off == 0:
                    a.emit(b"\x48\x89\x08")
                else:
                    a.emit(b"\x48\x89\x88" + struct.pack("<I", off))

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x40)

            a.label("driver_unload")
            _prolog(a, 0x40)
            a.lea_reg_rva(R10, BASE_RVA)
            a.emit(b"\x49\x8B\x02")  # mov rax, [r10]
            for off, val in sentinels:
                if off == 0:
                    a.emit(b"\x48\x8B\x08")
                else:
                    a.emit(b"\x48\x8B\x88" + struct.pack("<I", off))
                a.mov_reg_imm64(RDX, val)
                a.emit(b"\x48\x39\xD1")  # cmp rcx, rdx
                a.jnz("unload_fail")
            a.lea_reg_rva(RCX, BASE_RVA + 0x100)
            a.call_iat(iat["DbgPrint"])
            a.label("unload_fail")
            a.lea_reg_rva(R10, BASE_RVA)
            a.emit(b"\x49\x8B\x0A")  # mov rcx, [r10]
            a.mov_reg_imm64(RDX, 0x424C7267)
            a.call_iat(iat["ExFreePoolWithTag"])
            _epilog(a, "unload_epilog", 0x40)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_s13_big_") as td:
            tpath = Path(td)
            snap = tpath / "snap"
            save_dir = tpath / "save"
            save_dir.mkdir()
            cp_save, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap)])
            self.assertEqual(cp_save.returncode, 0, cp_save.stdout[-1500:])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            rows = []
            for line in (snap / "regions.tsv").read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                b_s, sz_s, _p, _fn = line.split("\t")
                rows.append((int(b_s, 16), int(sz_s, 16)))
            # Expect a 64 MiB chunk followed immediately by a 4 MiB chunk.
            chunk_pairs = [
                (b1, sz1, b2, sz2)
                for (b1, sz1) in rows
                for (b2, sz2) in rows
                if sz1 == 0x4000000 and b2 == b1 + sz1 and sz2 >= 0x400000
            ]
            self.assertTrue(chunk_pairs, f"Expected >= 2 contiguous chunks for 68 MiB region, got: {rows}")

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
            self.assertIn("BIGCHUNK_OK", cp_load.stdout)


if __name__ == "__main__":
    unittest.main()
