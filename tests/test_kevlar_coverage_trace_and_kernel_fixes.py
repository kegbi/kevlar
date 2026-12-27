#!/usr/bin/env python3
"""Integration tests for KPCR LockArray, RtlPcToFileHeader, IoQueryFileInformation, coverage, trace/check, poke, and watch-rva."""
from __future__ import annotations

import json
import struct
import subprocess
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
    RBX,
    RCX,
    RDX,
    build_synthetic_sys,
)


def _build_kernel_fixes_sys() -> bytes:
    """Verify gs:[0x28] LockArray/LockQueue, RtlPcToFileHeader, and IoQueryFileInformation."""
    imports = [
        "RtlPcToFileHeader",
        "IoQueryFileInformation",
    ]
    file_name = "\\testdir\\sample.bin".encode("utf-16le")
    data = bytearray(0x400)
    # 0x3000: FILE_OBJECT (0xE0 bytes)
    #   FileName (UNICODE_STRING) at +0x58 (Length, MaxLen, pad, Buffer)
    #   CurrentByteOffset at +0x68 = 0x1234
    struct.pack_into("<HHI", data, 0x58, len(file_name), len(file_name), 0)
    struct.pack_into("<Q", data, 0x68, 0x1234)
    # 0x3100: UTF-16LE filename bytes
    data[0x100 : 0x100 + len(file_name)] = file_name
    # 0x3200: output buffer (0x180 bytes)
    # 0x3380: ReturnedLength (ULONG)
    # 0x3390: BaseOfImage output pointer

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.label("entry")
        asm.push_reg(R12)
        asm.push_reg(R13)
        asm.sub_rsp(0x48)
        asm.mov_reg_reg(R12, RCX)  # DriverObject

        # 1) Check gs:[0x28] (KPCR.LockArray) -> non-null, slot 6 ([+0x68]) Lock ptr non-null & writable
        asm.emit(b"\x65\x48\x8B\x04\x25\x28\x00\x00\x00")  # mov rax, gs:[0x28]
        asm.fail_if_zero(1, "epilog")
        asm.emit(b"\x48\x8B\x48\x68")                      # mov rcx, [rax+0x68]  (LockArray[6].Lock)
        asm.mov_reg_reg(RAX, RCX)
        asm.fail_if_zero(2, "epilog")
        # lock cmpxchg [rcx], rdx (acquire/verify writable 0 -> 1 -> 0)
        asm.xor_reg_reg(RAX)
        asm.mov_reg_imm64(RDX, 1)
        asm.emit(b"\xF0\x48\x0F\xB1\x11")                  # lock cmpxchg [rcx], rdx
        asm.fail_if_nonzero_eax(3, "epilog")
        asm.xor_reg_reg(RAX)
        asm.emit(b"\x48\x89\x01")                          # mov [rcx], rax

        # 2) RtlPcToFileHeader(entry, &baseOut) == DriverObject->DriverStart
        asm.lea_reg_label(RCX, "entry")
        asm.lea_reg_rva(RDX, 0x3390)
        asm.call_iat(iat["RtlPcToFileHeader"])
        asm.emit(b"\x49\x8B\x4C\x24\x18")                  # mov rcx, [r12+0x18] (DriverStart)
        asm.cmp_rax_reg(RCX)
        asm.jz("pc_hdr_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F10)
        asm.jmp_label("epilog")
        asm.label("pc_hdr_ok")
        asm.mov_rax_rva64(0x3390)
        asm.emit(b"\x49\x8B\x4C\x24\x18")
        asm.cmp_rax_reg(RCX)
        asm.jz("pc_hdr_out_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F11)
        asm.jmp_label("epilog")
        asm.label("pc_hdr_out_ok")

        # 3) RtlPcToFileHeader(0x1234, &baseOut) == NULL
        asm.mov_reg_imm64(RCX, 0x1234)
        asm.lea_reg_rva(RDX, 0x3390)
        asm.call_iat(iat["RtlPcToFileHeader"])
        asm.test_rax_rax()
        asm.jz("pc_null_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F12)
        asm.jmp_label("epilog")
        asm.label("pc_null_ok")

        # Wire FileObject.FileName.Buffer = 0x3100
        asm.lea_reg_rva(RAX, 0x3100)
        asm.mov_rva64_rax(0x3060)

        # 4) IoQueryFileInformation(FileObject, FileBasicInformation=4, 40, outBuf, &retLen)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 4)
        asm.mov_reg_imm64(R8, 40)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.fail_if_nonzero_eax(20, "epilog")
        asm.emit(b"\x8B\x05" + struct.pack("<i", 0x3380 - (asm.rva + 6)))  # mov eax, [retLen]
        asm.cmp_eax_imm32(40)
        asm.jz("basic_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F21)
        asm.jmp_label("epilog")
        asm.label("basic_ok")

        # 5) FileStandardInformation=5, 24 bytes
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 5)
        asm.mov_reg_imm64(R8, 24)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.fail_if_nonzero_eax(22, "epilog")

        # 6) FilePositionInformation=14, 8 bytes -> 0x1234
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 14)
        asm.mov_reg_imm64(R8, 8)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.fail_if_nonzero_eax(23, "epilog")
        asm.mov_rax_rva64(0x3200)
        asm.mov_reg_imm64(RCX, 0x1234)
        asm.cmp_rax_reg(RCX)
        asm.jz("pos_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F24)
        asm.jmp_label("epilog")
        asm.label("pos_ok")

        # 7) FileNameInformation=9 with small buffer (12 bytes) -> STATUS_BUFFER_OVERFLOW (0x80000005)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 9)
        asm.mov_reg_imm64(R8, 12)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.cmp_eax_imm32(0x80000005)
        asm.jz("name_ovf_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F25)
        asm.jmp_label("epilog")
        asm.label("name_ovf_ok")

        # 8) FileNameInformation=9 with full buffer (0x100) -> STATUS_SUCCESS
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 9)
        asm.mov_reg_imm64(R8, 0x100)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.fail_if_nonzero_eax(26, "epilog")

        # 9) Unsupported class 99 -> STATUS_INVALID_INFO_CLASS (0xC0000003)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 99)
        asm.mov_reg_imm64(R8, 0x20)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.cmp_eax_imm32(0xC0000003)
        asm.jz("bad_cls_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F27)
        asm.jmp_label("epilog")
        asm.label("bad_cls_ok")

        # 10) Too-small fixed buffer (FileBasicInformation=4, 8B) -> STATUS_INFO_LENGTH_MISMATCH (0xC0000004)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.mov_reg_imm64(RDX, 4)
        asm.mov_reg_imm64(R8, 8)
        asm.lea_reg_rva(R9, 0x3200)
        asm.lea_reg_rva(RAX, 0x3380)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.call_iat(iat["IoQueryFileInformation"])
        asm.cmp_eax_imm32(0xC0000004)
        asm.jz("short_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F28)
        asm.jmp_label("epilog")
        asm.label("short_ok")

        asm.xor_reg_reg(RAX)
        asm.label("epilog")
        asm.add_rsp(0x48)
        asm.pop_reg(R13)
        asm.pop_reg(R12)
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


def _build_branch_sys() -> bytes:
    """Branches on byte at RVA 0x3000 (0 -> path_a, nonzero -> path_b)."""
    data = bytearray(0x100)
    data[0] = 0

    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.label("entry")
        asm.push_reg(RBX)
        asm.lea_reg_rva(RAX, 0x3000)
        asm.emit(b"\x0F\xB6\x00")  # movzx eax, byte ptr [rax]
        asm.test_al_al()
        asm.jnz("path_b")

        asm.label("path_a")
        asm.mov_reg_imm64(RAX, 0x11)
        asm.jmp_label("done")

        asm.label("path_b")
        asm.mov_reg_imm64(RAX, 0x22)

        asm.label("done")
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code, bytes(data))


class TestKevlarCoverageTraceAndKernelFixes(KevlarTestBase):
    def test_kpcr_lock_array_rtl_pc_to_file_header_and_io_query_file_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cp, summary = self.run_kevlar(root, _build_kernel_fixes_sys(), ["--batch"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(summary["stop_reason"], "completed")
            self.assertEqual(int(summary["driver_entry_status"], 16), 0)

    def test_coverage_afl_bitmap_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv_bytes = _build_branch_sys()
            d1 = root / "run1"
            d2 = root / "run2"
            d1.mkdir()
            d2.mkdir()
            bmp1 = root / "cov1.bin"
            tsv1 = root / "cov1.tsv"
            cp1, sum1 = self.run_kevlar(
                d1,
                drv_bytes,
                ["--afl-bitmap", str(bmp1), "--coverage-out", str(tsv1)],
            )
            self.assertEqual(cp1.returncode, 0, cp1.stdout + cp1.stderr)
            self.assertEqual(bmp1.stat().st_size, 65536)
            self.assertTrue(tsv1.is_file())
            cov1 = sum1["coverage"]
            self.assertGreater(cov1["unique_edges"], 0)
            self.assertGreater(cov1["afl_bitmap_nonzero"], 0)

            # Re-run same path with baseline -> 0 new edges
            tsv2 = root / "cov2.tsv"
            cp2, sum2 = self.run_kevlar(
                d2,
                drv_bytes,
                ["--coverage-base", str(tsv1), "--coverage-out", str(tsv2)],
            )
            self.assertEqual(cp2.returncode, 0, cp2.stdout + cp2.stderr)
            self.assertEqual(sum2["coverage"]["new_edges"], 0)

            # Flip branch byte with --poke -> new edge discovered!
            d3 = root / "run3"
            d3.mkdir()
            cp3, sum3 = self.run_kevlar(
                d3,
                drv_bytes,
                ["--poke", "0x3000=1:1", "--coverage-base", str(tsv1)],
            )
            self.assertEqual(cp3.returncode, 0, cp3.stdout + cp3.stderr)
            self.assertGreater(sum3["coverage"]["new_edges"], 0)
            self.assertEqual(int(sum3["driver_entry_status"], 16), 0x22)

    def test_trace_check_match_divergence_and_watch_rva(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv_bytes = _build_branch_sys()
            trace_file = root / "baseline.trace"

            d1 = root / "rec"
            d1.mkdir()
            cp1, sum1 = self.run_kevlar(
                d1,
                drv_bytes,
                ["--trace", str(trace_file), "--watch-rva", "0x1000"],
            )
            self.assertEqual(cp1.returncode, 0, cp1.stdout + cp1.stderr)
            self.assertTrue(trace_file.is_file())
            self.assertEqual(sum1["watch_rva_hits"][0]["rva"], "0x1000")
            self.assertGreaterEqual(sum1["watch_rva_hits"][0]["hits"], 1)

            # Same execution checks cleanly
            d2 = root / "ok_check"
            d2.mkdir()
            cp2, sum2 = self.run_kevlar(d2, drv_bytes, ["--check", str(trace_file)])
            self.assertEqual(cp2.returncode, 0, cp2.stdout + cp2.stderr)
            self.assertEqual(sum2["stop_reason"], "completed")

            # Poke branch byte -> deterministic trace divergence (exit 1)
            d3 = root / "div_check"
            d3.mkdir()
            cp3, sum3 = self.run_kevlar(d3, drv_bytes, ["--poke", "0x3000=1:1", "--check", str(trace_file)])
            self.assertNotEqual(cp3.returncode, 0)
            self.assertEqual(sum3["stop_reason"], "trace_divergence")
            self.assertIn("trace_divergence", sum3)
            self.assertEqual(sum3["trace_divergence"]["reason"], "rip_mismatch")

    def test_new_cli_flags_validation(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = root / "branch.sys"
            drv.write_bytes(_build_branch_sys())
            for opt in (
                "--afl-bitmap",
                "--coverage-out",
                "--coverage-base",
                "--trace",
                "--check",
                "--poke",
                "--watch-rva",
            ):
                cp = subprocess.run(
                    [str(self.kevlar_exe), "--offline", str(drv), opt],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(cp.returncode, 0)
                self.assertIn(f"Missing argument for {opt}", cp.stderr)

            # Invalid --poke and out-of-bounds --poke
            cp_bad = subprocess.run(
                [str(self.kevlar_exe), "--offline", str(drv), "--poke", "0x3000=0x1FF:1"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cp_bad.returncode, 0)
            self.assertIn("Invalid --poke", cp_bad.stderr)

            cp_oob = subprocess.run(
                [str(self.kevlar_exe), "--offline", "--out-dir", str(root / "oob"), str(drv), "--poke", "0x900000=1:8"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cp_oob.returncode, 0)
            self.assertIn("Out-of-bounds --poke", cp_oob.stderr)


if __name__ == "__main__":
    unittest.main()
