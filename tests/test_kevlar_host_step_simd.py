#!/usr/bin/env python3
"""Tests for opt-in --host-step-simd native host stepping in KEVLAR."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, Asm64, KevlarTestBase, build_synthetic_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarHostStepSimd(KevlarTestBase):
    def test_vfmadd231pd_opt_in_reg_and_riprel(self) -> None:
        # Data layout:
        #   0x000: xmm0 = [2.0, 3.0]
        #   0x010: xmm1 = [4.0, 5.0]
        #   0x020: xmm2 = [10.0, 20.0]
        #   0x030: mem  = [6.0, 7.0]
        #   0x040: out1 = expected xmm2 + xmm0*xmm1 = [18.0, 35.0]
        #   0x050: out2 = expected out1 + xmm0*mem  = [30.0, 56.0]
        data_init = bytearray(0x100)
        struct.pack_into("<dd", data_init, 0x000, 2.0, 3.0)
        struct.pack_into("<dd", data_init, 0x010, 4.0, 5.0)
        struct.pack_into("<dd", data_init, 0x020, 10.0, 20.0)
        struct.pack_into("<dd", data_init, 0x030, 6.0, 7.0)

        def build_code(a: Asm64, _iat: dict[str, int]) -> int:
            # movups xmm0, [rip + data+0x000]
            # movups xmm1, [rip + data+0x010]
            # movups xmm2, [rip + data+0x020]
            # vfmadd231pd xmm2, xmm0, xmm1       (C4 E2 FD B8 D1)  -> [18.0, 35.0]
            # vfmadd231pd xmm2, xmm0, [rip+0x30] (C4 E2 FD B8 15 disp32) -> [30.0, 56.0]
            # cvttsd2si eax, xmm2 (30)
            # cmp eax, 30; jne fail
            # psrldq xmm2, 8
            # cvttsd2si eax, xmm2 (56)
            # cmp eax, 56; jne fail
            # xor eax, eax; ret
            a.emit(b"\x0F\x10\x05" + struct.pack("<i", 0x3000 - (a.rva + 7)))
            a.emit(b"\x0F\x10\x0D" + struct.pack("<i", 0x3010 - (a.rva + 7)))
            a.emit(b"\x0F\x10\x15" + struct.pack("<i", 0x3020 - (a.rva + 7)))
            # vfmadd231pd xmm2, xmm0, xmm1 (VEX.128.66.0F38.W1 B8 /r)
            a.emit(b"\xC4\xE2\xF9\xB8\xD1")
            # vfmadd231pd xmm2, xmm0, [rip + data+0x030]
            a.emit(b"\xC4\xE2\xF9\xB8\x15" + struct.pack("<i", 0x3030 - (a.rva + 9)))
            # cvttsd2si eax, xmm2
            a.emit(b"\xF2\x0F\x2C\xC2")
            a.emit(b"\x83\xF8\x1E")  # cmp eax, 30
            a.jnz("fail")
            # psrldq xmm2, 8
            a.emit(b"\x66\x0F\x73\xDA\x08")
            # cvttsd2si eax, xmm2
            a.emit(b"\xF2\x0F\x2C\xC2")
            a.emit(b"\x83\xF8\x38")  # cmp eax, 56
            a.jnz("fail")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0000001)
            a.ret()
            return 0x1000

        pe_bytes = build_synthetic_sys([], build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as td:
            work_on = Path(td) / "on"
            work_on.mkdir()
            cp_on, rep_on = self.run_kevlar(work_on, pe_bytes, extra_args=["--host-step-simd"])
            self.assertEqual(cp_on.returncode, 0, f"KEVLAR failed:\n{cp_on.stdout}\n{cp_on.stderr}")
            self.assertEqual(rep_on["driver_entry_status"], "0x0", rep_on)
            self.assertGreaterEqual(int(rep_on.get("host_step_simd_count", 0)), 2, rep_on)

            work_off = Path(td) / "off"
            work_off.mkdir()
            _cp_off, rep_off = self.run_kevlar(work_off, pe_bytes)
            self.assertEqual(int(rep_off.get("host_step_simd_count", 0)), 0, rep_off)


if __name__ == "__main__":
    unittest.main()
