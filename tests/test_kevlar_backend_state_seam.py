#!/usr/bin/env python3
"""Integration tests for ICpuBackend/UnicornBackend seam and Snapshot v4 state preservation."""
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
    RBX,
    RCX,
    RDX,
    build_synthetic_sys,
)


def _build_backend_parity_sys() -> bytes:
    """Exercise GPRs, YMM/AVX, CR8, XGETBV, RDMSR, and SEH recovery through ICpuBackend."""
    imports = ["__C_specific_handler"]
    data = bytearray(0x100)
    struct.pack_into("<I", data, 0x00, 0x3F800000)  # 1.0f for vbroadcastss

    def code(a: Asm64, iat: dict[str, int]) -> int:
        a.label("fn_begin")
        a.push_reg(RBX)
        a.push_reg(R12)
        a.sub_rsp(0x38)
        a.label("prolog_end")

        # Save/raise/check/restore CR8 (IRQL)
        a.emit(b"\x44\x0F\x20\xC3")          # mov rbx, cr8
        a.mov_reg_imm64(RAX, 2)
        a.emit(b"\x44\x0F\x22\xC0")          # mov cr8, rax
        a.emit(b"\x44\x0F\x20\xC0")          # mov rax, cr8
        a.emit(b"\x83\xF8\x02")              # cmp eax, 2
        a.jnz("fail_cr8")
        a.emit(b"\x44\x0F\x22\xC3")          # mov cr8, rbx

        # Check XGETBV(0) has x87|SSE bits
        a.xor_reg_reg(RCX)
        a.emit(b"\x0F\x01\xD0")              # xgetbv
        a.emit(b"\x83\xE0\x03")              # and eax, 3
        a.emit(b"\x83\xF8\x03")              # cmp eax, 3
        a.jnz("fail_xcr0")

        # Check RDMSR(IA32_EFER=0xC0000080) has LME|LMA
        a.mov_reg_imm64(RCX, 0xC0000080)
        a.emit(b"\x0F\x32")                  # rdmsr
        a.emit(b"\x25\x00\x05\x00\x00")      # and eax, 0x500
        a.emit(b"\x3D\x00\x05\x00\x00")      # cmp eax, 0x500
        a.jnz("fail_efer")

        # AVX YMM register exercise (vzeroupper; SSE scalar float load keeps Unicorn TCG happy without AVX host-step)
        a.lea_reg_rva(RCX, 0x3000)
        a.emit(b"\xF3\x0F\x10\x01")          # movss xmm0, dword ptr [rcx]
        a.emit(b"\x0F\x57\xC9")              # xorps xmm1, xmm1
        a.emit(b"\xC5\xF8\x77")              # vzeroupper

        # Trigger and recover from a deliberate #UD via SEH
        a.label("try_ud_begin")
        a.emit(b"\x0F\x0B")                  # ud2
        a.mov_reg_imm64(RAX, 0xC0000F01)
        a.jmp_label("epilog")
        a.label("try_ud_end")

        a.label("except_ud")
        a.mov_reg_imm64(R12, 0x13579BDF)
        a.mov_reg_imm64(RAX, 0)
        a.jmp_label("epilog")

        a.label("fail_cr8")
        a.mov_reg_imm64(RAX, 0xC0000F11)
        a.jmp_label("epilog")
        a.label("fail_xcr0")
        a.mov_reg_imm64(RAX, 0xC0000F12)
        a.jmp_label("epilog")
        a.label("fail_efer")
        a.mov_reg_imm64(RAX, 0xC0000F13)

        a.label("epilog")
        a.add_rsp(0x38)
        a.pop_reg(R12)
        a.pop_reg(RBX)
        a.ret()
        a.label("fn_end")

        a.label("csh_thunk")
        a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
        return 0x1000

    def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
        prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
        unw = bytearray()
        unw += struct.pack("<BBBB", 0x09, prolog_sz, 3, 0)
        unw += struct.pack("<BBBBBBH", prolog_sz, 0x62, 3, 0xC0, 1, 0x30, 0)
        unw += struct.pack("<II", a.labels["csh_thunk"], 1)
        unw += struct.pack("<IIII", a.labels["try_ud_begin"], a.labels["try_ud_end"], 1, a.labels["except_ud"])
        return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

    return build_synthetic_sys(imports, code, bytes(data), unwind_builder=build_unwind)


def _build_snapshot_sysreg_roundtrip_sys() -> bytes:
    """Create device + symlink to trigger snapshot, then check EFER/CR8/GPR survive resume."""
    imports = ["RtlInitUnicodeString", "IoCreateDevice", "IoCreateSymbolicLink"]
    dev_name = "\\Device\\KevlarSnapSeam\x00".encode("utf-16le")
    sym_name = "\\??\\KevlarSnapSeam\x00".encode("utf-16le")
    data = bytearray(0x200)
    data[0 : len(dev_name)] = dev_name
    data[0x80 : 0x80 + len(sym_name)] = sym_name

    def code(a: Asm64, iat: dict[str, int]) -> int:
        a.push_reg(R12)
        a.push_reg(R13)
        a.sub_rsp(0x58)
        a.mov_reg_reg(R12, RCX)  # DriverObject

        a.lea_reg_rva(RCX, 0x3100)
        a.lea_reg_rva(RDX, 0x3000)
        a.call_iat(iat["RtlInitUnicodeString"])

        a.lea_reg_rva(RCX, 0x3110)
        a.lea_reg_rva(RDX, 0x3080)
        a.call_iat(iat["RtlInitUnicodeString"])

        a.mov_reg_reg(RCX, R12)
        a.xor_reg_reg(RDX)
        a.lea_reg_rva(R8, 0x3100)
        a.mov_reg_imm64(R9, 0x22)
        a.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
        a.emit(b"\xC6\x44\x24\x28\x00")
        a.lea_reg_rva(RAX, 0x3120)
        a.mov_rsp_off_reg(0x30, RAX)
        a.call_iat(iat["IoCreateDevice"])
        a.fail_if_nonzero_eax(1, "epilog")

        # Keep a sentinel value in callee-saved r13 and raise IRQL to 1 before symlink snapshot.
        a.mov_reg_imm64(R13, 0x55AA1234BEEF9900)
        a.mov_reg_imm64(RAX, 1)
        a.emit(b"\x44\x0F\x22\xC0")          # mov cr8, rax

        a.lea_reg_rva(RCX, 0x3110)
        a.lea_reg_rva(RDX, 0x3100)
        a.call_iat(iat["IoCreateSymbolicLink"])
        a.fail_if_nonzero_eax(2, "epilog")

        # Post-snapshot checks (verified both inline and after --load-snapshot --resume-snapshot)
        a.mov_reg_imm64(RAX, 0x55AA1234BEEF9900)
        a.cmp_rax_reg(R13)
        a.jnz("bad_gpr")

        a.emit(b"\x44\x0F\x20\xC0")          # mov rax, cr8
        a.emit(b"\x83\xF8\x01")              # cmp eax, 1
        a.jnz("bad_cr8")

        a.mov_reg_imm64(RCX, 0xC0000080)
        a.emit(b"\x0F\x32")                  # rdmsr IA32_EFER
        a.emit(b"\x25\x00\x05\x00\x00")      # and eax, 0x500
        a.emit(b"\x3D\x00\x05\x00\x00")      # cmp eax, 0x500
        a.jnz("bad_efer")

        a.xor_reg_reg(RAX)
        a.emit(b"\x44\x0F\x22\xC0")          # mov cr8, rax (restore PASSIVE_LEVEL)
        a.jmp_label("epilog")

        a.label("bad_gpr")
        a.mov_reg_imm64(RAX, 0xC0000F21)
        a.jmp_label("epilog")
        a.label("bad_cr8")
        a.mov_reg_imm64(RAX, 0xC0000F22)
        a.jmp_label("epilog")
        a.label("bad_efer")
        a.mov_reg_imm64(RAX, 0xC0000F23)

        a.label("epilog")
        a.add_rsp(0x58)
        a.pop_reg(R13)
        a.pop_reg(R12)
        a.ret()
        return 0x1000

    return build_synthetic_sys(imports, code, bytes(data))


class TestKevlarBackendStateSeam(KevlarTestBase):
    def test_unicorn_and_auto_backend_state_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_bytes = _build_backend_parity_sys()

            u_dir = root / "unicorn"
            u_dir.mkdir()
            cp_u, sum_u = self.run_kevlar(u_dir, sys_bytes, ["--backend", "unicorn"])
            self.assertEqual(cp_u.returncode, 0, cp_u.stdout + cp_u.stderr)
            self.assertEqual(int(sum_u["driver_entry_status"], 16), 0, json.dumps(sum_u, indent=2))
            self.assertEqual(sum_u["seh_count"], 1, json.dumps(sum_u, indent=2))

            a_dir = root / "auto"
            a_dir.mkdir()
            cp_a, sum_a = self.run_kevlar(a_dir, sys_bytes, ["--backend", "auto"])
            self.assertEqual(cp_a.returncode, 0, cp_a.stdout + cp_a.stderr)
            self.assertEqual(int(sum_a["driver_entry_status"], 16), 0, json.dumps(sum_a, indent=2))
            self.assertEqual(sum_a["seh_count"], 1, json.dumps(sum_a, indent=2))
            self.assertEqual(sum_u["final_regs"], sum_a["final_regs"])

    def test_snapshot_v4_sysregs_roundtrip_via_backend_seam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_bytes = _build_snapshot_sysreg_roundtrip_sys()
            snap_dir = root / "snap"

            save_dir = root / "save"
            save_dir.mkdir()
            cp_s, sum_s = self.run_kevlar(
                save_dir,
                sys_bytes,
                ["--save-snapshot-on-symlink", str(snap_dir)],
            )
            self.assertEqual(cp_s.returncode, 0, cp_s.stdout + cp_s.stderr)
            self.assertEqual(int(sum_s["driver_entry_status"], 16), 0, json.dumps(sum_s, indent=2))
            self.assertTrue((snap_dir / "regs.bin").is_file())

            res_dir = root / "resume"
            res_dir.mkdir()
            cp_r, sum_r = self.run_kevlar(
                res_dir,
                sys_bytes,
                ["--load-snapshot", str(snap_dir), "--resume-snapshot"],
            )
            self.assertEqual(cp_r.returncode, 0, cp_r.stdout + cp_r.stderr)
            self.assertEqual(int(sum_r["driver_entry_status"], 16), 0, json.dumps(sum_r, indent=2))
            self.assertEqual(sum_s["final_regs"], sum_r["final_regs"])


if __name__ == "__main__":
    unittest.main()
