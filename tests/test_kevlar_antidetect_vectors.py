#!/usr/bin/env python3
"""Regression tests for anti-detection vectors on both Unicorn and WHP backends."""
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
    RAX,
    RBX,
    RCX,
    RDX,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    build_synthetic_sys,
)


def _whp_available(exe: Path) -> bool:
    cp = subprocess.run(
        [str(exe), "--whp-check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    return cp.returncode == 0


def _build_uncaught_hv_rdmsr_sys() -> bytes:
    """Execute uncaught RDMSR(0x40000000); must stop with unhandled_msr_gp (not advance past)."""
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.mov_reg_imm64(RCX, 0x40000000)
        asm.emit(b"\x0F\x32")  # rdmsr -> #GP(0)
        # Must never reach here.
        asm.mov_reg_imm64(RAX, 0x12345678)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


def _build_antidetect_vectors_sys() -> bytes:
    """Test HV/invalid MSR #GP, CPUID leaf parity, TF+#DB boundary, LBR 0x1D9, XSETBV #GP, APERF/MPERF, SIDT/SGDT."""
    imports = ["__C_specific_handler"]
    data = bytearray(0x200)
    # 0x00..0x0F: SIDT target buffer (16B, canary at +10..+15)
    # 0x10..0x1F: SGDT target buffer (16B, canary at +10..+15)
    data[0x00:0x10] = b"\xAA" * 16
    data[0x10:0x20] = b"\xBB" * 16

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.sub_rsp(0x38)
        asm.xor_reg_reg(R12)  # pass bitmask / count

        # ---- 1) Caught #GP(0) on RDMSR/WRMSR for 0x40000000, 0x40000001, 0x400000FF, 0xDEAD1234 ----
        # Store expected status check in R13 across scopes
        asm.xor_reg_reg(R13)
        msr_cases = [
            ("r_hv0", False, 0x40000000),
            ("w_hv0", True,  0x40000000),
            ("r_hv1", False, 0x40000001),
            ("w_hvf", True,  0x400000FF),
            ("r_bad", False, 0xDEAD1234),
            ("w_bad", True,  0xDEAD1234),
        ]
        for idx, (tag, is_w, msr_id) in enumerate(msr_cases):
            asm.label(f"t_{tag}_s")
            asm.mov_reg_imm64(RCX, msr_id)
            if is_w:
                asm.xor_reg_reg(RAX)
                asm.xor_reg_reg(RDX)
                asm.emit(b"\x0F\x30")  # wrmsr
            else:
                asm.emit(b"\x0F\x32")  # rdmsr
            asm.label(f"t_{tag}_e")
            asm.mov_reg_imm64(RAX, 0xC0001000 + idx)
            asm.jmp_label("epilog")
            asm.label(f"x_{tag}")
            asm.cmp_eax_imm32(0xC0000096)
            asm.jnz(f"fail_msr_{idx}")
            asm.emit(b"\x49\xFF\xC5")  # inc r13
            asm.jmp_label(f"next_msr_{idx}")
            asm.label(f"fail_msr_{idx}")
            asm.mov_reg_imm64(RAX, 0xC0001100 + idx)
            asm.jmp_label("epilog")
            asm.label(f"next_msr_{idx}")

        # Verify all 6 MSR #GP faults caught
        asm.emit(b"\x49\x83\xFD\x06")  # cmp r13, 6
        asm.jnz("fail_msr_cnt")

        # ---- 2) CPUID(0x40000000) == CPUID(0x13371337) ----
        asm.mov_reg_imm64(RAX, 0x40000000)
        asm.xor_reg_reg(RCX)
        asm.emit(b"\x0F\xA2")  # cpuid
        asm.mov_reg_reg(R8, RAX)
        asm.mov_reg_reg(R9, RBX)
        asm.mov_reg_reg(R10, RCX)
        asm.mov_reg_reg(R11, RDX)

        asm.mov_reg_imm64(RAX, 0x13371337)
        asm.xor_reg_reg(RCX)
        asm.emit(b"\x0F\xA2")  # cpuid
        asm.cmp_rax_reg(R8)
        asm.jnz("fail_cpuid_par")
        asm.emit(b"\x4C\x39\xCB")  # cmp rbx, r9
        asm.jnz("fail_cpuid_par")
        asm.emit(b"\x4C\x39\xD1")  # cmp rcx, r10
        asm.jnz("fail_cpuid_par")
        asm.emit(b"\x4C\x39\xDA")  # cmp rdx, r11
        asm.jnz("fail_cpuid_par")

        # ---- 3) #DB w/ RFLAGS.TF across CPUID, RDTSC, RDMSR(0x10) ----
        # Each filter checks ExceptionCode == 0x80000004, ExceptionAddress == expected_nop_va, and (EFlags & 0x100) == 0.
        for idx, (tag, setup_insn, exiting_insn) in enumerate([
            ("tf_cpuid", lambda a: (a.mov_reg_imm64(RAX, 1), a.xor_reg_reg(RCX)), lambda a: a.emit(b"\x0F\xA2")),
            ("tf_rdtsc", lambda a: None, lambda a: a.emit(b"\x0F\x31")),
            ("tf_rdmsr", lambda a: a.mov_reg_imm64(RCX, 0x10), lambda a: a.emit(b"\x0F\x32")),
        ]):
            # Store expected ExceptionAddress (nop right after exiting insn) into .data+0x40
            asm.emit(b"\x48\x8D\x05")  # lea rax, [rip+disp32]
            asm._fixups.append((len(asm.buf), f"{tag}_nop", "rel32"))
            asm.emit(b"\x00\x00\x00\x00")
            asm.lea_reg_rva(RCX, 0x3040)
            asm.emit(b"\x48\x89\x01")  # mov [rcx], rax
            if setup_insn is not None:
                setup_insn(asm)
            asm.label(f"t_{tag}_s")
            asm.emit(b"\x9C")  # pushfq
            asm.emit(b"\x48\x81\x0C\x24\x00\x01\x00\x00")  # or qword ptr [rsp], 0x100 (TF)
            asm.emit(b"\x9D")  # popfq
            exiting_insn(asm)
            asm.label(f"{tag}_nop")
            asm.emit(b"\x90")  # nop (must NOT execute before #DB)
            asm.label(f"t_{tag}_e")
            asm.mov_reg_imm64(RAX, 0xC0001200 + idx)
            asm.jmp_label("epilog")
            asm.label(f"x_{tag}")
            # .data+0x48 was set to 0xCAFE0001 by tf_filter iff code/addr/TF all matched.
            asm.lea_reg_rva(RCX, 0x3048)
            asm.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
            asm.mov_reg_imm64(RBX, 0xCAFE0001)
            asm.cmp_rax_reg(RBX)
            asm.jnz(f"fail_tf_{idx}")
            asm.emit(b"\x48\xC7\x01\x00\x00\x00\x00")  # mov qword ptr [rcx], 0
            asm.jmp_label(f"next_tf_{idx}")
            asm.label(f"fail_tf_{idx}")
            asm.mov_reg_imm64(RAX, 0xC0001210 + idx)
            asm.jmp_label("epilog")
            asm.label(f"next_tf_{idx}")

        # ---- 4) IA32_DEBUGCTL (0x1D9) LBR bit 1 preservation across CPUID ----
        asm.mov_reg_imm64(RCX, 0x1D9)
        asm.mov_reg_imm64(RAX, 1)
        asm.xor_reg_reg(RDX)
        asm.emit(b"\x0F\x30")  # wrmsr
        asm.xor_reg_reg(RAX)
        asm.xor_reg_reg(RCX)
        asm.emit(b"\x0F\xA2")  # cpuid
        asm.mov_reg_imm64(RCX, 0x1D9)
        asm.emit(b"\x0F\x32")  # rdmsr
        asm.emit(b"\xA8\x01")  # test al, 1
        asm.jz("fail_lbr")
        # Clear DEBUGCTL back to 0 cleanly
        asm.mov_reg_imm64(RCX, 0x1D9)
        asm.xor_reg_reg(RAX)
        asm.xor_reg_reg(RDX)
        asm.emit(b"\x0F\x30")

        # ---- 5) Invalid XSETBV -> #GP(0) (XCR0=0, XCR0=4 w/o SSE, ECX=1) ----
        for idx, (tag, ecx_v, eax_v) in enumerate([
            ("xs0", 0, 0),
            ("xs4", 0, 4),
            ("xsc", 1, 3),
        ]):
            asm.label(f"t_{tag}_s")
            asm.mov_reg_imm64(RCX, ecx_v)
            asm.mov_reg_imm64(RAX, eax_v)
            asm.xor_reg_reg(RDX)
            asm.emit(b"\x0F\x01\xD1")  # xsetbv
            asm.label(f"t_{tag}_e")
            asm.mov_reg_imm64(RAX, 0xC0001300 + idx)
            asm.jmp_label("epilog")
            asm.label(f"x_{tag}")
            asm.cmp_eax_imm32(0xC0000096)
            asm.jnz(f"fail_xs_{idx}")
            asm.jmp_label(f"next_xs_{idx}")
            asm.label(f"fail_xs_{idx}")
            asm.mov_reg_imm64(RAX, 0xC0001310 + idx)
            asm.jmp_label("epilog")
            asm.label(f"next_xs_{idx}")

        # ---- 6) APERF (0xE8) and MPERF (0xE7) monotonic progression ----
        asm.mov_reg_imm64(RCX, 0xE7)
        asm.emit(b"\x0F\x32")
        asm.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")
        asm.mov_reg_reg(R8, RAX)  # mperf1
        asm.mov_reg_imm64(RCX, 0xE8)
        asm.emit(b"\x0F\x32")
        asm.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")
        asm.mov_reg_reg(R9, RAX)  # aperf1
        # Busy loop
        asm.mov_reg_imm64(RCX, 5000)
        asm.label("spin")
        asm.emit(b"\x48\xFF\xC9")  # dec rcx
        asm.jnz("spin")
        asm.mov_reg_imm64(RCX, 0xE7)
        asm.emit(b"\x0F\x32")
        asm.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")
        asm.cmp_rax_reg(R8)  # mperf2 >= mperf1
        asm.jb("fail_perf")
        asm.mov_reg_imm64(RCX, 0xE8)
        asm.emit(b"\x0F\x32")
        asm.emit(b"\x48\xC1\xE2\x20\x48\x09\xD0")
        asm.cmp_rax_reg(R9)  # aperf2 >= aperf1
        asm.jb("fail_perf")
        asm.jmp_label("check_dt")

        asm.label("fail_perf")
        asm.mov_reg_imm64(RAX, 0xC0001400)
        asm.jmp_label("epilog")

        # ---- 7) SIDT / SGDT 10-byte write in 64-bit mode with canary at [+10..+15] ----
        asm.label("check_dt")
        asm.lea_reg_rva(RAX, 0x3000)
        asm.emit(b"\x0F\x01\x08")  # sidt [rax]
        asm.lea_reg_rva(RAX, 0x3010)
        asm.emit(b"\x0F\x01\x00")  # sgdt [rax]
        # Verify limit != 0xAAAA and canary at +10 == 0xAAAA (sidt) and 0xBBBB (sgdt)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.emit(b"\x0F\xB7\x01")  # movzx eax, word ptr [rcx]
        asm.cmp_eax_imm32(0xAAAA)
        asm.jz("fail_dt")
        asm.emit(b"\x0F\xB7\x41\x0A")  # movzx eax, word ptr [rcx+10]
        asm.cmp_eax_imm32(0xAAAA)
        asm.jnz("fail_dt")
        asm.lea_reg_rva(RCX, 0x3010)
        asm.emit(b"\x0F\xB7\x01")
        asm.cmp_eax_imm32(0xBBBB)
        asm.jz("fail_dt")
        asm.emit(b"\x0F\xB7\x41\x0A")
        asm.cmp_eax_imm32(0xBBBB)
        asm.jnz("fail_dt")

        # Success!
        asm.xor_reg_reg(RAX)
        asm.jmp_label("epilog")

        asm.label("fail_msr_cnt")
        asm.mov_reg_imm64(RAX, 0xC00010FF)
        asm.jmp_label("epilog")
        asm.label("fail_cpuid_par")
        asm.mov_reg_imm64(RAX, 0xC00011FF)
        asm.jmp_label("epilog")
        asm.label("fail_lbr")
        asm.mov_reg_imm64(RAX, 0xC00012FF)
        asm.jmp_label("epilog")
        asm.label("fail_dt")
        asm.mov_reg_imm64(RAX, 0xC0001500)

        asm.label("epilog")
        asm.add_rsp(0x38)
        asm.ret()
        asm.label("func_end")

        # Filter for TF #DB checks: RCX = EXCEPTION_POINTERS*
        asm.label("tf_filter")
        asm.emit(b"\x48\x8B\x01")       # mov rax, [rcx]       (ExceptionRecord)
        asm.emit(b"\x8B\x10")           # mov edx, [rax]       (ExceptionCode)
        asm.emit(b"\x81\xFA\x04\x00\x00\x80")  # cmp edx, 0x80000004
        asm.jnz("tf_filter_bad")
        asm.emit(b"\x48\x8B\x50\x10")   # mov rdx, [rax+0x10]  (ExceptionAddress)
        asm.lea_reg_rva(R8, 0x3040)
        asm.emit(b"\x4D\x8B\x00")       # mov r8, [r8]         (expected_nop_va)
        asm.emit(b"\x4C\x39\xC2")       # cmp rdx, r8
        asm.jnz("tf_filter_bad")
        asm.emit(b"\x48\x8B\x41\x08")   # mov rax, [rcx+8]     (ContextRecord)
        asm.emit(b"\x8B\x50\x44")       # mov edx, [rax+0x44]  (EFlags)
        asm.emit(b"\xF7\xC2\x00\x01\x00\x00")  # test edx, 0x100 (TF must be cleared)
        asm.jnz("tf_filter_bad")
        asm.lea_reg_rva(R9, 0x3048)
        asm.mov_reg_imm64(RAX, 0xCAFE0001)
        asm.emit(b"\x49\x89\x01")       # mov [r9], rax
        asm.mov_reg_imm64(RAX, 1)       # EXCEPTION_EXECUTE_HANDLER
        asm.ret()
        asm.label("tf_filter_bad")
        asm.lea_reg_rva(R9, 0x3048)
        asm.mov_reg_imm64(RAX, 0xBAD00001)
        asm.emit(b"\x49\x89\x01")       # mov [r9], rax
        asm.mov_reg_imm64(RAX, 1)       # still handle so we get a clear error status
        asm.ret()

        # __C_specific_handler thunk
        asm.label("csh_thunk")
        rel = iat["__C_specific_handler"] - (asm.rva + 6)
        asm.emit(b"\xFF\x25" + struct.pack("<i", rel))
        return ep

    def unwind(asm: Asm64, _iat: dict[str, int], unw_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
        scopes = [
            ("r_hv0", 1), ("w_hv0", 1), ("r_hv1", 1), ("w_hvf", 1), ("r_bad", 1), ("w_bad", 1),
            ("tf_cpuid", asm.labels["tf_filter"]),
            ("tf_rdtsc", asm.labels["tf_filter"]),
            ("tf_rdmsr", asm.labels["tf_filter"]),
            ("xs0", 1), ("xs4", 1), ("xsc", 1),
        ]
        unw = bytearray()
        unw += struct.pack("<BBBB", (1 << 3) | 1, 4, 1, 0)  # EHANDLER, prolog=4, count=1
        unw += struct.pack("<BB", 4, (6 << 4) | 2)          # UWOP_ALLOC_SMALL 0x38 -> (0x38-8)/8 = 6
        unw += struct.pack("<H", 0)
        unw += struct.pack("<I", asm.labels["csh_thunk"])
        unw += struct.pack("<I", len(scopes))
        for tag, handler in scopes:
            unw += struct.pack(
                "<IIII",
                asm.labels[f"t_{tag}_s"],
                asm.labels[f"t_{tag}_e"],
                handler,
                asm.labels[f"x_{tag}"],
            )
        return bytes(unw), [(0x1000, asm.labels["func_end"], unw_rva)]

    return build_synthetic_sys(imports, code, data_blob=bytes(data), unwind_builder=unwind)


class KevlarAntiDetectVectorsTest(KevlarTestBase):
    def _run_sys(self, image: bytes, backend: str, expected_rc: int = 0) -> dict:
        with tempfile.TemporaryDirectory() as td:
            cp, s = self.run_kevlar(Path(td), image, extra_args=["--batch", "--backend", backend])
            self.assertEqual(cp.returncode, expected_rc, msg=f"backend={backend} rc={cp.returncode}\n{cp.stdout}\n{cp.stderr}")
            return s

    def test_uncaught_hv_rdmsr_stops_cleanly(self) -> None:
        assert self.kevlar_exe is not None
        img = _build_uncaught_hv_rdmsr_sys()
        backends = ["unicorn"]
        if _whp_available(self.kevlar_exe):
            backends.append("whp")
        for backend in backends:
            with self.subTest(backend=backend):
                s = self._run_sys(img, backend, expected_rc=1)
                self.assertEqual(s["stop_reason"], "unhandled_msr_gp", msg=json.dumps(s, indent=2))
                self.assertEqual(s["backend"]["active"], backend)
                if backend == "whp":
                    self.assertEqual(s["backend"]["switches"], 0)

    def test_antidetect_vectors_unicorn_and_whp(self) -> None:
        assert self.kevlar_exe is not None
        img = _build_antidetect_vectors_sys()
        backends = ["unicorn"]
        if _whp_available(self.kevlar_exe):
            backends.append("whp")
        for backend in backends:
            with self.subTest(backend=backend):
                s = self._run_sys(img, backend)
                self.assertEqual(
                    s["driver_entry_status"], "0x0",
                    msg=f"backend={backend} status={s['driver_entry_status']} stop={s['stop_reason']}",
                )
                self.assertEqual(s["backend"]["active"], backend)
                self.assertEqual(s["seh_count"], 12, msg=f"backend={backend} seh={s['seh_count']}")
                if backend == "whp":
                    self.assertEqual(s["backend"]["switches"], 0)


if __name__ == "__main__":
    unittest.main()
