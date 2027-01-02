#!/usr/bin/env python3
"""Integration tests for Phase D: WHP hardware backend, SEH, hybrid Unicorn handoff, watchdog, and compute benchmark."""
from __future__ import annotations

import json
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from _synth_pe64 import (
    Asm64,
    KevlarTestBase,
    RAX,
    RBX,
    RCX,
    RDX,
    RDI,
    RSI,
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


def _whp_probe(exe: Path) -> dict[str, object]:
    cp = subprocess.run(
        [str(exe), "--whp-check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    if cp.returncode != 0:
        return {}
    try:
        return json.loads(cp.stdout)
    except json.JSONDecodeError:
        return {}


def _whp_available(exe: Path) -> bool:
    return bool(_whp_probe(exe).get("available"))


def _nested_svm_available(exe: Path) -> bool:
    p = _whp_probe(exe)
    return bool(p.get("supports_nested_svm")) and bool(p.get("nested_svm_smoke_ok"))


def _build_whp_kernel_parity_sys() -> bytes:
    """Exercise kernel APIs, GS:[0x30], KUSD read, CR8, CPUID, RDTSC/RDTSCP, RDMSR (native + #GP), and PCI IN."""
    data = bytearray(0x200)
    # UNICODE_STRING for L"\\Device\\KevlarWhp"
    dev_name = "\\Device\\KevlarWhp".encode("utf-16-le")
    data[0x00 : len(dev_name)] = dev_name
    imports = ["ExAllocatePoolWithTag", "RtlInitUnicodeString", "IoCreateDevice"]

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.push_reg(RBX)
        asm.push_reg(RSI)
        asm.push_reg(R12)
        asm.push_reg(R13)
        asm.sub_rsp(0x48)

        asm.mov_reg_reg(RSI, RCX)  # DriverObject

        # 1) ExAllocatePoolWithTag(NonPagedPool=0, 0x200, 'PHWK')
        asm.xor_reg_reg(RCX)
        asm.mov_reg_imm64(RDX, 0x200)
        asm.mov_reg_imm64(R8, 0x4B574850)
        asm.call_iat(iat["ExAllocatePoolWithTag"])
        asm.test_rax_rax()
        asm.jz("fail_alloc")
        asm.mov_reg_reg(RBX, RAX)
        # Write sentinel pattern into newly allocated pool (verifies SyncRegions after sentinel!)
        asm.mov_reg_imm64(RAX, 0x1122334455667788)
        asm.emit(b"\x48\x89\x03")  # mov [rbx], rax
        asm.emit(b"\x48\x8B\x0B")  # mov rcx, [rbx]
        asm.cmp_rax_reg(RCX)
        asm.jnz("fail_pool")

        # 2) RtlInitUnicodeString + IoCreateDevice
        asm.lea_reg_rva(RCX, 0x3080)  # UNICODE_STRING dest
        asm.lea_reg_rva(RDX, 0x3000)  # L"\\Device\\KevlarWhp"
        asm.call_iat(iat["RtlInitUnicodeString"])

        asm.mov_reg_reg(RCX, RSI)
        asm.xor_reg_reg(RDX)
        asm.lea_reg_rva(R8, 0x3080)
        asm.mov_reg_imm64(R9, 0x22)
        asm.mov_reg_imm64(RAX, 0)
        asm.mov_rsp_off_reg(0x20, RAX)  # DeviceCharacteristics = 0
        asm.mov_rsp_off_reg(0x28, RAX)  # Exclusive = 0
        asm.lea_reg_rva(RAX, 0x30A0)    # &DeviceObject
        asm.mov_rsp_off_reg(0x30, RAX)
        asm.call_iat(iat["IoCreateDevice"])
        asm.emit(b"\x85\xC0")  # test eax, eax
        asm.jnz("fail_dev")

        # 3) GS:[0x18] (KPCR->Self) non-null
        asm.emit(b"\x65\x48\x8B\x04\x25\x18\x00\x00\x00")
        asm.test_rax_rax()
        asm.jz("fail_gs")
        asm.mov_reg_reg(R10, RAX)  # keep in caller-saved R10 for final_regs assertion

        # 4) KUSD read (NtBuildNumber @ +0x260)
        asm.mov_reg_imm64(RCX, 0xFFFFF78000000260)
        asm.emit(b"\x8B\x01")  # mov eax, [rcx]
        asm.emit(b"\x85\xC0")  # test eax, eax
        asm.jz("fail_kusd")

        # 5) Native MOV CR8 raise/read/restore
        asm.emit(b"\x44\x0F\x20\xC1")  # mov rcx, cr8
        asm.mov_reg_imm64(RAX, 2)
        asm.emit(b"\x44\x0F\x22\xC0")  # mov cr8, rax
        asm.emit(b"\x44\x0F\x20\xC0")  # mov rax, cr8
        asm.emit(b"\x83\xF8\x02")      # cmp eax, 2
        asm.jnz("fail_cr8")
        asm.emit(b"\x44\x0F\x22\xC1")  # mov cr8, rcx

        # 6) CPUID leaf 0
        asm.xor_reg_reg(RAX)
        asm.xor_reg_reg(RCX)
        asm.emit(b"\x0F\xA2")  # cpuid
        asm.emit(b"\x85\xC0")  # test eax, eax
        asm.jz("fail_cpuid")

        # 7) RDTSC + RDTSCP monotonic
        asm.emit(b"\x0F\x31")              # rdtsc
        asm.emit(b"\x48\xC1\xE2\x20")      # shl rdx, 32
        asm.emit(b"\x48\x09\xD0")          # or rax, rdx
        asm.mov_reg_reg(R13, RAX)
        asm.emit(b"\x0F\x01\xF9")          # rdtscp
        asm.emit(b"\x48\xC1\xE2\x20")      # shl rdx, 32
        asm.emit(b"\x48\x09\xD0")          # or rax, rdx
        asm.emit(b"\x4C\x39\xE8")          # cmp rax, r13
        asm.emit(b"\x72\x02")              # jb skip
        asm.emit(b"\x90\x90")

        # 8) RDMSR: 0xC0000080 (EFER, LME+LMA set) + #GP-trapped 0x1A0 / 0x3A
        asm.mov_reg_imm64(RCX, 0xC0000080)
        asm.emit(b"\x0F\x32")  # rdmsr
        asm.emit(b"\x25\x00\x05\x00\x00")  # and eax, 0x500
        asm.cmp_eax_imm32(0x500)
        asm.jnz("fail_efer")
        asm.mov_reg_imm64(RCX, 0x1A0)
        asm.emit(b"\x0F\x32")  # rdmsr 0x1A0 (#GP fallback on AMD)
        asm.mov_reg_imm64(RCX, 0x3A)
        asm.emit(b"\x0F\x32")  # rdmsr 0x3A (#GP fallback on AMD)

        # 9) PCI config space OUT 0xCF8 / IN 0xCFC (non-string I/O)
        asm.mov_reg_imm64(RDX, 0xCF8)
        asm.mov_reg_imm64(RAX, 0x80000000)
        asm.emit(b"\xEF")  # out dx, eax
        asm.mov_reg_imm64(RDX, 0xCFC)
        asm.emit(b"\xED")  # in eax, dx
        asm.mov_reg_reg(R13, RAX)

        asm.xor_reg_reg(RAX)
        asm.jmp_label("done")

        for name, code_val in (
            ("fail_alloc", 0xC0001001),
            ("fail_pool",  0xC0001002),
            ("fail_dev",   0xC0001003),
            ("fail_gs",    0xC0001004),
            ("fail_kusd",  0xC0001005),
            ("fail_cr8",   0xC0001006),
            ("fail_cpuid", 0xC0001007),
            ("fail_efer",  0xC0001008),
        ):
            asm.label(name)
            asm.mov_reg_imm64(RAX, code_val)
            asm.jmp_label("done")

        asm.label("done")
        asm.add_rsp(0x48)
        asm.pop_reg(R13)
        asm.pop_reg(R12)
        asm.pop_reg(RSI)
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


def _build_whp_seh_sys() -> bytes:
    """Trigger #UD and a read-only KUSD #PF caught by x64 scope-table SEH handlers (seh_count == 2)."""
    imports = ["__C_specific_handler"]

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.sub_rsp(0x28)
        asm.xor_reg_reg(R12)

        # Scope 1: #UD
        asm.label("try1_begin")
        asm.emit(b"\x0F\x0B")  # ud2
        asm.label("try1_end")
        asm.jmp_label("fail")

        asm.label("except1")
        asm.emit(b"\x49\xFF\xC4")  # inc r12

        # Scope 2: read-only KUSD write -> #PF
        asm.label("try2_begin")
        asm.mov_reg_imm64(RCX, 0xFFFFF7800000026C)
        asm.emit(b"\xC7\x01\x99\x00\x00\x00")  # mov dword ptr [rcx], 0x99
        asm.label("try2_end")
        asm.jmp_label("fail")

        asm.label("except2")
        asm.emit(b"\x49\xFF\xC4")  # inc r12
        asm.emit(b"\x49\x83\xFC\x02")  # cmp r12, 2
        asm.jnz("fail")
        asm.xor_reg_reg(RAX)
        asm.add_rsp(0x28)
        asm.ret()

        asm.label("fail")
        asm.mov_reg_imm64(RAX, 0xC0001100)
        asm.add_rsp(0x28)
        asm.ret()
        asm.label("func_end")

        # Real __C_specific_handler thunk (jmp qword ptr [iat.__C_specific_handler])
        asm.label("csh_thunk")
        rel = iat["__C_specific_handler"] - (asm.rva + 6)
        asm.emit(b"\xFF\x25" + struct.pack("<i", rel))
        return ep

    def unwind(asm: Asm64, _iat: dict[str, int], unw_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
        # UNWIND_INFO with UNW_FLAG_EHANDLER (0x01), 1 unwind code (UWOP_ALLOC_SMALL 0x28 -> opinfo=4)
        # Handler RVA points to csh_thunk so ClassifyLanguageHandler detects CSpecificHandler.
        # ScopeTable: count=2 entries
        unw = bytearray()
        unw += struct.pack("<BBBB", (1 << 3) | 1, 4, 1, 0)  # Version=1, Flags=EHANDLER, SizeOfProlog=4, Count=1
        unw += struct.pack("<BB", 4, (4 << 4) | 2)          # CodeOffset=4, UWOP_ALLOC_SMALL, OpInfo=4 (40 bytes)
        unw += struct.pack("<H", 0)                         # pad to 4-byte align
        unw += struct.pack("<I", asm.labels["csh_thunk"])   # ExceptionHandler RVA -> __C_specific_handler thunk
        unw += struct.pack("<I", 2)                         # ScopeRecord count
        unw += struct.pack(
            "<IIII",
            asm.labels["try1_begin"],
            asm.labels["try1_end"],
            1,  # EXCEPTION_EXECUTE_HANDLER
            asm.labels["except1"],
        )
        unw += struct.pack(
            "<IIII",
            asm.labels["try2_begin"],
            asm.labels["try2_end"],
            1,
            asm.labels["except2"],
        )
        return bytes(unw), [(0x1000, asm.labels["func_end"], unw_rva)]

    return build_synthetic_sys(imports, code, unwind_builder=unwind)


def _build_whp_hybrid_handoff_sys() -> bytes:
    """Seed R12/R13/XMM0 on WHP, queue APC at IRQL 1 (pending_apc_cr8_masked -> Unicorn), return regs intact."""
    data = bytearray(0x100)
    struct.pack_into("<QQ", data, 0x00, 0x1122334455667788, 0x99AABBCCDDEEFF00)
    imports = ["KeGetCurrentThread", "KfRaiseIrql", "KeInitializeApc", "KeInsertQueueApc"]

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.sub_rsp(0x48)
        asm.mov_reg_imm64(R12, 0xCAFEBABE12345678)
        asm.mov_reg_imm64(R13, 0x0123456789ABCDEF)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.emit(b"\x0F\x10\x01")  # movups xmm0, [rcx]

        asm.call_iat(iat["KeGetCurrentThread"])
        asm.mov_reg_reg(R14, RAX)
        asm.mov_reg_imm64(RCX, 1)  # APC_LEVEL
        asm.call_iat(iat["KfRaiseIrql"])

        # Queue Special Kernel APC at CR8=1 -> triggers WHP->Unicorn "pending_apc_cr8_masked".
        asm.lea_reg_rva(RCX, 0x3040)
        asm.mov_reg_reg(RDX, R14)
        asm.xor_reg_reg(R8)
        asm.lea_reg_label(R9, "apc_noop")
        asm.xor_reg_reg(RAX)
        asm.mov_rsp_off_reg(0x20, RAX)
        asm.mov_rsp_off_reg(0x28, RAX)
        asm.mov_rsp_off_reg(0x30, RAX)
        asm.mov_rsp_off_reg(0x38, RAX)
        asm.call_iat(iat["KeInitializeApc"])

        asm.lea_reg_rva(RCX, 0x3040)
        asm.xor_reg_reg(RDX)
        asm.xor_reg_reg(R8)
        asm.xor_reg_reg(R9)
        asm.call_iat(iat["KeInsertQueueApc"])

        # Lower CR8 inline on Unicorn so APC delivers cleanly.
        asm.xor_reg_reg(RAX)
        asm.emit(b"\x44\x0F\x22\xC0")  # mov cr8, rax

        # Verify R12, R13, and XMM0 survived the handoff.
        asm.mov_reg_imm64(RAX, 0xCAFEBABE12345678)
        asm.cmp_rax_reg(R12)
        asm.jnz("fail")
        asm.mov_reg_imm64(RAX, 0x0123456789ABCDEF)
        asm.cmp_rax_reg(R13)
        asm.jnz("fail")
        asm.lea_reg_rva(RCX, 0x3020)
        asm.emit(b"\x0F\x11\x01")  # movups [rcx], xmm0
        asm.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
        asm.mov_reg_imm64(R8, 0x1122334455667788)
        asm.cmp_rax_reg(R8)
        asm.jnz("fail")
        asm.emit(b"\x48\x8B\x41\x08")  # mov rax, [rcx+8]
        asm.mov_reg_imm64(R8, 0x99AABBCCDDEEFF00)
        asm.cmp_rax_reg(R8)
        asm.jnz("fail")

        asm.xor_reg_reg(RAX)
        asm.add_rsp(0x48)
        asm.ret()
        asm.label("fail")
        asm.mov_reg_imm64(RAX, 0xC0001200)
        asm.add_rsp(0x48)
        asm.ret()
        asm.label("apc_noop")
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


def _build_infinite_loop_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.label("spin")
        asm.emit(b"\x90\xEB\xFD")  # nop; jmp spin
        return ep

    return build_synthetic_sys([], code)


def _build_compute_bench_sys(iters: int = 100_000_000) -> bytes:
    """100M-iteration xorshift/multiply loop storing final checksum in R12."""
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.mov_reg_imm64(RCX, iters)
        asm.mov_reg_imm64(RAX, 0x9E3779B97F4A7C15)
        asm.mov_reg_imm64(R8, 0xBF58476D1CE4E5B9)
        asm.label("loop")
        asm.emit(b"\x48\x89\xC2")          # mov rdx, rax
        asm.emit(b"\x48\xC1\xE2\x0D")      # shl rdx, 13
        asm.emit(b"\x48\x31\xD0")          # xor rax, rdx
        asm.emit(b"\x48\x89\xC2")          # mov rdx, rax
        asm.emit(b"\x48\xC1\xEA\x07")      # shr rdx, 7
        asm.emit(b"\x48\x31\xD0")          # xor rax, rdx
        asm.emit(b"\x49\x0F\xAF\xC0")      # imul rax, r8
        asm.emit(b"\x48\xFF\xC9")          # dec rcx
        asm.emit(b"\x75\xE3")              # jnz loop
        asm.mov_reg_reg(R12, RAX)
        asm.xor_reg_reg(RAX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


class TestKevlarWhpBackend(KevlarTestBase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        assert cls.kevlar_exe is not None
        if not _whp_available(cls.kevlar_exe):
            raise unittest.SkipTest("WHP is unavailable on this host (--whp-check returned non-zero)")

    def test_whp_native_kernel_and_api_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), _build_whp_kernel_parity_sys(), ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)
            self.assertIsInstance(summary["backend"]["whp_init_seconds"], (int, float))
            self.assertGreaterEqual(summary["backend"]["whp_init_seconds"], 0.0)
            exits = summary["backend"]["whp_exits"]
            for key in (
                "mem_sentinel", "fast_sentinel", "fast_sysmod", "mem_sysmod",
                "mem_other", "cpuid", "rdtsc", "msr", "io_port", "exception", "canceled",
            ):
                self.assertIn(key, exits)
                self.assertIsInstance(exits[key], int)
            self.assertEqual(int(summary["final_regs"]["r10"], 16), 0xFFFFF80200000000)
            self.assertGreaterEqual(len(summary["cpuid_probes"]), 1)
            msrs = {int(m["msr"], 16) for m in summary["rdmsr_probes"]}
            self.assertTrue({0x1A0, 0x3A}.issubset(msrs), f"expected #GP-trapped MSRs 0x1A0/0x3A in {msrs}")

    def test_whp_seh_dispatch_ud_and_pf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), _build_whp_seh_sys(), ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["seh_count"], 2)

    def test_whp_hybrid_handoff_to_unicorn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = _build_whp_hybrid_handoff_sys()

            u_dir = root / "unicorn"
            u_dir.mkdir()
            cp_u, sum_u = self.run_kevlar(u_dir, drv, ["--backend", "unicorn"])
            self.assertEqual(cp_u.returncode, 0, cp_u.stdout + cp_u.stderr)
            self.assertEqual(int(sum_u["driver_entry_status"], 16), 0, json.dumps(sum_u, indent=2))

            a_dir = root / "auto"
            a_dir.mkdir()
            # Keep flat-WHP -> Unicorn APC/CR8 handoff regression-tested explicitly.
            cp_a, sum_a = self.run_kevlar(a_dir, drv, ["--backend", "auto", "--whp-nested", "off"])
            self.assertEqual(cp_a.returncode, 0, cp_a.stdout + cp_a.stderr)
            self.assertEqual(int(sum_a["driver_entry_status"], 16), 0, json.dumps(sum_a, indent=2))
            ba = sum_a["backend"]
            self.assertEqual(ba["requested"], "auto")
            self.assertEqual(ba["active"], "unicorn")
            self.assertGreaterEqual(ba["switches"], 1)
            self.assertEqual(sum_a["final_regs"]["r12"], sum_u["final_regs"]["r12"])
            self.assertEqual(sum_a["final_regs"]["r13"], sum_u["final_regs"]["r13"])

    def test_whp_selfref_read_stays_on_whp(self) -> None:
        """Self-ref PXE read + PTE write + INVLPG stay natively on WHP (switches=0)."""
        def code(asm: Asm64, _iat: dict[str, int]) -> int:
            ep = asm.rva
            asm.mov_reg_imm64(RCX, 0xFFFFF6FB7DBEDF68)
            asm.emit(b"\x48\x8B\x11")  # mov rdx, [rcx]
            asm.mov_reg_imm64(R12, 0x80000000001AD063)
            asm.emit(b"\x4C\x39\xE2")  # cmp rdx, r12
            asm.jnz("fail")
            asm.emit(b"\x48\x89\x11")  # mov [rcx], rdx (self-ref write stays on WHP)
            asm.emit(b"\x0F\x01\x39")  # invlpg [rcx] (trapped by WhpInsnTraps)
            asm.xor_reg_reg(RAX)
            asm.ret()
            asm.label("fail")
            asm.mov_reg_imm64(RAX, 0xC0000E0A)
            asm.ret()
            return ep

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_synthetic_sys([], code), ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)

    def test_whp_2mb_large_page_split_stays_on_whp(self) -> None:
        """Allocate 4 MiB pool (2 MiB PDE), RO-protect one 4 KB page via MDL, verify split + SEH + siblings."""
        imports = ["ExAllocatePoolWithTag", "IoAllocateMdl", "MmBuildMdlForNonPagedPool", "MmProtectMdlSystemAddress", "__C_specific_handler"]

        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX); a.push_reg(R12); a.sub_rsp(0x38)
            a.label("prolog_end")
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x400000); a.mov_reg_imm64(R8, 0x324D4257)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_imm64(RCX, 0x1FFFFF); a.emit(b"\x48\x01\xC8"); a.emit(b"\x48\xF7\xD1"); a.emit(b"\x48\x21\xC8")  # align up 2M
            a.mov_reg_reg(R12, RAX)  # R12 = 2 MiB-aligned Base2M
            a.mov_reg_imm64(RCX, 0x1111222233334444); a.emit(b"\x49\x89\x8C\x24\x00\x40\x00\x00")
            a.mov_reg_imm64(RCX, 0xAAAABBBBCCCCDDDD); a.emit(b"\x49\x89\x8C\x24\x00\x50\x00\x00")
            a.mov_reg_imm64(RCX, 0x5555666677778888); a.emit(b"\x49\x89\x8C\x24\x00\x60\x00\x00")
            a.lea_reg_reg_disp(RCX, R12, 0x5000) if hasattr(a, "lea_reg_reg_disp") else a.emit(b"\x49\x8D\x8C\x24\x00\x50\x00\x00")
            a.mov_reg_imm64(RDX, 0x1000); a.xor_reg_reg(R8); a.xor_reg_reg(R9); a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"]); a.fail_if_zero(2, "epilog"); a.mov_reg_reg(RBX, RAX)
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["MmBuildMdlForNonPagedPool"])
            a.mov_reg_reg(RCX, RBX); a.mov_reg_imm64(RDX, 0x02); a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.emit(b"\x49\x8B\x84\x24\x00\x50\x00\x00"); a.mov_reg_imm64(RCX, 0xAAAABBBBCCCCDDDD); a.cmp_rax_reg(RCX); a.jz("ro_rd")
            a.mov_reg_imm64(RAX, 0xC0000F01); a.jmp_label("epilog")
            a.label("ro_rd")
            a.label("try_w_begin")
            a.xor_reg_reg(RAX); a.emit(b"\x49\x89\x84\x24\x00\x50\x00\x00")
            a.mov_reg_imm64(RAX, 0xC0000F02); a.jmp_label("epilog")
            a.label("try_w_end")
            a.label("except_w")
            a.cmp_eax_imm32(0xC0000005); a.jz("sib_ok"); a.mov_reg_imm64(RAX, 0xC0000F03); a.jmp_label("epilog")
            a.label("sib_ok")
            a.mov_reg_imm64(RCX, 0xDEADC0DECAFEBABE)
            a.emit(b"\x49\x89\x8C\x24\x00\x40\x00\x00"); a.emit(b"\x49\x89\x8C\x24\x00\x60\x00\x00")
            a.xor_reg_reg(RAX)
            a.label("epilog"); a.add_rsp(0x38); a.pop_reg(R12); a.pop_reg(RBX); a.ret()
            a.label("fn_end")
            a.label("csh_thunk"); a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            ps = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = struct.pack("<BBBBBBBBHII", 0x09, ps, 3, 0, ps, 0x62, 3, 0xC0, 0x0007, 0, 0)
            unw = struct.pack("<BBBB", 0x09, ps, 3, 0) + struct.pack("<BBBBBBH", ps, 0x62, 3, 0xC0, 1, 0x30, 0)
            unw += struct.pack("<IIIIII", a.labels["csh_thunk"], 1, a.labels["try_w_begin"], a.labels["try_w_end"], 1, a.labels["except_w"])
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_synthetic_sys(imports, code, unwind_builder=unwind), ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)

    def test_whp_watchdog_cancellation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t0 = time.monotonic()
            cp, summary = self.run_kevlar(
                Path(tmp),
                _build_infinite_loop_sys(),
                ["--backend", "whp", "--max-seconds", "1"],
                timeout_sec=15,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 8.0, f"watchdog took too long: {elapsed:.2f}s")
            self.assertEqual(summary["stop_reason"], "max_seconds", cp.stdout + cp.stderr)

    def test_whp_vertical_slice_compute_benchmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = _build_compute_bench_sys(100_000_000)

            def bench(label: str, extra: list[str]) -> tuple[float, str]:
                d = root / label
                d.mkdir()
                t0 = time.perf_counter()
                cp, summary = self.run_kevlar(d, drv, extra, timeout_sec=120)
                dt = time.perf_counter() - t0
                self.assertEqual(cp.returncode, 0, f"{label}: {cp.stdout}\n{cp.stderr}")
                self.assertEqual(int(summary["driver_entry_status"], 16), 0)
                return dt, summary["final_regs"]["r12"]

            t_uni, r12_uni = bench("unicorn", ["--backend", "unicorn"])
            t_ftcg, r12_ftcg = bench("fast_tcg", ["--backend", "unicorn", "--fast-tcg"])
            t_whp, r12_whp = bench("whp", ["--backend", "whp"])

            print(
                f"\n[BENCH 100M xorshift] unicorn={t_uni:.3f}s  fast_tcg={t_ftcg:.3f}s  "
                f"whp={t_whp:.3f}s  r12={r12_whp}"
            )
            self.assertEqual(r12_whp, r12_uni)
            self.assertEqual(r12_ftcg, r12_uni)
            self.assertLess(t_whp, t_uni, f"Expected WHP ({t_whp:.3f}s) < Unicorn ({t_uni:.3f}s)")

    def test_whp_multi_vcpu_worker_thread_and_dpc_callback(self) -> None:
        """Exercise PsCreateSystemThread worker + KeInsertQueueDpc GuestCallbackSession on shared WHP VPs."""
        imports = [
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwClose",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "KeInitializeDpc",
            "KeInsertQueueDpc",
            "KeFlushQueuedDpcs",
        ]
        data = bytearray(0x200)
        # data+0x00: KEVENT (0x20 bytes)
        # data+0x40: KDPC (0x40 bytes)
        # data+0x80: HANDLE thread_handle
        # data+0x88: PVOID thread_obj
        # data+0x90: uint64 worker_result
        # data+0x98: uint64 dpc_result

        def code(a: Asm64, iat: dict[str, int]) -> int:
            ep = a.rva
            a.push_reg(RBX)
            a.push_reg(RSI)
            a.sub_rsp(0x58)

            # KeInitializeEvent(&ev, NotificationEvent=0, FALSE)
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            # KeInitializeDpc(&dpc, dpc_routine, &dpc_result)
            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_label(RDX, "dpc_routine")
            a.lea_reg_rva(R8, 0x3098)
            a.call_iat(iat["KeInitializeDpc"])

            # KeInsertQueueDpc(&dpc, 0x1111, 0x2222)
            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 0x1111)
            a.mov_reg_imm64(R8, 0x2222)
            a.call_iat(iat["KeInsertQueueDpc"])
            a.call_iat(iat["KeFlushQueuedDpcs"])

            # PsCreateSystemThread(&handle, 0x1FFFFF, NULL, NULL, NULL, worker_routine, &worker_result)
            a.lea_reg_rva(RCX, 0x3080)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # ClientId = NULL
            a.lea_reg_label(RAX, "worker_routine")
            a.mov_rsp_off_reg(0x28, RAX)  # StartRoutine
            a.lea_reg_rva(RAX, 0x3090)
            a.mov_rsp_off_reg(0x30, RAX)  # StartContext = &worker_result
            a.call_iat(iat["PsCreateSystemThread"])
            a.emit(b"\x85\xC0")
            a.jnz("fail_create")

            # Wait on event signaled by worker
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # Timeout = NULL
            a.call_iat(iat["KeWaitForSingleObject"])

            # Close thread handle
            a.lea_reg_rva(RCX, 0x3080)
            a.emit(b"\x48\x8B\x09")
            a.call_iat(iat["ZwClose"])

            # Verify worker_result == 0xCAFE5566778899AA and dpc_result == 0x3333
            a.lea_reg_rva(RCX, 0x3090)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(R8, 0xCAFE5566778899AA)
            a.cmp_rax_reg(R8)
            a.jnz("fail_worker")

            a.lea_reg_rva(RCX, 0x3098)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(R8, 0x3333)
            a.cmp_rax_reg(R8)
            a.jnz("fail_dpc")

            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")
            a.label("fail_create")
            a.mov_reg_imm64(RAX, 0xC0001301)
            a.jmp_label("epilog")
            a.label("fail_worker")
            a.mov_reg_imm64(RAX, 0xC0001302)
            a.jmp_label("epilog")
            a.label("fail_dpc")
            a.mov_reg_imm64(RAX, 0xC0001303)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(RSI)
            a.pop_reg(RBX)
            a.ret()

            # worker_routine(PVOID StartContext)
            a.label("worker_routine")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 0xCAFE5566778899AA)
            a.emit(b"\x48\x89\x01")  # *StartContext = 0xCAFE5566778899AA
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            # dpc_routine(PKDPC Dpc, PVOID DeferredContext, PVOID SystemArg1, PVOID SystemArg2)
            a.label("dpc_routine")
            a.emit(b"\x4D\x01\xC8")  # add r8, r9 (0x1111 + 0x2222 = 0x3333)
            a.emit(b"\x4C\x89\x02")  # *(uint64_t*)rdx = r8
            a.ret()
            return ep

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_synthetic_sys(imports, code, bytes(data)), ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)

    def test_whp_dirty_page_replay_hw_bitmap(self) -> None:
        """Exercise hardware dirty-bitmap checkpoint/auto_reset/restore on WHP during IOCTL replay."""
        from test_kevlar_dirty_page_replay import IOCTL_BUMP_STATE, _build_stateful_ioctl_sys

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            replay_path = root / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "device": "\\Device\\KevlarDirtyReplay",
                        "ops": [
                            {"op": "create"},
                            {"op": "checkpoint_state", "auto_reset": True},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "ioctl", "ioctl": hex(IOCTL_BUMP_STATE), "out_len": 16},
                            {"op": "close"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(
                root,
                _build_stateful_ioctl_sys(),
                ["--backend", "whp", "--replay-ioctl", str(replay_path)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)
            rd = summary["replay_dirty_reset"]
            self.assertGreaterEqual(rd["checkpoints"], 1)
            self.assertGreaterEqual(rd["restores"], 3)
            self.assertGreaterEqual(rd["pages_restored"], 3)
            ioctls = [r for r in summary["ioctl_replay_results"] if r["op"] == "ioctl"]
            self.assertEqual(len(ioctls), 3)
            for rec in ioctls:
                self.assertEqual(int(rec["status"], 16), 0)
                raw = bytes.fromhex(rec["output_head_hex"])
                data_cnt, pool_cnt, marker = struct.unpack_from("<III", raw, 0)
                self.assertEqual((data_cnt, pool_cnt, marker), (1, 1, 0x11223344))

    def test_whp_seh_filter_and_finally_native(self) -> None:
        """Exercise guest SEH filters (0, 1, -1) and __finally funclet natively on WHP with zero Unicorn switches."""
        imports = ["__C_specific_handler"]
        data = bytearray(0x40)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            ep = a.rva
            a.label("fn_begin")
            a.sub_rsp(0x28)
            a.label("prolog_end")

            # Outer try: catches ud2 after inner filter returns CONTINUE_SEARCH (0) and __finally runs
            a.label("try_outer_begin")
            a.label("try_search_begin")
            a.emit(b"\x0F\x0B")  # ud2
            a.label("try_search_end")
            a.jmp_label("fail")
            a.label("try_outer_end")

            a.label("except_outer")
            # Second try: filter returns CONTINUE_EXECUTION (-1) after advancing ContextRecord->Rip by +2
            a.label("try_cont_begin")
            a.emit(b"\x0F\x0B")  # ud2 (skipped by filter_continue_exec)
            a.label("try_cont_end")

            # Check all 4 marker bits == 0xF (keep in caller-saved R10)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x4C\x8B\x11")         # mov r10, [rcx]
            a.emit(b"\x49\x83\xFA\x0F")     # cmp r10, 0x0F
            a.jnz("fail")
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0001400)
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")

            # filter_continue_search(PEXCEPTION_POINTERS rcx, PVOID rdx): check ExceptionCode==0xC000001D, bit 0x1, ret 0
            a.label("filter_continue_search")
            a.emit(b"\x48\x8B\x01")          # rax = ExPtrs->ExceptionRecord
            a.emit(b"\x8B\x00")              # eax = ExceptionCode
            a.cmp_eax_imm32(0xC000001D)
            a.jnz("fcs_bad")
            a.lea_reg_rva(R8, 0x3000)
            a.emit(b"\x49\x83\x08\x01")      # or qword ptr [r8], 0x1
            a.xor_reg_reg(RAX)               # EXCEPTION_CONTINUE_SEARCH (0)
            a.ret()
            a.label("fcs_bad")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            # finally_funclet(BOOLEAN AbnormalTermination cl, PVOID EstablisherFrame rdx): check cl!=0, bit 0x2
            a.label("finally_funclet")
            a.emit(b"\x84\xC9")              # test cl, cl
            a.jz("fin_skip")
            a.lea_reg_rva(R8, 0x3000)
            a.emit(b"\x49\x83\x08\x02")      # or qword ptr [r8], 0x2
            a.label("fin_skip")
            a.ret()

            # filter_execute_handler(rcx, rdx): bit 0x4, ret 1
            a.label("filter_execute_handler")
            a.lea_reg_rva(R8, 0x3000)
            a.emit(b"\x49\x83\x08\x04")      # or qword ptr [r8], 0x4
            a.mov_reg_imm64(RAX, 1)          # EXCEPTION_EXECUTE_HANDLER (1)
            a.ret()

            # filter_continue_exec(rcx, rdx): ContextRecord->Rip += 2, bit 0x8, ret -1
            a.label("filter_continue_exec")
            a.emit(b"\x48\x8B\x41\x08")      # rax = ExPtrs->ContextRecord
            a.emit(b"\x48\x83\x80\xF8\x00\x00\x00\x02")  # add qword ptr [rax+0xF8], 2
            a.lea_reg_rva(R8, 0x3000)
            a.emit(b"\x49\x83\x08\x08")      # or qword ptr [r8], 0x8
            a.mov_reg_imm64(RAX, 0xFFFFFFFFFFFFFFFF)  # EXCEPTION_CONTINUE_EXECUTION (-1)
            a.ret()

            # Real __C_specific_handler thunk
            a.label("csh_thunk")
            rel = iat["__C_specific_handler"] - (a.rva + 6)
            a.emit(b"\xFF\x25" + struct.pack("<i", rel))
            return ep

        def unwind(a: Asm64, _iat: dict[str, int], unw_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            unw = bytearray()
            unw += struct.pack("<BBBB", (3 << 3) | 1, 4, 1, 0)  # Version=1, Flags=EHANDLER|UHANDLER (3), prolog=4, 1 code
            unw += struct.pack("<BB", 4, (4 << 4) | 2)          # UWOP_ALLOC_SMALL 0x28
            unw += struct.pack("<H", 0)
            unw += struct.pack("<I", a.labels["csh_thunk"])
            unw += struct.pack("<I", 4)
            # 1: inner filter returning EXCEPTION_CONTINUE_SEARCH (0)
            unw += struct.pack(
                "<IIII",
                a.labels["try_search_begin"],
                a.labels["try_search_end"],
                a.labels["filter_continue_search"],
                a.labels["fail"],
            )
            # 2: __finally funclet (JumpTarget == 0)
            unw += struct.pack(
                "<IIII",
                a.labels["try_search_begin"],
                a.labels["try_search_end"],
                a.labels["finally_funclet"],
                0,
            )
            # 3: outer filter returning EXCEPTION_EXECUTE_HANDLER (1)
            unw += struct.pack(
                "<IIII",
                a.labels["try_outer_begin"],
                a.labels["try_outer_end"],
                a.labels["filter_execute_handler"],
                a.labels["except_outer"],
            )
            # 4: continue-execution filter returning EXCEPTION_CONTINUE_EXECUTION (-1)
            unw += struct.pack(
                "<IIII",
                a.labels["try_cont_begin"],
                a.labels["try_cont_end"],
                a.labels["filter_continue_exec"],
                a.labels["fail"],
            )
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(
                Path(tmp),
                build_synthetic_sys(imports, code, bytes(data), unwind_builder=unwind),
                ["--backend", "whp"],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)
            self.assertEqual(int(summary["final_regs"]["r10"], 16), 0x0F)

    def test_whp_cpuid_xcr0_avx_coherence(self) -> None:
        """Verify CPUID(1/7/0xD) matches XGETBV(0) on both WHP (0x7 + native AVX2) and Unicorn (0x3)."""
        data = bytearray(0x80)
        struct.pack_into("<8I", data, 0x00, 1, 2, 3, 4, 5, 6, 7, 8)
        struct.pack_into("<8I", data, 0x20, 10, 20, 30, 40, 50, 60, 70, 80)

        def code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            a.push_reg(RBX)

            # r10 = XGETBV(0)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\x01\xD0")      # xgetbv
            a.emit(b"\x41\x89\xC2")      # mov r10d, eax

            # CPUID(1) -> r11d = ECX
            a.mov_reg_imm64(RAX, 1)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")          # cpuid
            a.emit(b"\x41\x89\xCB")      # mov r11d, ecx

            # Check branch based on XCR0
            a.emit(b"\x41\x83\xFA\x07")  # cmp r10d, 7
            a.jz("whp_avx_path")
            a.emit(b"\x41\x83\xFA\x03")  # cmp r10d, 3
            a.jnz("fail_xcr0")

            # Unicorn path (XCR0 == 0x3): AVX bit 28 must be 0, CPUID(0xD,0) == (0x3, 0x240)
            a.emit(b"\x41\xF7\xC3\x00\x00\x00\x10")  # test r11d, 0x10000000
            a.jnz("fail_uni_avx")
            a.mov_reg_imm64(RAX, 0x0D)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(0x3)
            a.jnz("fail_uni_0d0")
            a.emit(b"\x81\xFB\x40\x02\x00\x00")      # cmp ebx, 0x240
            a.jnz("fail_uni_0d0")
            a.xor_reg_reg(RAX)
            a.jmp_label("done")

            # WHP path (XCR0 == 0x7): OSXSAVE|AVX set, CPUID(0xD,0) == (7,0x340,0x340), (0xD,2) == (0x100,0x240), AVX2 add
            a.label("whp_avx_path")
            a.emit(b"\x41\x81\xE3\x00\x00\x00\x18")  # and r11d, 0x18000000 (OSXSAVE|AVX)
            a.emit(b"\x41\x81\xFB\x00\x00\x00\x18")  # cmp r11d, 0x18000000
            a.jnz("fail_whp_avx")

            a.mov_reg_imm64(RAX, 0x0D)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(0x7)
            a.jnz("fail_whp_0d0")
            a.emit(b"\x81\xFB\x40\x03\x00\x00")      # cmp ebx, 0x340
            a.jnz("fail_whp_0d0")
            a.emit(b"\x81\xF9\x40\x03\x00\x00")      # cmp ecx, 0x340
            a.jnz("fail_whp_0d0")

            a.mov_reg_imm64(RAX, 0x0D)
            a.mov_reg_imm64(RCX, 2)
            a.emit(b"\x0F\xA2")
            a.cmp_eax_imm32(0x100)
            a.jnz("fail_whp_0d2")
            a.emit(b"\x81\xFB\x40\x02\x00\x00")      # cmp ebx, 0x240
            a.jnz("fail_whp_0d2")

            # Execute native 256-bit AVX2 vector add
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3020)
            a.lea_reg_rva(R8, 0x3040)
            a.emit(b"\xC5\xFE\x6F\x01")              # vmovdqu ymm0, [rcx]
            a.emit(b"\xC5\xFE\x6F\x0A")              # vmovdqu ymm1, [rdx]
            a.emit(b"\xC5\xFD\xFE\xC1")              # vpaddd ymm0, ymm0, ymm1
            a.emit(b"\xC4\xC1\x7E\x7F\x00")          # vmovdqu [r8], ymm0
            a.emit(b"\xC5\xF8\x77")                  # vzeroupper
            # Verify first and last dwords: 1+10=11, 8+80=88
            a.emit(b"\x41\x83\x38\x0B")              # cmp dword ptr [r8], 11
            a.jnz("fail_avx2_math")
            a.emit(b"\x41\x83\x78\x1C\x58")          # cmp dword ptr [r8+0x1C], 88
            a.jnz("fail_avx2_math")
            a.xor_reg_reg(RAX)
            a.jmp_label("done")

            for name, err in (
                ("fail_xcr0", 0xC0001501),
                ("fail_uni_avx", 0xC0001502),
                ("fail_uni_0d0", 0xC0001503),
                ("fail_whp_avx", 0xC0001504),
                ("fail_whp_0d0", 0xC0001505),
                ("fail_whp_0d2", 0xC0001506),
                ("fail_avx2_math", 0xC0001507),
            ):
                a.label(name)
                a.mov_reg_imm64(RAX, err)
                a.jmp_label("done")

            a.label("done")
            a.pop_reg(RBX)
            a.ret()
            return ep

        drv = build_synthetic_sys([], code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w_dir = root / "whp"
            w_dir.mkdir()
            cp_w, sum_w = self.run_kevlar(w_dir, drv, ["--backend", "whp"])
            self.assertEqual(cp_w.returncode, 0, cp_w.stdout + cp_w.stderr)
            self.assertEqual(int(sum_w["driver_entry_status"], 16), 0, json.dumps(sum_w, indent=2))
            self.assertEqual(sum_w["backend"]["active"], "whp")
            self.assertEqual(sum_w["backend"]["switches"], 0)
            self.assertEqual(int(sum_w["final_regs"]["r10"], 16), 0x7)

            u_dir = root / "unicorn"
            u_dir.mkdir()
            cp_u, sum_u = self.run_kevlar(u_dir, drv, ["--backend", "unicorn"])
            self.assertEqual(cp_u.returncode, 0, cp_u.stdout + cp_u.stderr)
            self.assertEqual(int(sum_u["driver_entry_status"], 16), 0, json.dumps(sum_u, indent=2))
            self.assertEqual(sum_u["backend"]["active"], "unicorn")
            self.assertEqual(sum_u["backend"]["switches"], 0)
            self.assertEqual(int(sum_u["final_regs"]["r10"], 16), 0x3)

    def test_kusd_boot_id_nonzero_and_whp_atomic_ipi_lock_xadd(self) -> None:
        """Verify KUSER_SHARED_DATA.BootId >= 1 and atomic multi-vCPU KeIpiGenericCall LOCK XADD on both backends."""
        imports = ["KeIpiGenericCall", "KeGetCurrentIrql"]
        data = bytearray(0x40)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            ep = a.rva
            a.push_reg(RBX)
            a.sub_rsp(0x30)

            # 1) Read KUSER_SHARED_DATA.BootId (+0x2C4) from kernel and user aliases; must match and be >= 1
            a.mov_reg_imm64(RCX, 0xFFFFF780000002C4)
            a.emit(b"\x8B\x01")                      # mov eax, [rcx]
            a.emit(b"\x85\xC0")                      # test eax, eax
            a.jz("fail_bootid_zero")
            a.mov_reg_imm64(RDX, 0x7FFE02C4)
            a.emit(b"\x8B\x0A")                      # mov ecx, [rdx]
            a.emit(b"\x39\xC8")                      # cmp eax, ecx
            a.jnz("fail_bootid_mismatch")

            # 2) Run KeIpiGenericCall 20 times across 4 CPUs; callback checks IRQL == 14 and does 100x lock xadd
            a.mov_reg_imm64(RBX, 20)
            a.label("ipi_outer_loop")
            a.lea_reg_label(RCX, "ipi_cb")
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["KeIpiGenericCall"])
            a.emit(b"\x48\xFF\xCB")                  # dec rbx
            a.jnz("ipi_outer_loop")

            # Verify no IRQL failure occurred (data+0x10 == 0)
            a.lea_reg_rva(RCX, 0x3010)
            a.emit(b"\x48\x8B\x01")                  # mov rax, [rcx]
            a.test_rax_rax()
            a.jnz("fail_irql")

            # Verify exact sum: 20 * 4 * 100 * 0x10001 = 0x1F401F40
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x48\x8B\x01")                  # mov rax, [rcx]
            a.mov_reg_imm64(RDX, 20 * 4 * 100 * 0x10001)
            a.cmp_rax_reg(RDX)
            a.jnz("fail_sum")

            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")

            a.label("fail_bootid_zero")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("fail_bootid_mismatch")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("fail_irql")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("fail_sum")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")

            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()

            # ipi_cb(ctx = &sum_slot)
            a.label("ipi_cb")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")                  # movzx eax, al
            a.cmp_eax_imm32(14)
            a.jz("cb_irql_ok")
            a.emit(b"\x48\xC7\x43\x10\x01\x00\x00\x00")  # mov qword ptr [rbx+0x10], 1
            a.label("cb_irql_ok")
            a.mov_reg_imm64(RCX, 100)
            a.mov_reg_imm64(R8, 0x10001)
            a.label("cb_xadd_loop")
            a.emit(b"\x4C\x89\xC0")                  # mov rax, r8
            a.emit(b"\xF0\x48\x0F\xC1\x03")          # lock xadd qword ptr [rbx], rax
            a.emit(b"\x48\xFF\xC9")                  # dec rcx
            a.jnz("cb_xadd_loop")
            a.xor_reg_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return ep

        drv = build_synthetic_sys(imports, code, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for backend in ("unicorn", "whp"):
                out_dir = root / backend
                out_dir.mkdir()
                cp, summary = self.run_kevlar(out_dir, drv, ["--backend", backend, "--cpus", "4"])
                self.assertEqual(cp.returncode, 0, f"{backend}: {cp.stdout}\n{cp.stderr}")
                self.assertEqual(
                    int(summary["driver_entry_status"], 16),
                    0,
                    f"{backend}: {json.dumps(summary, indent=2)}",
                )
                self.assertEqual(summary["backend"]["active"], backend)
                self.assertEqual(summary["backend"]["switches"], 0)

    def test_whp_nested_svm_full_msr_and_zero_patching_integrity(self) -> None:
        """Verify Nested SVM catches 0x1D9/0xE7/0xE8/LSTAR/EFER/KVM-probe/dynamic MSRs with zero 0xCC patches."""
        assert self.kevlar_exe is not None
        if not _nested_svm_available(self.kevlar_exe):
            self.skipTest("AMD Nested SVM unavailable on this host")

        imports = ["ExAllocatePoolWithTag", "__C_specific_handler"]
        # High-entropy padding in .data isn't needed; verify zero 0xCC byte in .text directly via runtime scan!
        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x28)
            a.label("prolog_end")

            # 1) Runtime self-integrity scan over [fn_begin..fn_end): MUST contain zero 0xCC bytes!
            # Load 0xCC via al = 0xCB + 1 so this scanner itself contains no literal 0xCC byte.
            a.emit(b"\xB0\xCB")      # mov al, 0xCB
            a.emit(b"\xFE\xC0")      # inc al (al = 0xCC)
            a.lea_reg_label(RCX, "fn_begin")
            a.lea_reg_label(RDX, "fn_end")
            a.label("scan_loop")
            a.emit(b"\x48\x39\xD1")  # cmp rcx, rdx
            a.emit(b"\x73\x10")      # jae +16 (scan_ok)
            a.emit(b"\x38\x01")      # cmp byte ptr [rcx], al
            a.jz("fail_patched")
            a.emit(b"\x48\xFF\xC1")  # inc rcx
            a.jmp_label("scan_loop")
            a.label("scan_ok")

            # 2) IA32_DEBUGCTL (0x1D9): write 3, readback must equal 3, then restore.
            a.mov_reg_imm64(RCX, 0x1D9)
            a.emit(b"\x0F\x32")              # rdmsr
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.mov_reg_reg(RBX, RAX)          # save orig
            a.mov_reg_imm64(RAX, 3)
            a.xor_reg_reg(RDX)
            a.emit(b"\x0F\x30")              # wrmsr
            a.emit(b"\x0F\x32")              # rdmsr
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.emit(b"\x48\x83\xF8\x03")      # cmp rax, 3
            a.jnz("fail_debugctl")
            a.mov_reg_reg(RAX, RBX)
            a.mov_reg_reg(RDX, RBX)
            a.emit(b"\x48\xC1\xEA\x20")
            a.emit(b"\x0F\x30")              # restore

            # 3) IA32_MPERF (0xE7) & IA32_APERF (0xE8)
            a.mov_reg_imm64(RCX, 0xE7)
            a.emit(b"\x0F\x32")
            a.mov_reg_imm64(RCX, 0xE8)
            a.emit(b"\x0F\x32")

            # 4) IA32_LSTAR (0xC0000082) non-zero synthetic value
            a.mov_reg_imm64(RCX, 0xC0000082)
            a.emit(b"\x0F\x32")
            a.emit(b"\x48\xC1\xE2\x20")
            a.emit(b"\x48\x09\xD0")
            a.test_rax_rax()
            a.jz("fail_lstar")

            # 5) IA32_EFER (0xC0000080): SVME (bit 12 = 0x1000) MUST be hidden (0)!
            a.mov_reg_imm64(RCX, 0xC0000080)
            a.emit(b"\x0F\x32")
            a.emit(b"\x25\x00\x10\x00\x00")  # and eax, 0x1000
            a.jnz("fail_svme_leak")

            # 6) Out-of-range KVM probe MSR 0x4B564D00 -> #GP caught by SEH!
            a.label("try_kvm_begin")
            a.mov_reg_imm64(RCX, 0x4B564D00)
            a.emit(b"\x0F\x32")
            a.mov_reg_imm64(RAX, 0xC0002006)
            a.jmp_label("epilog")
            a.label("try_kvm_end")
            a.label("except_kvm")
            a.cmp_eax_imm32(0xC0000096)      # STATUS_PRIVILEGED_INSTRUCTION
            a.jnz("fail_kvm_code")

            # 7) Dynamically allocated code in NonPagedPool: RDMSR 0x1D9 + MOV RAX, CR3; RET
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x100)
            a.mov_reg_imm64(R8, 0x4D56534E)  # 'NSVM'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.test_rax_rax()
            a.jz("fail_pool")
            a.mov_reg_reg(R12, RAX)
            # Emit: B9 D9 01 00 00 (mov ecx, 0x1D9); 0F 32 (rdmsr); 0F 20 D8 (mov rax, cr3); C3 (ret)
            dyn = bytes([0xB9, 0xD9, 0x01, 0x00, 0x00, 0x0F, 0x32, 0x0F, 0x20, 0xD8, 0xC3])
            for off in range(0, len(dyn), 4):
                chunk = dyn[off : off + 4].ljust(4, b"\x90")
                val = struct.unpack("<I", chunk)[0]
                a.emit(b"\x41\xC7\x44\x24" + bytes([off]) + struct.pack("<I", val))
            a.emit(b"\x41\xFF\xD4")          # call r12
            a.mov_reg_imm64(RCX, 0x1AD002)
            a.cmp_rax_reg(RCX)
            a.jnz("fail_dyn_cr3")

            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")

            for name, code_val in (
                ("fail_patched",  0xC0002001),
                ("fail_debugctl", 0xC0002002),
                ("fail_lstar",    0xC0002003),
                ("fail_svme_leak",0xC0002004),
                ("fail_kvm_code", 0xC0002005),
                ("fail_pool",     0xC0002007),
                ("fail_dyn_cr3",  0xC0002008),
            ):
                a.label(name)
                a.mov_reg_imm64(RAX, code_val)
                a.jmp_label("epilog")

            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")
            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            ps = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = struct.pack("<BBBB", 0x09, ps, 3, 0) + struct.pack("<BBBBBBH", ps, 0x62, 3, 0xC0, 1, 0x30, 0)
            unw += struct.pack("<IIIIII", a.labels["csh_thunk"], 1, a.labels["try_kvm_begin"], a.labels["try_kvm_end"], 1, a.labels["except_kvm"])
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_synthetic_sys(imports, code, unwind_builder=unwind), ["--backend", "auto"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            b = summary["backend"]
            self.assertEqual(b["active"], "whp")
            self.assertTrue(b["whp_nested_svm"], json.dumps(b, indent=2))
            self.assertEqual(b["switches"], 0)
            self.assertGreaterEqual(b["whp_exits"]["msr"], 6)
            self.assertGreaterEqual(b["whp_exits"]["nested_cr3"], 1)
            self.assertEqual(summary["seh_count"], 1)
            msrs = {int(m["msr"], 16) for m in summary["rdmsr_probes"]}
            self.assertTrue(
                {0x1D9, 0xE7, 0xE8, 0xC0000080, 0xC0000082, 0x4B564D00}.issubset(msrs),
                f"missing MSR probes: {sorted(hex(x) for x in msrs)}",
            )

    def test_whp_nested_svm_cr3_invlpg_and_hide_svm_ud(self) -> None:
        """Verify MOV r9, CR3 (non-RAX ModRM index), MOV CR3, r9, INVLPG, and VMMCALL -> #UD."""
        assert self.kevlar_exe is not None
        if not _nested_svm_available(self.kevlar_exe):
            self.skipTest("AMD Nested SVM unavailable on this host")

        imports = ["__C_specific_handler"]

        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x28)
            a.label("prolog_end")
            a.emit(b"\x41\x0F\x20\xD9")      # mov r9, cr3
            a.mov_reg_imm64(R10, 0x1AD002)
            a.emit(b"\x4D\x39\xD1")          # cmp r9, r10
            a.jnz("fail_cr3")
            a.emit(b"\x41\x0F\x22\xD9")      # mov cr3, r9
            a.lea_reg_rva(RCX, 0x1000)
            a.emit(b"\x0F\x01\x39")          # invlpg [rcx]
            a.label("try_vmm_begin")
            a.emit(b"\x0F\x01\xD9")          # vmmcall -> must raise #UD!
            a.mov_reg_imm64(RAX, 0xC0002102)
            a.jmp_label("epilog")
            a.label("try_vmm_end")
            a.label("except_vmm")
            a.cmp_eax_imm32(0xC000001D)      # STATUS_ILLEGAL_INSTRUCTION
            a.jnz("fail_ud_code")
            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")
            a.label("fail_cr3")
            a.mov_reg_imm64(RAX, 0xC0002101)
            a.jmp_label("epilog")
            a.label("fail_ud_code")
            a.mov_reg_imm64(RAX, 0xC0002103)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")
            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            ps = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = struct.pack("<BBBBBBBB", 0x09, ps, 1, 0, ps, 0x42, 0, 0)
            unw += struct.pack("<IIIIII", a.labels["csh_thunk"], 1, a.labels["try_vmm_begin"], a.labels["try_vmm_end"], 1, a.labels["except_vmm"])
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_synthetic_sys(imports, code, unwind_builder=unwind), ["--backend", "whp", "--whp-nested", "on"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            b = summary["backend"]
            self.assertEqual(b["active"], "whp")
            self.assertTrue(b["whp_nested_svm"])
            self.assertEqual(b["switches"], 0)
            self.assertEqual(summary["seh_count"], 1)
            self.assertGreaterEqual(b["whp_exits"]["nested_cr3"], 2)
            self.assertGreaterEqual(b["whp_exits"]["nested_invlpg"], 1)
            self.assertGreaterEqual(b["whp_exits"]["nested_vmexit_other"], 1)

    def test_whp_nested_svm_apc_cr8_stays_on_whp(self) -> None:
        """Verify pending APC at CR8=1 arms CR8-write intercept and delivers entirely on WHP (switches == 0)."""
        assert self.kevlar_exe is not None
        if not _nested_svm_available(self.kevlar_exe):
            self.skipTest("AMD Nested SVM unavailable on this host")

        drv = _build_whp_hybrid_handoff_sys()
        with tempfile.TemporaryDirectory() as tmp:
            for extra in (["--backend", "whp", "--whp-nested", "on"], ["--backend", "auto"]):
                d = Path(tmp) / ("on" if "on" in extra else "auto")
                d.mkdir()
                cp, summary = self.run_kevlar(d, drv, extra)
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
                b = summary["backend"]
                self.assertEqual(b["active"], "whp")
                self.assertTrue(b["whp_nested_svm"])
                self.assertEqual(b["switches"], 0)
                self.assertGreaterEqual(b["whp_exits"]["nested_cr8"], 1)

    def test_whp_nested_svm_off_flag_and_tf_single_step(self) -> None:
        """Verify --whp-nested off forces flat WHP and TF=1 single-step fires after SVM MSR/CR3 exits."""
        assert self.kevlar_exe is not None
        if not _nested_svm_available(self.kevlar_exe):
            self.skipTest("AMD Nested SVM unavailable on this host")

        imports = ["__C_specific_handler"]

        def ret0_code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            a.xor_reg_reg(RAX)
            a.ret()
            return ep

        def tf_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(R12)
            a.sub_rsp(0x20)
            a.label("prolog_end")
            a.xor_reg_reg(R12)

            # Scope 1: TF=1 across RDMSR 0x1D9
            a.label("try1_begin")
            a.emit(b"\x9C")                          # pushfq
            a.emit(b"\x48\x81\x0C\x24\x00\x01\x00\x00") # or qword ptr [rsp], 0x100
            a.mov_reg_imm64(RCX, 0x1D9)
            a.emit(b"\x9D")                          # popfq (TF=1 takes effect after next insn)
            a.emit(b"\x0F\x32")                      # rdmsr
            a.emit(b"\x90")                          # nop (inside half-open [try1_begin, try1_end))
            a.label("try1_end")
            a.jmp_label("fail")
            a.label("except1")
            a.cmp_eax_imm32(0x80000004)              # STATUS_SINGLE_STEP
            a.jnz("fail")
            a.emit(b"\x49\xFF\xC4")                  # inc r12

            # Scope 2: TF=1 across MOV RAX, CR3
            a.label("try2_begin")
            a.emit(b"\x9C")
            a.emit(b"\x48\x81\x0C\x24\x00\x01\x00\x00")
            a.emit(b"\x9D")
            a.emit(b"\x0F\x20\xD8")                  # mov rax, cr3
            a.emit(b"\x90")                          # nop (inside half-open [try2_begin, try2_end))
            a.label("try2_end")
            a.jmp_label("fail")
            a.label("except2")
            a.cmp_eax_imm32(0x80000004)
            a.jnz("fail")
            a.emit(b"\x49\xFF\xC4")
            a.emit(b"\x49\x83\xFC\x02")
            a.jnz("fail")
            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")

            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0002201)
            a.label("epilog")
            a.add_rsp(0x20)
            a.pop_reg(R12)
            a.ret()
            a.label("fn_end")
            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def tf_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            ps = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = struct.pack("<BBBBBBBB", 0x09, ps, 2, 0, ps, 0x32, 1, 0xC0)
            unw += struct.pack(
                "<IIIIIIIIII",
                a.labels["csh_thunk"], 2,
                a.labels["try1_begin"], a.labels["try1_end"], 1, a.labels["except1"],
                a.labels["try2_begin"], a.labels["try2_end"], 1, a.labels["except2"],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d_off = root / "off"
            d_off.mkdir()
            cp_off, sum_off = self.run_kevlar(d_off, build_synthetic_sys([], ret0_code), ["--backend", "whp", "--whp-nested", "off"])
            self.assertEqual(cp_off.returncode, 0, cp_off.stdout + cp_off.stderr)
            self.assertEqual(sum_off["backend"]["active"], "whp")
            self.assertFalse(sum_off["backend"]["whp_nested_svm"])

            d_tf = root / "tf"
            d_tf.mkdir()
            cp_tf, sum_tf = self.run_kevlar(d_tf, build_synthetic_sys(imports, tf_code, unwind_builder=tf_unwind), ["--backend", "whp", "--whp-nested", "on"])
            self.assertEqual(cp_tf.returncode, 0, cp_tf.stdout + cp_tf.stderr)
            self.assertEqual(int(sum_tf["driver_entry_status"], 16), 0, json.dumps(sum_tf, indent=2))
            self.assertEqual(sum_tf["seh_count"], 2)
            self.assertEqual(sum_tf["backend"]["switches"], 0)

    def test_whp_nested_svm_cr0_cr4_dr_and_host_cpuid_stealth(self) -> None:
        """Verify CR0.WP, synthetic CR4.PCIDE, DR0/DR7 virtualization, and --host-cpuid SVM masking."""
        assert self.kevlar_exe is not None
        if not _nested_svm_available(self.kevlar_exe):
            self.skipTest("AMD Nested SVM unavailable on this host")

        def code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            a.push_reg(RBX)

            # 1) CR0.WP (bit 16) toggle + readback + restore
            a.emit(b"\x0F\x20\xC0")                          # mov rax, cr0
            a.mov_reg_reg(R8, RAX)
            a.emit(b"\x48\x25\xFF\xFF\xFE\xFF")              # and eax, ~0x10000
            a.emit(b"\x0F\x22\xC0")                          # mov cr0, rax
            a.emit(b"\x0F\x20\xC1")                          # mov rcx, cr0
            a.emit(b"\xF7\xC1\x00\x00\x01\x00")              # test ecx, 0x10000
            a.jnz("fail_cr0")
            a.mov_reg_reg(RAX, R8)
            a.emit(b"\x0F\x22\xC0")                          # restore cr0

            # 2) CR4 synthetic PCIDE (bit 17 = 0x20000) write + readback + restore
            a.emit(b"\x0F\x20\xE0")                          # mov rax, cr4
            a.mov_reg_reg(R8, RAX)
            a.emit(b"\x48\x0D\x00\x00\x02\x00")              # or rax, 0x20000
            a.emit(b"\x0F\x22\xE0")                          # mov cr4, rax
            a.emit(b"\x0F\x20\xE1")                          # mov rcx, cr4
            a.emit(b"\xF7\xC1\x00\x00\x02\x00")              # test ecx, 0x20000
            a.jz("fail_cr4")
            a.mov_reg_reg(RAX, R8)
            a.emit(b"\x0F\x22\xE0")                          # restore cr4

            # 3) DR0 + DR7 roundtrip + restore
            a.mov_reg_imm64(RAX, 0xFFFFF80100001234)
            a.emit(b"\x0F\x23\xC0")                          # mov dr0, rax
            a.emit(b"\x0F\x21\xC1")                          # mov rcx, dr0
            a.cmp_rax_reg(RCX)
            a.jnz("fail_dr0")
            a.mov_reg_imm64(RAX, 0x401)
            a.emit(b"\x0F\x23\xF8")                          # mov dr7, rax
            a.emit(b"\x0F\x21\xF9")                          # mov rcx, dr7
            a.cmp_rax_reg(RCX)
            a.jnz("fail_dr7")
            a.xor_reg_reg(RAX)
            a.emit(b"\x0F\x23\xC0")                          # clear dr0
            a.mov_reg_imm64(RAX, 0x400)
            a.emit(b"\x0F\x23\xF8")                          # restore dr7

            # 4) CPUID 0x80000001 (SVM bit 2 == 0) & 0x8000000A (all zeros) even under --host-cpuid
            a.mov_reg_imm64(RAX, 0x80000001)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\xF6\xC1\x04")                          # test cl, 4 (SVM)
            a.jnz("fail_cpuid_svm")

            a.mov_reg_imm64(RAX, 0x8000000A)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x09\xD8\x09\xC8\x09\xD0")              # or eax, ebx; or eax, ecx; or eax, edx
            a.jnz("fail_cpuid_svm_leaf")

            a.xor_reg_reg(RAX)
            a.jmp_label("done")

            for name, err in (
                ("fail_cr0", 0xC0002301),
                ("fail_cr4", 0xC0002302),
                ("fail_dr0", 0xC0002303),
                ("fail_dr7", 0xC0002304),
                ("fail_cpuid_svm", 0xC0002305),
                ("fail_cpuid_svm_leaf", 0xC0002306),
            ):
                a.label(name)
                a.mov_reg_imm64(RAX, err)
                a.jmp_label("done")

            a.label("done")
            a.pop_reg(RBX)
            a.ret()
            return ep

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(
                Path(tmp),
                build_synthetic_sys([], code),
                ["--backend", "whp", "--whp-nested", "on", "--host-cpuid"],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            b = summary["backend"]
            self.assertEqual(b["active"], "whp")
            self.assertTrue(b["whp_nested_svm"])
            self.assertEqual(b["switches"], 0)
            self.assertGreaterEqual(b["whp_exits"]["nested_cr0_cr4"], 4)
            self.assertGreaterEqual(b["whp_exits"]["nested_dr"], 4)

    def test_whp_nested_svm_watch_rva_stop_rva_and_drv_writes(self) -> None:
        """Verify stealth HW DR0/DR1 --watch-rva/--stop-rva and L1 NPT --watch-drv-writes on WHP."""
        assert self.kevlar_exe is not None
        probe = _whp_probe(self.kevlar_exe)
        if not (probe.get("supports_nested_svm") and probe.get("nested_svm_smoke_ok") and probe.get("supports_npt_1gb")):
            self.skipTest("AMD Nested SVM with 1 GiB NPT unavailable on this host")

        rvas: dict[str, int] = {}
        data = bytes(0x100)

        def code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            # Write to .data @ RVA 0x3000 to exercise L1 NPT --watch-drv-writes.
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RAX, 0x1122334455667788)
            a.emit(b"\x48\x89\x01")                          # mov [rcx], rax

            # Verify guest sees DR0 == 0 and DR7 == 0x400 (host watch/stop breakpoints are hidden!).
            a.emit(b"\x49\x0F\x21\xC2")                      # mov r10, dr0
            a.emit(b"\x49\x0F\x21\xFB")                      # mov r11, dr7

            # 3-iteration loop watching loop_rva, stopping at stop_rva.
            a.mov_reg_imm64(RCX, 3)
            a.label("loop")
            rvas["loop"] = a.rva
            a.emit(b"\x48\xFF\xC0")                          # inc rax
            a.emit(b"\x48\xFF\xC9")                          # dec rcx
            a.jnz("loop")
            rvas["stop"] = a.rva
            a.xor_reg_reg(RAX)
            a.ret()
            return ep

        drv = build_synthetic_sys([], code, data)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d1 = root / "hwbp"
            d1.mkdir()
            cp1, sum1 = self.run_kevlar(
                d1, drv,
                ["--backend", "whp", "--whp-nested", "on", "--watch-rva", hex(rvas["loop"]), "--stop-rva", hex(rvas["stop"])],
            )
            self.assertIn(cp1.returncode, (0, 1), cp1.stdout + cp1.stderr)
            self.assertEqual(sum1["stop_reason"], "stop_rva", json.dumps(sum1, indent=2))
            self.assertEqual(sum1["backend"]["active"], "whp")
            self.assertEqual(sum1["backend"]["switches"], 0)
            self.assertEqual(sum1["watch_rva_hits"], [{"rva": hex(rvas["loop"]), "hits": 3}], json.dumps(sum1, indent=2))
            self.assertEqual(int(sum1["final_regs"]["r10"], 16), 0)
            self.assertEqual(int(sum1["final_regs"]["r11"], 16), 0x400)

            d2 = root / "drv_w"
            d2.mkdir()
            cp2, sum2 = self.run_kevlar(
                d2, drv,
                ["--backend", "whp", "--whp-nested", "on", "--watch-drv-writes", "0x3000:0x3010"],
            )
            self.assertEqual(cp2.returncode, 0, cp2.stdout + cp2.stderr)
            self.assertEqual(int(sum2["driver_entry_status"], 16), 0, json.dumps(sum2, indent=2))
            self.assertEqual(sum2["backend"]["active"], "whp")
            self.assertEqual(sum2["backend"]["switches"], 0)
            self.assertGreaterEqual(sum2["backend"]["whp_exits"]["nested_npf"], 1)
            self.assertIn("[DRV_W] drv+0x3000", cp2.stdout + cp2.stderr)


if __name__ == "__main__":
    unittest.main()
