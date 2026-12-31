#!/usr/bin/env python3
"""Round-3 adversarial realism, SEH (__finally/prot), multi-core/IPI/DPC/APC, MM/IO/Unload, and GDB RSP tests."""
from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX,
        RBX,
        RCX,
        RDX,
        RSI,
        RDI,
        RBP,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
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
        RSI,
        RDI,
        RBP,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _rsp_pack(payload: str) -> bytes:
    body = payload.encode("ascii")
    csum = sum(body) & 0xFF
    return b"$" + body + f"#{csum:02x}".encode("ascii")


def _rsp_recv_packet(sock: socket.socket) -> str:
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("GDB RSP socket closed before '$'")
        if ch == b"$":
            break
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("GDB RSP socket closed inside packet")
        if ch == b"#":
            _ = sock.recv(2)
            sock.sendall(b"+")
            return buf.decode("latin1")
        buf.extend(ch)


def _rsp_fetch_full_xml(sock: socket.socket) -> str:
    off = 0
    chunks: list[str] = []
    while True:
        sock.sendall(_rsp_pack(f"qXfer:features:read:target.xml:{off:x},3ff"))
        pkt = _rsp_recv_packet(sock)
        if not pkt:
            break
        prefix, body = pkt[0], pkt[1:]
        chunks.append(body)
        off += len(body)
        if prefix == "l" or not body:
            break
    return "".join(chunks)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRound3CpuSehSync(KevlarTestBase):
    def test_clock_coherence_without_and_with_profile_and_utc_timezone(self) -> None:
        imports = [
            "KeQueryPerformanceCounter",
            "KeQueryInterruptTime",
            "ExSystemTimeToLocalTime",
            "ExLocalTimeToSystemTime",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x40)

            # 1) KUSER_SHARED_DATA.TimeZoneBias (0xFFFFF78000000020) must be 0 (UTC, no host timezone leak)
            a.mov_reg_imm64(RBX, 0xFFFFF78000000000)
            a.emit(b"\x48\x8B\x43\x20")  # mov rax, [rbx+0x20]
            a.test_rax_rax()
            a.jz("tz_kusd_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("tz_kusd_ok")

            # 2) ExSystemTimeToLocalTime & ExLocalTimeToSystemTime must use virtual UTC bias (0), not host bias
            a.mov_reg_imm64(RAX, 133500000000000000)
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3008)
            a.call_iat(iat["ExSystemTimeToLocalTime"])
            a.mov_rax_rva64(0x3008)
            a.mov_reg_imm64(RCX, 133500000000000000)
            a.cmp_rax_reg(RCX)
            a.jz("sys_to_local_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("sys_to_local_ok")

            a.lea_reg_rva(RCX, 0x3008)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["ExLocalTimeToSystemTime"])
            a.mov_rax_rva64(0x3010)
            a.mov_reg_imm64(RCX, 133500000000000000)
            a.cmp_rax_reg(RCX)
            a.jz("local_to_sys_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("local_to_sys_ok")

            # 3) Sample QPC0, RDMSR(0x10), RDTSC0, run non-spin work, sample RDTSC1 & QPC1
            a.lea_reg_rva(RCX, 0x3020)  # Freq out
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.mov_reg_reg(R12, RAX)  # QPC0

            a.mov_reg_imm64(RCX, 0x10)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")  # rdmsr(0x10) -> rax
            a.mov_reg_reg(R13, RAX)  # MsrTsc0

            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x48\x09\xD0")  # rdtsc -> rax
            a.cmp_rax_reg(R13)
            a.jae("tsc_ge_msr_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("tsc_ge_msr_ok")
            a.mov_reg_reg(R13, RAX)  # Tsc0

            a.call_iat(iat["KeQueryInterruptTime"])
            a.fail_if_zero(5, "epilog")

            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x48\x09\xD0")  # rdtsc -> rax (Tsc1)
            a.cmp_rax_reg(R13)
            a.ja("tsc_monotonic_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("tsc_monotonic_ok")
            # Tsc1 - Tsc0 must be < 300,000,000 ticks (< 100 ms virtual)
            a.emit(b"\x4C\x29\xE8")  # sub rax, r13
            a.mov_reg_imm64(RCX, 300_000_000)
            a.cmp_rax_reg(RCX)
            a.jb("tsc_delta_sane")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("tsc_delta_sane")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.cmp_rax_reg(R12)
            a.jae("qpc_monotonic_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("qpc_monotonic_ok")
            # QPC1 - QPC0 at 10 MHz must also be < 1,000,000 ticks (< 100 ms virtual)
            a.emit(b"\x4C\x29\xE0")  # sub rax, r12
            a.mov_reg_imm64(RCX, 1_000_000)
            a.cmp_rax_reg(RCX)
            a.jb("qpc_delta_sane")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("qpc_delta_sane")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            _, summary_no_prof = self.run_kevlar(tpath / "noprof", sys_bytes) if (tpath / "noprof").mkdir() is None else (None, {})
            self.assertEqual(int(summary_no_prof["driver_entry_status"], 16), 0, json.dumps(summary_no_prof, indent=2))

            prof_dir = tpath / "withprof"
            prof_dir.mkdir()
            prof_json = prof_dir / "profile.json"
            prof_json.write_text(
                json.dumps(
                    {
                        "profile_id": "test_physical_intel",
                        "cpu": {"vendor": "GenuineIntel", "hypervisor_present": False},
                    }
                ),
                encoding="utf-8",
            )
            _, summary_prof = self.run_kevlar(prof_dir, sys_bytes, extra_args=["--profile", str(prof_json)])
            self.assertEqual(int(summary_prof["driver_entry_status"], 16), 0, json.dumps(summary_prof, indent=2))

    def test_cr8_diag_pool_thunk_cpuid_xgetbv_and_msr_gp(self) -> None:
        imports = [
            "__C_specific_handler",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "KeGetCurrentIrql",
            "KeQueryActiveProcessorCountEx",
        ]
        # Place AVX vzeroall byte sequence C5 FC 77 in .data at +0x10 to verify PatchYmmInstructions never overwrites non-code or image bytes with UD2
        data_blob = bytearray(0x100)
        data_blob[0x10:0x14] = b"\xC5\xFC\x77\x90"

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.label("prolog_end")

            # 0) Verify C5 FC 77 in .data was NOT overwritten with 0F 0B (UD2)
            a.mov_rax_rva64(0x3010)
            a.emit(b"\x25\xFF\xFF\xFF\x00")  # and eax, 0x00FFFFFF
            a.cmp_eax_imm32(0x0077FCC5)
            a.jz("ymm_no_patch_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("ymm_no_patch_ok")

            # 1) Allocate executable pool and copy `mov cr8, rcx; call KeGetCurrentIrql_check; mov rax, cr8; ret`
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x100)
            a.mov_reg_imm64(R8, 0x38724350)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)
            # Thunk bytes (9 bytes): 44 0F 22 C1 (mov cr8, rcx) ; 44 0F 20 C0 (mov rax, cr8) ; C3 (ret)
            a.mov_reg_imm64(RCX, 0xC0200F44C1220F44)
            a.emit(b"\x49\x89\x0C\x24")  # mov [r12], rcx
            a.emit(b"\x41\xC6\x44\x24\x08\xC3")  # mov byte ptr [r12+8], 0xC3

            a.mov_reg_imm64(RCX, 2)
            a.mov_reg_reg(RAX, R12)
            a.call_rax()
            a.cmp_eax_imm32(2)
            a.jz("pool_cr8_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("pool_cr8_read_ok")

            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.cmp_eax_imm32(2)
            a.jz("pool_irql_api_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("pool_irql_api_ok")

            # Restore CR8 = 0 via pool thunk
            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RAX, R12)
            a.call_rax()
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            # 2) CPUID(1): OSXSAVE (bit 27) == 1, AVX (bit 28) == 0, EBX[23:16] == ActiveProcCount
            a.mov_reg_imm64(RCX, 0xFFFF)
            a.call_iat(iat["KeQueryActiveProcessorCountEx"])
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RAX, 1)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")  # cpuid
            # ECX bit 27 must be 1, bit 28 must be 0
            a.emit(b"\x0F\xBA\xE1\x1B")  # bt ecx, 27
            a.jb("osxsave_set_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("osxsave_set_ok")
            a.emit(b"\x0F\xBA\xE1\x1C")  # bt ecx, 28 (AVX)
            a.jae("avx_masked_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("avx_masked_ok")
            # EBX[23:16] == R12D
            a.emit(b"\x89\xD8\xC1\xE8\x10\x25\xFF\x00\x00\x00")  # mov eax, ebx; shr eax, 16; and eax, 0xFF
            a.cmp_rax_reg(R12)
            a.jz("cpuid_logical_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("cpuid_logical_cnt_ok")

            # CPUID(7, 0): AVX2 (EBX bit 5) == 0
            a.mov_reg_imm64(RAX, 7)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x0F\xBA\xE3\x05")  # bt ebx, 5
            a.jae("avx2_masked_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("avx2_masked_ok")

            # CPUID(0x800000FF) out-of-range extended leaf -> EAX/EBX/ECX/EDX == 0
            a.mov_reg_imm64(RAX, 0x800000FF)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x09\xD8\x09\xC8\x09\xD0")  # or eax, ebx; or eax, ecx; or eax, edx
            a.fail_if_nonzero_eax(10, "epilog")

            # 3) XGETBV(1) -> #GP (0xC0000005)
            a.label("try_xgetbv1_begin")
            a.mov_reg_imm64(RCX, 1)
            a.emit(b"\x0F\x01\xD0")  # xgetbv
            a.mov_reg_imm64(RAX, 0xC0000F0B)
            a.jmp_label("epilog")
            a.label("try_xgetbv1_end")

            a.label("except_xgetbv1")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("try_bad_rdmsr_begin")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")

            # 4) RDMSR(0xDEADBEEF) -> #GP (STATUS_PRIVILEGED_INSTRUCTION = 0xC0000096)
            a.label("try_bad_rdmsr_begin")
            a.mov_reg_imm64(RCX, 0xDEADBEEF)
            a.emit(b"\x0F\x32")  # rdmsr
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("try_bad_rdmsr_end")

            a.label("except_bad_rdmsr")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("try_hv_rdmsr_begin")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")

            # 5) RDMSR(0x40000000) when !HvPresent -> #GP (0xC0000096)
            a.label("try_hv_rdmsr_begin")
            a.mov_reg_imm64(RCX, 0x40000000)
            a.emit(b"\x0F\x32")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("try_hv_rdmsr_end")

            a.label("except_hv_rdmsr")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("try_ro_wrmsr_begin")
            a.mov_reg_imm64(RAX, 0xC0000F10)
            a.jmp_label("epilog")

            # 6) WRMSR(0xFE = IA32_MTRRCAP, read-only) -> #GP (0xC0000096)
            a.label("try_ro_wrmsr_begin")
            a.mov_reg_imm64(RCX, 0xFE)
            a.xor_reg_reg(RAX)
            a.xor_reg_reg(RDX)
            a.emit(b"\x0F\x30")  # wrmsr
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("try_ro_wrmsr_end")

            a.label("except_ro_wrmsr")
            a.cmp_eax_imm32(0xC0000096)
            a.jz("all_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")

            a.label("all_ok")
            a.xor_reg_reg(RAX)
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
            # Prolog (push rbx [1B]; push r12 [2B]; sub rsp, 0x38 [4B] => 7 bytes)
            prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = bytearray()
            # 3 unwind codes: sub rsp, 0x38 (UWOP_ALLOC_SMALL: count=(0x38-8)/8=6 -> 0x62), push r12 (0xC0), push rbx (0x30)
            unw += struct.pack("<BBBB", 0x09, prolog_sz, 3, 0)
            unw += struct.pack("<BBBBBBH", prolog_sz, 0x62, 3, 0xC0, 1, 0x30, 0)
            unw += struct.pack("<II", a.labels["csh_thunk"], 4)
            unw += struct.pack("<IIII", a.labels["try_xgetbv1_begin"], a.labels["try_xgetbv1_end"], 1, a.labels["except_xgetbv1"])
            unw += struct.pack("<IIII", a.labels["try_bad_rdmsr_begin"], a.labels["try_bad_rdmsr_end"], 1, a.labels["except_bad_rdmsr"])
            unw += struct.pack("<IIII", a.labels["try_hv_rdmsr_begin"], a.labels["try_hv_rdmsr_end"], 1, a.labels["except_hv_rdmsr"])
            unw += struct.pack("<IIII", a.labels["try_ro_wrmsr_begin"], a.labels["try_ro_wrmsr_end"], 1, a.labels["except_ro_wrmsr"])
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_blob), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            # Run explicitly with --diag to prove inline CR8 & block hooks work even when DiagnosticHooksEnabled == true!
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--diag"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 4, json.dumps(summary, indent=2))
            self.assertGreater(summary["total_insns"], 30, json.dumps(summary, indent=2))

    def test_seh_prot_write_fault_null_deref_and_nested_finally_unwind(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # Function 1: DriverEntry
            a.label("entry_begin")
            a.sub_rsp(0x28)
            a.label("entry_prolog_end")

            # Case 1: Write to read-only KUSER_SHARED_DATA (0xFFFFF78000000000) -> UC_HOOK_MEM_WRITE_PROT -> AccessType == 1
            a.label("try_prot_begin")
            a.mov_reg_imm64(RAX, 0xFFFFF78000000000)
            a.emit(b"\xC7\x00\x78\x56\x34\x12")  # mov dword ptr [rax], 0x12345678
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("entry_epilog")
            a.label("try_prot_end")

            a.label("except_prot")
            a.mov_rax_rva64(0x3000)
            a.cmp_eax_imm32(1)  # Filter verified AccessType == 1 & FaultAddr == KUSD_BASE_UC
            a.jz("try_null_begin")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("entry_epilog")

            # Case 2: Read from NULL (0x0) -> NumberParameters == 2, AccessType == 0, FaultAddr == 0
            a.label("try_null_begin")
            a.xor_reg_reg(RAX)
            a.emit(b"\x8B\x00")  # mov eax, [rax]
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("entry_epilog")
            a.label("try_null_end")

            a.label("except_null")
            a.mov_rax_rva64(0x3008)
            a.cmp_eax_imm32(1)
            a.jz("try_outer_begin")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("entry_epilog")

            # Case 3: Nested __try / __finally across inner_fn() + outer __finally + outer __except
            a.label("try_outer_begin")
            a.label("try_outer_finally_begin")
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "inner_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("entry_epilog")
            a.label("try_outer_finally_end")
            a.label("try_outer_end")

            a.label("except_outer")
            # Record step 3 in trace: trace = (trace << 4) | 3; expected 0x123
            a.mov_rax_rva64(0x3010)
            a.emit(b"\x48\xC1\xE0\x04\x48\x83\xC0\x03")
            a.mov_rva64_rax(0x3010)
            a.cmp_eax_imm32(0x123)
            a.jz("seh_all_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("entry_epilog")

            a.label("seh_all_ok")
            a.xor_reg_reg(RAX)
            a.label("entry_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("entry_end")

            # Function 2: inner_fn — faults inside __try with a __finally handler
            a.label("inner_begin")
            a.sub_rsp(0x28)
            a.label("inner_prolog_end")
            a.mov_reg_imm64(RAX, 0xABCD1234)
            a.emit(b"\x48\x89\x44\x24\x20")  # mov [rsp+0x20], rax (checked by inner_finally via RDX=EstablishedFrame!)
            a.label("inner_try_begin")
            a.mov_reg_imm64(RAX, 0x2000)  # unmapped low address -> write fault
            a.emit(b"\xC7\x00\x01\x00\x00\x00")
            a.label("inner_try_end")
            a.add_rsp(0x28)
            a.ret()
            a.label("inner_end")

            # Filter 1: verify write protection fault record
            a.label("filter_prot")
            # RCX = EXCEPTION_POINTERS*; [RCX] = EXCEPTION_RECORD*
            a.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
            a.emit(b"\x81\x38\x05\x00\x00\xC0")  # cmp dword ptr [rax], 0xC0000005
            a.jnz("filter_prot_bad")
            a.emit(b"\x83\x78\x18\x02")  # cmp dword ptr [rax+0x18], 2 (NumberParameters)
            a.jnz("filter_prot_bad")
            a.emit(b"\x48\x83\x78\x20\x01")  # cmp qword ptr [rax+0x20], 1 (AccessType == Write)
            a.jnz("filter_prot_bad")
            a.mov_reg_imm64(RDX, 0xFFFFF78000000000)
            a.emit(b"\x48\x39\x50\x28")  # cmp [rax+0x28], rdx
            a.jnz("filter_prot_bad")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3000)
            a.ret()
            a.label("filter_prot_bad")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            # Filter 2: verify NULL read fault record (NumberParameters == 2, Info[0] == 0, Info[1] == 0)
            a.label("filter_null")
            a.emit(b"\x48\x8B\x01")
            a.emit(b"\x83\x78\x18\x02")
            a.jnz("filter_null_bad")
            a.emit(b"\x48\x83\x78\x20\x00")
            a.jnz("filter_null_bad")
            a.emit(b"\x48\x83\x78\x28\x00")
            a.jnz("filter_null_bad")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3008)
            a.ret()
            a.label("filter_null_bad")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            # Termination handler 1: inner_finally(BOOLEAN AbnormalTermination [CL], PVOID EstablisherFrame [RDX])
            a.label("inner_finally")
            a.emit(b"\x80\xF9\x01")  # cmp cl, 1
            a.jnz("inner_fin_ret")
            a.emit(b"\x81\x7A\x20\x34\x12\xCD\xAB")  # cmp dword ptr [rdx+0x20], 0xABCD1234
            a.jnz("inner_fin_ret")
            a.mov_rax_rva64(0x3010)
            a.emit(b"\x48\xC1\xE0\x04\x48\x83\xC0\x01")  # trace = (trace << 4) | 1
            a.mov_rva64_rax(0x3010)
            a.label("inner_fin_ret")
            a.ret()

            # Termination handler 2: outer_finally(BOOLEAN AbnormalTermination [CL], PVOID EstablisherFrame [RDX])
            a.label("outer_finally")
            a.emit(b"\x80\xF9\x01")  # cmp cl, 1
            a.jnz("outer_fin_ret")
            a.emit(b"\x48\x85\xD2")  # test rdx, rdx
            a.jz("outer_fin_ret")
            a.mov_rax_rva64(0x3010)
            a.emit(b"\x48\xC1\xE0\x04\x48\x83\xC0\x02")  # trace = (trace << 4) | 2
            a.mov_rva64_rax(0x3010)
            a.label("outer_fin_ret")
            a.ret()

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            unw1 = bytearray()
            p1 = a.labels["entry_prolog_end"] - a.labels["entry_begin"]
            unw1 += struct.pack("<BBBBBBH", 0x09, p1, 1, 0, p1, 0x42, 0)
            unw1 += struct.pack("<II", a.labels["csh_thunk"], 4)
            unw1 += struct.pack("<IIII", a.labels["try_prot_begin"], a.labels["try_prot_end"], a.labels["filter_prot"], a.labels["except_prot"])
            unw1 += struct.pack("<IIII", a.labels["try_null_begin"], a.labels["try_null_end"], a.labels["filter_null"], a.labels["except_null"])
            unw1 += struct.pack("<IIII", a.labels["try_outer_finally_begin"], a.labels["try_outer_finally_end"], a.labels["outer_finally"], 0)
            unw1 += struct.pack("<IIII", a.labels["try_outer_begin"], a.labels["try_outer_end"], 1, a.labels["except_outer"])

            unw2_rva = unw_rva + len(unw1)
            unw2 = bytearray()
            p2 = a.labels["inner_prolog_end"] - a.labels["inner_begin"]
            unw2 += struct.pack("<BBBBBBH", 0x09, p2, 1, 0, p2, 0x42, 0)
            unw2 += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw2 += struct.pack("<IIII", a.labels["inner_try_begin"], a.labels["inner_try_end"], a.labels["inner_finally"], 0)

            pdata_entries = [
                (a.labels["entry_begin"], a.labels["entry_end"], unw_rva),
                (a.labels["inner_begin"], a.labels["inner_end"], unw2_rva),
            ]
            return bytes(unw1 + unw2), pdata_entries

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 3, json.dumps(summary, indent=2))

    def test_ipi_all_cpus_context_zero_irql_per_cpu_kpcr_dpc_apc_and_sync_irql(self) -> None:
        imports = [
            "KeIpiGenericCall",
            "KeQueryActiveProcessorCountEx",
            "KeGetCurrentProcessorNumberEx",
            "KeGetCurrentIrql",
            "ExAcquireFastMutex",
            "ExTryToAcquireFastMutex",
            "ExReleaseFastMutex",
            "ExAcquireSpinLockExclusive",
            "ExReleaseSpinLockExclusive",
            "KeInitializeDpc",
            "KeInsertQueueDpc",
            "KeFlushQueuedDpcs",
            "KeInitializeApc",
            "KeInsertQueueApc",
            "KeGetCurrentThread",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x50)

            # 1) KeIpiGenericCall(ipi_cb, Context=0) must run on ALL virtual CPUs 0..N-1 at IRQL == 14 (IPI_LEVEL)
            a.mov_reg_imm64(RCX, 0xFFFF)
            a.call_iat(iat["KeQueryActiveProcessorCountEx"])
            a.mov_reg_reg(R12, RAX)  # TotalCpus

            a.lea_reg_label(RCX, "ipi_cb")
            a.xor_reg_reg(RDX)  # Context == 0!
            a.call_iat(iat["KeIpiGenericCall"])

            a.mov_rax_rva64(0x3008)  # ipi_err_count
            a.fail_if_nonzero_eax(1, "epilog")

            # Check every virtual CPU slot 0..TotalCpus-1 was recorded without racy LOCK RMW
            a.lea_reg_rva(RDX, 0x3040)
            a.xor_reg_reg(RCX)
            a.label("ipi_chk_loop")
            a.emit(b"\x4C\x39\xE1")        # cmp rcx, r12
            a.jae("ipi_mask_ok")
            a.emit(b"\x80\x3C\x0A\x01")    # cmp byte ptr [rdx + rcx], 1
            a.jnz("ipi_mask_fail")
            a.emit(b"\x48\xFF\xC1")        # inc rcx
            a.jmp_label("ipi_chk_loop")
            a.label("ipi_mask_fail")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("ipi_mask_ok")

            # 2) FastMutex raises IRQL to APC_LEVEL (1) and restores to 0
            a.mov_reg_imm64(RAX, 1)  # FAST_MUTEX.Count = 1 (unlocked)
            a.mov_rva64_rax(0x3100)
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExAcquireFastMutex"])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.cmp_eax_imm32(1)
            a.jz("fmutex_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("fmutex_irql_ok")
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExReleaseFastMutex"])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.fail_if_nonzero_eax(4, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExTryToAcquireFastMutex"])
            a.test_al_al()
            a.jnz("try_fmutex_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("try_fmutex_ok")
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExReleaseFastMutex"])

            # 3) ExAcquireSpinLockExclusive raises IRQL to DISPATCH_LEVEL (2) and returns OldIrql (0)
            a.lea_reg_rva(RCX, 0x3140)
            a.call_iat(iat["ExAcquireSpinLockExclusive"])
            a.emit(b"\x0F\xB6\xC0")
            a.fail_if_nonzero_eax(6, "epilog")
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.cmp_eax_imm32(2)
            a.jz("ex_spin_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("ex_spin_irql_ok")
            a.lea_reg_rva(RCX, 0x3140)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExReleaseSpinLockExclusive"])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.fail_if_nonzero_eax(8, "epilog")

            # 4) KeInitializeDpc + KeInsertQueueDpc + KeFlushQueuedDpcs (runs at IRQL == 2)
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "dpc_cb")
            a.mov_reg_imm64(R8, 0xD9C0CAFE)
            a.call_iat(iat["KeInitializeDpc"])
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 0x11)
            a.mov_reg_imm64(R8, 0x22)
            a.call_iat(iat["KeInsertQueueDpc"])
            a.test_al_al()
            a.jnz("dpc_ins_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("dpc_ins_ok")
            a.call_iat(iat["KeFlushQueuedDpcs"])
            a.mov_rax_rva64(0x3020)
            a.cmp_eax_imm32(2)  # DPC observed IRQL == 2!
            a.jz("dpc_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("dpc_ran_ok")

            # 5) KeInitializeApc + KeInsertQueueApc (KernelRoutine at IRQL 1, NormalRoutine at IRQL 0)
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(R13, RAX)
            a.lea_reg_rva(RCX, 0x3300)  # Apc
            a.mov_reg_reg(RDX, R13)     # Thread
            a.xor_reg_reg(R8)           # Environment
            a.lea_reg_label(R9, "apc_kernel_cb")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # RundownRoutine
            a.lea_reg_label(RAX, "apc_normal_cb")
            a.mov_rsp_off_reg(0x28, RAX)  # NormalRoutine
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)  # ApcMode = KernelMode (0)
            a.mov_reg_imm64(RAX, 0xA9C01234)
            a.mov_rsp_off_reg(0x38, RAX)  # NormalContext
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, 0x33)
            a.mov_reg_imm64(R8, 0x44)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("apc_queued_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0B)
            a.jmp_label("epilog")
            a.label("apc_queued_ok")

            a.mov_rax_rva64(0x3028)
            a.cmp_eax_imm32(0x1100 | 0x01)  # KernelRoutine saw IRQL=1 & NormalRoutine saw IRQL=0
            a.jz("apc_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label("apc_ran_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # IPI callback: verify IRQL==14, CR8==14, gs:[0x10] <= RSP < gs:[0x08], KeGetCurrentProcessorNumberEx == RDTSCP.ECX
            a.label("ipi_cb")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.emit(b"\x44\x0F\x20\xC0")  # mov rax, cr8
            a.cmp_eax_imm32(14)
            a.jnz("ipi_bad")
            # Verify StackLimit (gs:[0x10]) <= RSP < StackBase (gs:[0x08])
            a.emit(b"\x65\x48\x8B\x04\x25\x10\x00\x00\x00")  # mov rax, gs:[0x10] (StackLimit)
            a.emit(b"\x48\x39\xE0")  # cmp rax, rsp
            a.ja("ipi_bad")
            a.emit(b"\x65\x48\x8B\x04\x25\x08\x00\x00\x00")  # mov rax, gs:[0x08] (StackBase)
            a.emit(b"\x48\x39\xE0")  # cmp rax, rsp
            a.jb("ipi_bad")
            a.emit(b"\x0F\x01\xF9")  # rdtscp -> ecx = IA32_TSC_AUX
            a.mov_reg_reg(RBX, RCX)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeGetCurrentProcessorNumberEx"])
            a.cmp_rax_reg(RBX)
            a.jnz("ipi_bad")
            a.cmp_eax_imm32(64)
            a.jae("ipi_bad")
            a.lea_reg_rva(RDX, 0x3040)
            a.emit(b"\xC6\x04\x02\x01")  # mov byte ptr [rdx + rax], 1
            a.jmp_label("ipi_done")
            a.label("ipi_bad")
            a.lea_reg_rva(RDX, 0x3008)
            a.emit(b"\xC6\x02\x01")      # mov byte ptr [rdx], 1
            a.label("ipi_done")
            a.xor_reg_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # DPC callback: record KeGetCurrentIrql() at 0x3020
            a.label("dpc_cb")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.mov_rva64_rax(0x3020)
            a.add_rsp(0x28)
            a.ret()

            # APC KernelRoutine: record IRQL (must be 1) into low byte of 0x3028
            a.label("apc_kernel_cb")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.mov_rva64_rax(0x3028)
            a.add_rsp(0x28)
            a.ret()

            # APC NormalRoutine: verify RCX == 0xA9C01234 and IRQL == 0, OR 0x1100 into 0x3028
            a.label("apc_normal_cb")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 0xA9C01234)
            a.cmp_rax_reg(RCX)
            a.jnz("apc_norm_out")
            a.call_iat(iat["KeGetCurrentIrql"])
            a.test_al_al()
            a.jnz("apc_norm_out")
            a.mov_rax_rva64(0x3028)
            a.emit(b"\x48\x0D\x00\x11\x00\x00")
            a.mov_rva64_rax(0x3028)
            a.label("apc_norm_out")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))



if __name__ == "__main__":
    unittest.main()
